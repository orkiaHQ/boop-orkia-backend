//! Rust extractor. Walks the tree-sitter-rust CST and emits producers
//! (functions, methods, types, consts) and consumers (`use` imports, calls,
//! served axum routes, outbound reqwest/ureq requests).
//!
//! Qualified names are path-derived (`src/foo/bar.rs` → `crate::foo::bar`), so a
//! symbol's identity is stable regardless of which file references it. The
//! literal `crate` anchor is what a *file* can know on its own; the engine
//! rewrites it to the owning crate's name, which needs the workspace's manifests.

use std::cell::OnceCell;
use std::collections::HashMap;

use riftr_scan_model::{Span, SymbolKind, Visibility};
use riftr_scan_sitter::{Node, Tree, field_text, node_text};

use crate::{CallRef, FileFacts, HttpCallRef, ImportRef, RouteDef, SourceFile, SymbolDef};

pub fn extract(file: &SourceFile, tree: &Tree) -> FileFacts {
    let mut facts = FileFacts {
        path: file.path.to_string(),
        lang: "rust".to_string(),
        ..Default::default()
    };
    let src = file.source.as_bytes();
    let root = tree.root_node();

    // Pass A: imports (whole file), so calls can key on the module a name came
    // from. `use` items are collected wherever they appear.
    let mut import_map: HashMap<String, String> = HashMap::new();
    collect_imports(root, src, &mut facts.imports, &mut import_map);

    // Pass B: symbols + calls.
    let prefix = module_prefix(file.path);
    walk_items(root, src, &prefix, None, &import_map, &mut facts);

    // Pass C: served HTTP routes (axum).
    collect_routes(root, src, &mut facts.routes);
    facts
}

/// Named children of a node, collected (owns the cursor internally).
fn named(node: Node) -> Vec<Node> {
    let mut cur = node.walk();
    node.named_children(&mut cur).collect()
}

fn span_of(node: Node) -> Span {
    Span {
        start_line: node.start_position().row as u32 + 1,
        end_line: node.end_position().row as u32 + 1,
    }
}

/// Derive a module prefix from a file path: `.../src/foo/bar.rs` →
/// `crate::foo::bar`; `src/lib.rs`/`mod.rs`/`main.rs` collapse to their parent.
fn module_prefix(path: &str) -> String {
    let tail = match path.rfind("src/") {
        Some(i) => &path[i + 4..],
        None => path,
    };
    let stem = tail.rsplit_once('.').map(|(s, _)| s).unwrap_or(tail);
    let mut segs: Vec<&str> = stem.split('/').filter(|s| !s.is_empty()).collect();
    if matches!(segs.last(), Some(&"lib") | Some(&"main") | Some(&"mod")) {
        segs.pop();
    }
    if segs.is_empty() {
        "crate".to_string()
    } else {
        format!("crate::{}", segs.join("::"))
    }
}

fn qualify(prefix: &str, enclosing: Option<&str>, name: &str) -> String {
    match enclosing {
        Some(ty) => format!("{prefix}::{ty}::{name}"),
        None => format!("{prefix}::{name}"),
    }
}

fn visibility(node: Node, src: &[u8]) -> Visibility {
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        if ch.kind() == "visibility_modifier" {
            let text = node_text(ch, src);
            return if text == "pub" {
                Visibility::Public
            } else {
                // pub(crate) / pub(in ...) / pub(super)
                Visibility::Crate
            };
        }
    }
    Visibility::Private
}

// ── symbols + calls ──────────────────────────────────────────────────────────

fn walk_items(
    node: Node,
    src: &[u8],
    prefix: &str,
    enclosing: Option<&str>,
    imports: &HashMap<String, String>,
    facts: &mut FileFacts,
) {
    for child in named(node) {
        match child.kind() {
            "function_item" => emit_fn(child, src, prefix, enclosing, imports, facts),
            "struct_item" => emit_type(child, src, prefix, enclosing, SymbolKind::Struct, facts),
            "enum_item" => emit_type(child, src, prefix, enclosing, SymbolKind::Enum, facts),
            "union_item" => emit_type(child, src, prefix, enclosing, SymbolKind::Union, facts),
            "trait_item" => emit_type(child, src, prefix, enclosing, SymbolKind::Trait, facts),
            "type_item" => emit_type(child, src, prefix, enclosing, SymbolKind::TypeAlias, facts),
            "const_item" => emit_type(child, src, prefix, enclosing, SymbolKind::Const, facts),
            "static_item" => emit_type(child, src, prefix, enclosing, SymbolKind::Static, facts),
            "impl_item" => {
                let ty = field_text(child, "type", src).map(|t| trim_generics(&t));
                if let Some(body) = child.child_by_field_name("body") {
                    walk_items(body, src, prefix, ty.as_deref(), imports, facts);
                }
            }
            "mod_item" => {
                if let Some(name) = field_text(child, "name", src) {
                    let inner = format!("{prefix}::{name}");
                    if let Some(body) = child.child_by_field_name("body") {
                        walk_items(body, src, &inner, None, imports, facts);
                    }
                }
            }
            _ => {}
        }
    }
}

fn emit_fn(
    node: Node,
    src: &[u8],
    prefix: &str,
    enclosing: Option<&str>,
    imports: &HashMap<String, String>,
    facts: &mut FileFacts,
) {
    let Some(name) = field_text(node, "name", src) else {
        return;
    };
    let kind = if enclosing.is_some() {
        SymbolKind::Method
    } else {
        SymbolKind::Fn
    };
    let qualified = qualify(prefix, enclosing, &name);
    facts.symbols.push(SymbolDef {
        name,
        qualified_name: qualified.clone(),
        kind,
        visibility: visibility(node, src),
        span: span_of(node),
    });
    if let Some(body) = node.child_by_field_name("body") {
        let vars = Bindings::of(body, src);
        collect_calls(body, src, imports, &qualified, &vars, facts);
    }
}

fn emit_type(
    node: Node,
    src: &[u8],
    prefix: &str,
    enclosing: Option<&str>,
    kind: SymbolKind,
    facts: &mut FileFacts,
) {
    let Some(name) = field_text(node, "name", src) else {
        return;
    };
    let qualified = qualify(prefix, enclosing, &name);
    facts.symbols.push(SymbolDef {
        name,
        qualified_name: qualified,
        kind,
        visibility: visibility(node, src),
        span: span_of(node),
    });
}

/// Recurse a symbol body, recording every call site as a consumer of its callee —
/// and, when a call is an outbound HTTP request, as a network consumer of a route.
fn collect_calls(
    node: Node,
    src: &[u8],
    imports: &HashMap<String, String>,
    caller: &str,
    vars: &Bindings,
    facts: &mut FileFacts,
) {
    if node.kind() == "call_expression" {
        if let Some(func) = node.child_by_field_name("function")
            && let Some(callee) = callee_name(func, src)
        {
            let is_method = func.kind() == "field_expression";
            // `self.foo()` — the receiver is `self`, so `foo` is a method of the
            // enclosing impl's type: a lexical fact the resolver can pin.
            let on_self = is_method
                && func
                    .child_by_field_name("value")
                    .is_some_and(|v| v.kind() == "self");
            let module = imports.get(&callee).cloned();
            facts.calls.push(CallRef {
                caller: caller.to_string(),
                callee,
                module,
                is_method,
                on_self,
            });
        }
        if let Some(hc) = http_call(node, src, caller, vars) {
            facts.http_calls.push(hc);
        }
    }
    for child in named(node) {
        collect_calls(child, src, imports, caller, vars, facts);
    }
}

// ── outbound HTTP (reqwest / ureq) ─────────────────────────────────────────────

/// Crate paths whose free functions are HTTP requests by construction, so the
/// verb in the function name can be trusted on its own.
const HTTP_CLIENT_PATHS: &[&str] = &["reqwest", "reqwest::blocking", "ureq"];

/// Recognize an outbound HTTP call.
///
/// Two shapes. `reqwest::get(url)` / `ureq::post(url)` name both the library and
/// the verb, so the call is unambiguous. `client.get(url)` names only a verb on
/// an opaque receiver, which `map.get(&k)` and `cache.get("key")` name too — so
/// that shape additionally requires the argument to reduce to a *path*, exactly
/// as the Go extractor does for `client.Get(url)`. `client.request(Method::POST,
/// url)` carries its verb as the first argument.
///
/// A URL the reduction cannot pin yields nothing. An HTTP call recorded against a
/// path we had to invent would be a network dependency between two repositories
/// that does not exist.
fn http_call(call: Node, src: &[u8], caller: &str, vars: &Bindings) -> Option<HttpCallRef> {
    let func = call.child_by_field_name("function")?;
    let args = named(call.child_by_field_name("arguments")?);

    // `reqwest::get(url)` — the path names the library, the name the verb.
    if func.kind() == "scoped_identifier"
        && let Some(path) = field_text(func, "path", src)
        && HTTP_CLIENT_PATHS.contains(&path.as_str())
        && let Some(name) = field_text(func, "name", src)
        && HTTP_METHODS.contains(&name.as_str())
    {
        let raw = rust_url(*args.first()?, src, vars)?;
        let (host, path) = crate::split_url(&raw)?;
        return Some(HttpCallRef {
            method: name.to_uppercase(),
            path,
            caller: Some(caller.to_string()),
            span: span_of(call),
            host,
        });
    }

    if func.kind() != "field_expression" {
        return None;
    }
    let field = field_text(func, "field", src)?;
    let (method, url_node) = if HTTP_METHODS.contains(&field.as_str()) {
        (field.to_uppercase(), *args.first()?)
    } else if field == "request" {
        (verb_arg(*args.first()?, src)?, *args.get(1)?)
    } else {
        return None;
    };
    let raw = rust_url(url_node, src, vars)?;
    // A path-shaped argument is what separates `client.get("/orgs")` from
    // `cache.get("some-key")` on a receiver whose type we cannot see.
    let (host, path) = crate::split_url(&raw).filter(|(_, p)| p.starts_with('/'))?;
    Some(HttpCallRef {
        method,
        path,
        caller: Some(caller.to_string()),
        span: span_of(call),
        host,
    })
}

/// An argument read as an HTTP verb: `Method::POST`, `"POST"`, or `"post"`.
fn verb_arg(node: Node, src: &[u8]) -> Option<String> {
    let raw = match node.kind() {
        "scoped_identifier" => field_text(node, "name", src)?,
        _ => string_literal(node, src)?,
    };
    let verb = raw.to_uppercase();
    HTTP_METHODS
        .iter()
        .any(|m| m.eq_ignore_ascii_case(&verb))
        .then_some(verb)
}

/// A request URL as a route-matchable string: a string literal, a `format!`
/// whose `{…}` placeholders collapse to `{}`, a borrow or `.as_str()` wrapper
/// peeled away, a `+` concatenation keeping its literal parts, or a local `let`
/// binding resolved to the expression it was assigned. `None` for anything else —
/// a URL that cannot be reduced is not guessed at.
fn rust_url(node: Node, src: &[u8], vars: &Bindings) -> Option<String> {
    rust_url_at(node, src, vars, 0)
}

/// `rust_url` with a binding-resolution depth guard, so a `let a = b; let b = a;`
/// chain cannot recurse without bound.
fn rust_url_at(node: Node, src: &[u8], vars: &Bindings, depth: u8) -> Option<String> {
    if let Some(s) = string_literal(node, src) {
        return Some(s);
    }
    match node.kind() {
        // `&url`, `&*url`, `(url)` — wrappers around the real expression.
        "reference_expression" | "unary_expression" | "parenthesized_expression" => {
            rust_url_at(named(node).into_iter().next()?, src, vars, depth)
        }
        "identifier" if depth < 4 => {
            let bound = vars.get(node_text(node, src))?;
            rust_url_at(bound, src, vars, depth + 1)
        }
        // `url.as_str()` / `url.to_string()` — read through to the receiver.
        "call_expression" => {
            let func = node.child_by_field_name("function")?;
            if func.kind() != "field_expression" {
                return None;
            }
            let field = field_text(func, "field", src)?;
            if !matches!(
                field.as_str(),
                "as_str" | "to_string" | "to_owned" | "clone"
            ) {
                return None;
            }
            rust_url_at(func.child_by_field_name("value")?, src, vars, depth)
        }
        "binary_expression" if field_text(node, "operator", src).as_deref() == Some("+") => {
            let left = node.child_by_field_name("left")?;
            let right = node.child_by_field_name("right")?;
            Some(format!(
                "{}{}",
                rust_url_at(left, src, vars, depth).unwrap_or_else(|| "{}".to_string()),
                rust_url_at(right, src, vars, depth).unwrap_or_else(|| "{}".to_string()),
            ))
        }
        "macro_invocation" => format_macro(node, src),
        _ => None,
    }
}

/// A `format!("…{}…", …)` reduced to its format string with every placeholder
/// collapsed to `{}` — Rust's equivalent of Go's `fmt.Sprintf`, and the same
/// identity a served `:id` route normalizes to. `{{` escapes stay literal.
fn format_macro(node: Node, src: &[u8]) -> Option<String> {
    if field_text(node, "macro", src)? != "format" {
        return None;
    }
    // The token tree is a plain child, not a field, in tree-sitter-rust.
    let tokens = named(node).into_iter().find(|n| n.kind() == "token_tree")?;
    let literal = named(tokens)
        .into_iter()
        .find_map(|n| string_literal(n, src))?;
    Some(format_placeholders(&literal))
}

/// Reduce every `{…}` placeholder in a format string to `{}`, keeping `{{`/`}}`
/// escapes as the literal braces they stand for.
fn format_placeholders(fmt: &str) -> String {
    let mut out = String::new();
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if chars.peek() == Some(&'{') => {
                out.push('{');
                chars.next();
            }
            '}' if chars.peek() == Some(&'}') => {
                out.push('}');
                chars.next();
            }
            '{' => {
                for n in chars.by_ref() {
                    if n == '}' {
                        break;
                    }
                }
                out.push_str("{}");
            }
            other => out.push(other),
        }
    }
    out
}

/// The local `let` bindings of a function body, built the first time one is
/// actually needed.
///
/// The table exists only to resolve a URL written as a bare identifier. Building
/// it up front costs a full extra walk of *every* function body in the repository
/// to serve the few that make HTTP calls at all — and a pre-pass looking for
/// candidates costs another walk, which is no cheaper than the one it avoids.
/// Deferring to the point of use means a body pays nothing unless a request URL
/// is genuinely a variable.
struct Bindings<'t, 'a> {
    body: Node<'t>,
    src: &'a [u8],
    table: OnceCell<HashMap<String, Node<'t>>>,
}

impl<'t, 'a> Bindings<'t, 'a> {
    fn of(body: Node<'t>, src: &'a [u8]) -> Self {
        Bindings {
            body,
            src,
            table: OnceCell::new(),
        }
    }

    fn get(&self, name: &str) -> Option<Node<'t>> {
        self.table
            .get_or_init(|| local_bindings(self.body, self.src))
            .get(name)
            .copied()
    }
}

/// The `let` bindings of a function body: each name bound to its initializer, so
/// a URL passed as a bare identifier resolves back to the literal or `format!` it
/// came from. Shadowing keeps the first binding, which is the conservative read.
fn local_bindings<'t>(body: Node<'t>, src: &[u8]) -> HashMap<String, Node<'t>> {
    let mut vars = HashMap::new();
    collect_bindings(body, src, &mut vars);
    vars
}

fn collect_bindings<'t>(node: Node<'t>, src: &[u8], vars: &mut HashMap<String, Node<'t>>) {
    if node.kind() == "let_declaration"
        && let Some(pattern) = node.child_by_field_name("pattern")
        && pattern.kind() == "identifier"
        && let Some(value) = node.child_by_field_name("value")
    {
        vars.entry(node_text(pattern, src).to_string())
            .or_insert(value);
    }
    for child in named(node) {
        collect_bindings(child, src, vars);
    }
}

/// The simple name being invoked at a call site.
fn callee_name(func: Node, src: &[u8]) -> Option<String> {
    match func.kind() {
        "identifier" => Some(node_text(func, src).to_string()),
        // `a::b::c(...)` → `c`
        "scoped_identifier" => field_text(func, "name", src),
        // `x.foo(...)` → `foo`
        "field_expression" => field_text(func, "field", src),
        // `foo::<T>(...)` wraps the callee
        "generic_function" => func
            .child_by_field_name("function")
            .and_then(|n| callee_name(n, src)),
        _ => None,
    }
}

// ── imports ──────────────────────────────────────────────────────────────────

fn collect_imports(
    node: Node,
    src: &[u8],
    out: &mut Vec<ImportRef>,
    map: &mut HashMap<String, String>,
) {
    for child in named(node) {
        match child.kind() {
            "use_declaration" => {
                if let Some(arg) = child.child_by_field_name("argument") {
                    let mut pairs = Vec::new();
                    walk_use(arg, src, "", &mut pairs);
                    for (local, module) in pairs {
                        map.entry(local.clone()).or_insert_with(|| module.clone());
                        out.push(ImportRef { local, module });
                    }
                }
            }
            // `use` can nest inside modules; recurse into their bodies.
            "mod_item" => {
                if let Some(body) = child.child_by_field_name("body") {
                    collect_imports(body, src, out, map);
                }
            }
            _ => {}
        }
    }
}

/// Flatten a `use` tree into `(local, module)` pairs. `prefix` accumulates the
/// path down grouped imports (`use a::b::{c, d}`).
fn walk_use(node: Node, src: &[u8], prefix: &str, out: &mut Vec<(String, String)>) {
    let join = |seg: &str| {
        if prefix.is_empty() {
            seg.to_string()
        } else {
            format!("{prefix}::{seg}")
        }
    };
    match node.kind() {
        "identifier" => {
            let name = node_text(node, src);
            out.push((name.to_string(), join(name)));
        }
        "scoped_identifier" => {
            let full = node_text(node, src);
            let module = join(full);
            if let Some(local) = full.rsplit("::").next() {
                out.push((local.to_string(), module));
            }
        }
        "use_as_clause" => {
            if let (Some(path), Some(alias)) = (
                field_text(node, "path", src),
                field_text(node, "alias", src),
            ) {
                out.push((alias, join(&path)));
            }
        }
        "scoped_use_list" => {
            let base = field_text(node, "path", src).unwrap_or_default();
            let inner = if base.is_empty() {
                prefix.to_string()
            } else {
                join(&base)
            };
            if let Some(list) = node.child_by_field_name("list") {
                for item in named(list) {
                    walk_use(item, src, &inner, out);
                }
            }
        }
        "use_list" => {
            for item in named(node) {
                walk_use(item, src, prefix, out);
            }
        }
        _ => {} // use_wildcard, self, crate, super → nothing to bind
    }
}

fn trim_generics(ty: &str) -> String {
    ty.split_once('<')
        .map(|(base, _)| base)
        .unwrap_or(ty)
        .trim()
        .to_string()
}

// ── routes (axum) ──────────────────────────────────────────────────────────────

const HTTP_METHODS: &[&str] = &[
    "get", "post", "put", "delete", "patch", "head", "options", "trace",
];

/// Walk the whole file for axum route registrations — `.route("<path>", <method
/// chain>)` — recording each `(method, path, handler)`. One call can register
/// several methods (`post(create).get(list)`), so each becomes its own route.
fn collect_routes(node: Node, src: &[u8], out: &mut Vec<RouteDef>) {
    if let Some((path, methods_arg, span)) = route_call(node, src) {
        let mut methods = Vec::new();
        collect_method_handlers(methods_arg, src, &mut methods);
        for (method, handler) in methods {
            out.push(RouteDef {
                method,
                path: path.clone(),
                handler,
                span,
            });
        }
    }
    for child in named(node) {
        collect_routes(child, src, out);
    }
}

/// If `node` is a `.route("<path>", <arg>)` call, its path string, the method-
/// chain argument node, and the call span.
fn route_call<'a>(node: Node<'a>, src: &[u8]) -> Option<(String, Node<'a>, Span)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let func = node.child_by_field_name("function")?;
    if func.kind() != "field_expression" || field_text(func, "field", src)? != "route" {
        return None;
    }
    let named_args = named(node.child_by_field_name("arguments")?);
    let path = string_literal(*named_args.first()?, src)?;
    Some((path, *named_args.get(1)?, span_of(node)))
}

/// The content of a `"..."` string node, or `None` if it isn't a string literal.
fn string_literal(node: Node, src: &[u8]) -> Option<String> {
    if node.kind() != "string_literal" {
        return None;
    }
    let inner = named(node)
        .into_iter()
        .find(|n| n.kind() == "string_content")
        .map(|n| node_text(n, src).to_string());
    Some(inner.unwrap_or_else(|| node_text(node, src).trim_matches('"').to_string()))
}

/// Walk an axum method-router expression — `post(h1).get(h2)` — collecting each
/// `(method, handler)`. Bare `get(h)` and chained `.get(h)` are both handled.
fn collect_method_handlers(node: Node, src: &[u8], out: &mut Vec<(String, Option<String>)>) {
    if node.kind() != "call_expression" {
        return;
    }
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    if func.kind() == "field_expression" {
        // `<receiver>.get(handler)` — a method chained onto an earlier router.
        if let Some(field) = field_text(func, "field", src)
            && HTTP_METHODS.contains(&field.as_str())
        {
            out.push((field, first_arg_name(node, src)));
        }
        if let Some(recv) = func.child_by_field_name("value") {
            collect_method_handlers(recv, src, out);
        }
    } else if let Some(name) = leaf_name(func, src)
        && HTTP_METHODS.contains(&name.as_str())
    {
        // `get(handler)` — a bare method-router constructor.
        out.push((name, first_arg_name(node, src)));
    }
}

/// A leaf callee name: `get` or `routing::get` → `get`.
fn leaf_name(func: Node, src: &[u8]) -> Option<String> {
    match func.kind() {
        "identifier" => Some(node_text(func, src).to_string()),
        "scoped_identifier" => field_text(func, "name", src),
        _ => None,
    }
}

/// The first argument of a call, when it's a plain function name.
fn first_arg_name(call: Node, src: &[u8]) -> Option<String> {
    let first = named(call.child_by_field_name("arguments")?)
        .into_iter()
        .next()?;
    leaf_name(first, src)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn facts(path: &str, source: &str) -> FileFacts {
        let tree = riftr_scan_sitter::parse(source, riftr_scan_sitter::Lang::Rust).expect("parses");
        extract(&SourceFile { path, source }, &tree)
    }

    #[test]
    fn module_prefix_collapses_roots() {
        assert_eq!(module_prefix("src/lib.rs"), "crate");
        assert_eq!(module_prefix("src/foo/bar.rs"), "crate::foo::bar");
        assert_eq!(module_prefix("src/foo/mod.rs"), "crate::foo");
        assert_eq!(module_prefix("a/src/x/y.rs"), "crate::x::y");
    }

    #[test]
    fn extracts_fn_and_type_producers() {
        let f = facts(
            "src/pay.rs",
            "pub fn process_refund() {}\nstruct Ledger;\nfn helper() {}",
        );
        let names: Vec<&str> = f
            .symbols
            .iter()
            .map(|s| s.qualified_name.as_str())
            .collect();
        assert!(names.contains(&"crate::pay::process_refund"));
        assert!(names.contains(&"crate::pay::Ledger"));
        assert!(names.contains(&"crate::pay::helper"));
        let refund = f
            .symbols
            .iter()
            .find(|s| s.name == "process_refund")
            .unwrap();
        assert_eq!(refund.visibility, Visibility::Public);
    }

    #[test]
    fn extracts_method_with_impl_qualifier() {
        let f = facts(
            "src/pay.rs",
            "struct S;\nimpl S { fn charge(&self) { helper(); } }",
        );
        assert!(
            f.symbols.iter().any(
                |s| s.qualified_name == "crate::pay::S::charge" && s.kind == SymbolKind::Method
            )
        );
        // the call inside is attributed to the method
        assert!(
            f.calls
                .iter()
                .any(|c| c.caller == "crate::pay::S::charge" && c.callee == "helper")
        );
    }

    #[test]
    fn resolves_call_module_from_import() {
        let f = facts(
            "src/api.rs",
            "use crate::pay::process_refund;\nfn handle() { process_refund(); }",
        );
        let call = f
            .calls
            .iter()
            .find(|c| c.callee == "process_refund")
            .unwrap();
        assert_eq!(call.module.as_deref(), Some("crate::pay::process_refund"));
    }

    #[test]
    fn extracts_grouped_imports() {
        let f = facts(
            "src/api.rs",
            "use crate::pay::{process_refund, Ledger as L};",
        );
        assert!(
            f.imports
                .iter()
                .any(|i| i.local == "process_refund" && i.module == "crate::pay::process_refund")
        );
        assert!(
            f.imports
                .iter()
                .any(|i| i.local == "L" && i.module == "crate::pay::Ledger")
        );
    }

    #[test]
    fn extracts_outbound_http_calls_through_reqwest_and_ureq() {
        let f = facts(
            "src/client.rs",
            r#"pub async fn charge(id: &str) {
                   let _ = reqwest::get("https://pay.internal/health").await;
                   let url = format!("https://pay.internal/orgs/{id}/charge");
                   let _ = client.post(&url).send().await;
                   let _ = ureq::delete("https://pay.internal/orgs/{}/charge");
                   let _ = client.request(Method::PUT, "/orgs/{}/limits").send();
               }"#,
        );
        let mut got: Vec<(String, String)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.clone(), c.path.clone()))
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                ("DELETE".to_string(), "/orgs/{}/charge".to_string()),
                ("GET".to_string(), "/health".to_string()),
                // `format!` placeholders collapse to `{}`, so this call reaches
                // the same route identity a served `/orgs/:id/charge` mints.
                ("POST".to_string(), "/orgs/{}/charge".to_string()),
                ("PUT".to_string(), "/orgs/{}/limits".to_string()),
            ]
        );
        // every call is attributed to its enclosing symbol
        assert!(
            f.http_calls
                .iter()
                .all(|c| c.caller.as_deref() == Some("crate::client::charge"))
        );
    }

    #[test]
    fn a_verb_named_method_on_a_non_url_argument_is_not_an_http_call() {
        // `get`/`post`/`head` are ordinary method names. Without the receiver's
        // type, only a path-shaped argument distinguishes a request from a map
        // lookup — so everything here must stay out of the graph.
        let f = facts(
            "src/store.rs",
            r#"pub fn lookup(cache: &Cache, list: &[u8], log: &Logger) {
                   let _ = cache.get("session-key");
                   let _ = list.head();
                   log.trace("starting up");
                   let _ = cache.post(payload);
                   let _ = client.get(unknown_variable);
               }"#,
        );
        assert!(
            f.http_calls.is_empty(),
            "no outbound HTTP here, got {:?}",
            f.http_calls
        );
    }

    #[test]
    fn extracts_axum_routes_including_multi_method_chains() {
        let f = facts(
            "src/http.rs",
            r#"pub fn router() -> Router {
                Router::new()
                    .route("/health", get(health))
                    .route("/orgs", post(create_org).get(list_orgs))
                    .route("/orgs/{org_id}", get(show_org))
            }"#,
        );
        let mut got: Vec<(String, String, Option<String>)> = f
            .routes
            .iter()
            .map(|r| (r.method.clone(), r.path.clone(), r.handler.clone()))
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                ("get".into(), "/health".into(), Some("health".into())),
                ("get".into(), "/orgs".into(), Some("list_orgs".into())),
                (
                    "get".into(),
                    "/orgs/{org_id}".into(),
                    Some("show_org".into())
                ),
                ("post".into(), "/orgs".into(), Some("create_org".into())),
            ]
        );
    }
}
