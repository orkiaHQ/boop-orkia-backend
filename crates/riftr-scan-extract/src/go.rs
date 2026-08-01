//! Go extractor. Walks the tree-sitter-go CST and emits producers (functions,
//! methods, types, consts, package-level vars) and consumers (imports, calls).
//!
//! Go groups symbols by directory (all files in a dir share one package), so a
//! symbol's qualified name is directory-derived (`internal/pay/refund.go` →
//! `internal/pay.ProcessRefund`) — stable across the package's files.

use std::collections::HashMap;

use riftr_scan_model::{Span, SymbolKind, Visibility};
use riftr_scan_sitter::{Node, Tree, field_text, node_text};

use crate::{CallRef, FileFacts, HttpCallRef, ImportRef, RouteDef, SourceFile, SymbolDef};

pub fn extract(file: &SourceFile, tree: &Tree) -> FileFacts {
    let mut facts = FileFacts {
        path: file.path.to_string(),
        lang: "go".to_string(),
        ..Default::default()
    };
    let src = file.source.as_bytes();
    let root = tree.root_node();

    // Imports first, so a `pkg.Func()` selector can be keyed on the package's
    // import path.
    let mut import_map: HashMap<String, String> = HashMap::new();
    collect_imports(root, src, &mut facts.imports, &mut import_map);

    let prefix = package_prefix(file.path, &package_name(root, src));
    walk_items(root, src, &prefix, &import_map, &mut facts);

    // Served HTTP routes (gin / chi / echo).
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

/// The declared package name (`package pay` → `pay`), or `""` if absent.
fn package_name(root: Node, src: &[u8]) -> String {
    for child in named(root) {
        if child.kind() == "package_clause" {
            return named(child)
                .first()
                .map(|n| node_text(*n, src).to_string())
                .unwrap_or_default();
        }
    }
    String::new()
}

/// The prefix qualifying every symbol in the file: the directory, which is the
/// package's identity. Root-level files fall back to the package name.
fn package_prefix(path: &str, pkg: &str) -> String {
    match path.rfind('/') {
        Some(i) => path[..i].to_string(),
        None => pkg.to_string(),
    }
}

/// Go visibility is name-cased: an exported symbol starts with an upper-case rune.
fn visibility(name: &str) -> Visibility {
    match name.chars().next() {
        Some(c) if c.is_uppercase() => Visibility::Public,
        _ => Visibility::Private,
    }
}

// ── symbols + calls ──────────────────────────────────────────────────────────

fn walk_items(
    root: Node,
    src: &[u8],
    prefix: &str,
    imports: &HashMap<String, String>,
    facts: &mut FileFacts,
) {
    for child in named(root) {
        match child.kind() {
            "function_declaration" => emit_fn(child, src, prefix, None, None, imports, facts),
            "method_declaration" => {
                let recv = receiver_type(child, src);
                let binding = receiver_name(child, src);
                emit_fn(
                    child,
                    src,
                    prefix,
                    recv.as_deref(),
                    binding.as_deref(),
                    imports,
                    facts,
                );
            }
            "type_declaration" => emit_types(child, src, prefix, facts),
            "const_declaration" => emit_values(child, src, prefix, SymbolKind::Const, facts),
            "var_declaration" => emit_values(child, src, prefix, SymbolKind::Static, facts),
            _ => {}
        }
    }
}

fn qualify(prefix: &str, receiver: Option<&str>, name: &str) -> String {
    match receiver {
        Some(ty) => format!("{prefix}.{ty}.{name}"),
        None => format!("{prefix}.{name}"),
    }
}

/// The receiver type of a method, stripped of a leading `*` (`(l *Ledger)` →
/// `Ledger`), for qualifying the method under its type.
fn receiver_type(node: Node, src: &[u8]) -> Option<String> {
    let list = node.child_by_field_name("receiver")?;
    let param = named(list)
        .into_iter()
        .find(|n| n.kind() == "parameter_declaration")?;
    let ty = param.child_by_field_name("type")?;
    let inner = if ty.kind() == "pointer_type" {
        named(ty).into_iter().next()?
    } else {
        ty
    };
    Some(node_text(inner, src).to_string())
}

/// The *name* a method binds its receiver to (`(l *Ledger)` → `l`), which is
/// what a self-call inside the body actually spells.
///
/// Go has no fixed `self`/`this` keyword — the receiver is an ordinary named
/// parameter — so `l.audit()` is indistinguishable from a call on any other
/// value unless the enclosing method's receiver name is carried down to the call
/// site. Without it every method call in Go stayed unresolved, including the one
/// case the resolver can settle without any type analysis. The name is available
/// right here, next to `receiver_type`.
fn receiver_name(node: Node, src: &[u8]) -> Option<String> {
    let list = node.child_by_field_name("receiver")?;
    let param = named(list)
        .into_iter()
        .find(|n| n.kind() == "parameter_declaration")?;
    let name = param.child_by_field_name("name")?;
    // `func (*Ledger) f()` binds no name, so nothing in the body can be a
    // self-call through it.
    (name.kind() == "identifier").then(|| node_text(name, src).to_string())
}

fn emit_fn(
    node: Node,
    src: &[u8],
    prefix: &str,
    receiver: Option<&str>,
    receiver_binding: Option<&str>,
    imports: &HashMap<String, String>,
    facts: &mut FileFacts,
) {
    let Some(name) = field_text(node, "name", src) else {
        return;
    };
    let kind = if receiver.is_some() {
        SymbolKind::Method
    } else {
        SymbolKind::Fn
    };
    let qualified = qualify(prefix, receiver, &name);
    let vis = visibility(&name);
    facts.symbols.push(SymbolDef {
        name,
        qualified_name: qualified.clone(),
        kind,
        visibility: vis,
        span: span_of(node),
    });
    if let Some(body) = node.child_by_field_name("body") {
        let vars = local_bindings(body, src);
        collect_calls(
            body,
            src,
            imports,
            &qualified,
            receiver_binding,
            &vars,
            facts,
        );
    }
}

/// A `type` declaration holds one or more specs; classify each by its underlying
/// type node (`struct_type`/`interface_type`, else a type alias).
fn emit_types(node: Node, src: &[u8], prefix: &str, facts: &mut FileFacts) {
    for spec in named(node) {
        if !matches!(spec.kind(), "type_spec" | "type_alias") {
            continue;
        }
        let Some(name) = field_text(spec, "name", src) else {
            continue;
        };
        let kind = match spec.child_by_field_name("type").map(|t| t.kind()) {
            Some("struct_type") => SymbolKind::Struct,
            Some("interface_type") => SymbolKind::Interface,
            _ => SymbolKind::TypeAlias,
        };
        facts.symbols.push(SymbolDef {
            qualified_name: qualify(prefix, None, &name),
            visibility: visibility(&name),
            name,
            kind,
            span: span_of(spec),
        });
    }
}

/// A `const`/`var` declaration holds one or more specs, each binding one or more
/// names (`const a, b = ...`); emit a producer per name.
fn emit_values(node: Node, src: &[u8], prefix: &str, kind: SymbolKind, facts: &mut FileFacts) {
    for spec in named(node) {
        if !matches!(spec.kind(), "const_spec" | "var_spec") {
            continue;
        }
        let mut cur = spec.walk();
        for name_node in spec.children_by_field_name("name", &mut cur) {
            let name = node_text(name_node, src).to_string();
            facts.symbols.push(SymbolDef {
                qualified_name: qualify(prefix, None, &name),
                visibility: visibility(&name),
                name,
                kind,
                span: span_of(spec),
            });
        }
    }
}

/// Recurse a body, recording every call site as a consumer of its callee — and,
/// when a call is an outbound HTTP request, as a network consumer of a route.
#[allow(clippy::too_many_arguments)]
fn collect_calls(
    node: Node,
    src: &[u8],
    imports: &HashMap<String, String>,
    caller: &str,
    receiver_binding: Option<&str>,
    vars: &HashMap<String, Node>,
    facts: &mut FileFacts,
) {
    if node.kind() == "call_expression" {
        if let Some(func) = node.child_by_field_name("function") {
            push_call(
                func,
                src,
                imports,
                caller,
                receiver_binding,
                &mut facts.calls,
            );
        }
        if let Some(hc) = http_call(node, src, caller, vars) {
            facts.http_calls.push(hc);
        }
    }
    for child in named(node) {
        collect_calls(child, src, imports, caller, receiver_binding, vars, facts);
    }
}

/// Recognize an outbound HTTP call via net/http: `http.Get/Post/Head/PostForm(
/// url, ...)` (the function names the verb) or `http.NewRequest(method, url,
/// ...)` / `http.NewRequestWithContext(ctx, method, url, ...)` (verb as a string
/// argument). The URL may be a string literal or a `fmt.Sprintf` whose verbs
/// reduce to `{}`. `None` otherwise.
fn http_call(
    call: Node,
    src: &[u8],
    caller: &str,
    vars: &HashMap<String, Node>,
) -> Option<HttpCallRef> {
    let func = call.child_by_field_name("function")?;
    if func.kind() != "selector_expression" {
        return None;
    }
    let obj = func.child_by_field_name("operand")?;
    let args = named(call.child_by_field_name("arguments")?);

    // Instance client on an opaque receiver: `client.Get(url)` on an
    // `*http.Client`. The receiver isn't `http`, so require a verb-named method
    // *and* a path-shaped URL to keep `cache.Get("k")` out. `http.*` calls fall
    // through to the exhaustive match below.
    let is_http_pkg = obj.kind() == "identifier" && node_text(obj, src) == "http";
    if !is_http_pkg {
        let method = match field_text(func, "field", src)?.as_str() {
            "Get" => "GET",
            "Post" | "PostForm" => "POST",
            "Head" => "HEAD",
            _ => return None,
        };
        let raw = go_url(*args.first()?, src, vars)?;
        let (host, path) = crate::split_url(&raw).filter(|(_, p)| p.starts_with('/'))?;
        return Some(HttpCallRef {
            method: method.to_string(),
            path,
            caller: Some(caller.to_string()),
            span: span_of(call),
            host,
        });
    }

    let (method, url_node) = match field_text(func, "field", src)?.as_str() {
        "Get" => ("GET".to_string(), *args.first()?),
        "Post" | "PostForm" => ("POST".to_string(), *args.first()?),
        "Head" => ("HEAD".to_string(), *args.first()?),
        "NewRequest" => (verb_arg(*args.first()?, src)?, *args.get(1)?),
        "NewRequestWithContext" => (verb_arg(*args.get(1)?, src)?, *args.get(2)?),
        _ => return None,
    };
    let (host, path) = crate::split_url(&go_url(url_node, src, vars)?)?;
    Some(HttpCallRef {
        method,
        path,
        caller: Some(caller.to_string()),
        span: span_of(call),
        host,
    })
}

/// A request URL as a route-matchable string: a string literal, a
/// `fmt.Sprintf(format, ...)` whose format verbs collapse to `{}`, a `+`
/// concatenation whose literal parts are kept and other operands collapse to
/// `{}`, or a local variable resolved to its assigned expression through `vars`.
/// So `fmt.Sprintf("http://svc/orgs/%s/members", id)` yields `/orgs/{}/members`,
/// the same identity a served `:id` route normalizes to.
fn go_url(node: Node, src: &[u8], vars: &HashMap<String, Node>) -> Option<String> {
    go_url_at(node, src, vars, 0)
}

/// `go_url` with a resolution depth guard, so a `url := other` chain (or a
/// pathological `x := x`) can't recurse without bound.
fn go_url_at(node: Node, src: &[u8], vars: &HashMap<String, Node>, depth: u8) -> Option<String> {
    if let Some(s) = go_string(node, src) {
        return Some(s);
    }
    match node.kind() {
        "identifier" if depth < 4 => {
            let bound = vars.get(node_text(node, src))?;
            go_url_at(*bound, src, vars, depth + 1)
        }
        "binary_expression" if field_text(node, "operator", src).as_deref() == Some("+") => {
            let left = node.child_by_field_name("left")?;
            let right = node.child_by_field_name("right")?;
            Some(format!(
                "{}{}",
                go_url_at(left, src, vars, depth).unwrap_or_else(|| "{}".to_string()),
                go_url_at(right, src, vars, depth).unwrap_or_else(|| "{}".to_string()),
            ))
        }
        "call_expression" => {
            let func = node.child_by_field_name("function")?;
            if func.kind() != "selector_expression" || field_text(func, "field", src)? != "Sprintf"
            {
                return None;
            }
            let args = named(node.child_by_field_name("arguments")?);
            Some(sprintf_verbs(&go_string(*args.first()?, src)?))
        }
        _ => None,
    }
}

/// The local variable bindings of a function body: each name assigned once maps to
/// its right-hand expression, so a URL passed as a bare identifier can be resolved
/// back to the literal / `Sprintf` / concatenation it came from. Covers `:=`,
/// `=`, and `var x = …`; positionally pairs names with values in multi-assignments
/// (`req, err := http.NewRequest(…)`).
fn local_bindings<'t>(body: Node<'t>, src: &[u8]) -> HashMap<String, Node<'t>> {
    let mut vars = HashMap::new();
    collect_bindings(body, src, &mut vars);
    vars
}

fn collect_bindings<'t>(node: Node<'t>, src: &[u8], vars: &mut HashMap<String, Node<'t>>) {
    match node.kind() {
        "short_var_declaration" | "assignment_statement" => {
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                let names = named(left);
                let values = named(right);
                if names.len() == values.len() {
                    for (name, value) in names.iter().zip(values.iter()) {
                        if name.kind() == "identifier" {
                            vars.insert(node_text(*name, src).to_string(), *value);
                        }
                    }
                }
            }
        }
        "var_spec" => {
            if let (Some(name), Some(value)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) {
                if let Some(v) = named(value).first() {
                    vars.insert(node_text(name, src).to_string(), *v);
                }
            }
        }
        _ => {}
    }
    for child in named(node) {
        collect_bindings(child, src, vars);
    }
}

/// A Go format string with each verb (`%`, optional flags/width/precision, then a
/// letter) reduced to `{}`; an escaped `%%` becomes a literal `%`.
fn sprintf_verbs(fmt: &str) -> String {
    let mut out = String::new();
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        if chars.peek() == Some(&'%') {
            out.push('%');
            chars.next();
            continue;
        }
        for n in chars.by_ref() {
            if n.is_ascii_alphabetic() {
                break;
            }
        }
        out.push_str("{}");
    }
    out
}

/// A string-literal argument read as an uppercased HTTP verb, when it is one.
fn verb_arg(node: Node, src: &[u8]) -> Option<String> {
    let verb = go_string(node, src)?.to_uppercase();
    HTTP_METHODS.contains(&verb.as_str()).then_some(verb)
}

/// Classify a call site's callee. A bare `identifier` is a same-package call; a
/// `selector` is either a package-qualified call (operand is an imported package)
/// or a method call on a value (needs type info the resolver lacks here).
fn push_call(
    func: Node,
    src: &[u8],
    imports: &HashMap<String, String>,
    caller: &str,
    receiver_binding: Option<&str>,
    out: &mut Vec<CallRef>,
) {
    match func.kind() {
        "identifier" => out.push(CallRef {
            caller: caller.to_string(),
            callee: node_text(func, src).to_string(),
            module: None,
            is_method: false,
            on_self: false,
        }),
        "selector_expression" => {
            let Some(callee) = field_text(func, "field", src) else {
                return;
            };
            let operand = func
                .child_by_field_name("operand")
                .filter(|o| o.kind() == "identifier");
            let pkg = operand.and_then(|o| imports.get(node_text(o, src)));
            // `l.audit()` inside `func (l *Ledger) charge()`: the receiver is an
            // ordinary named parameter in Go, so the only way to know the call is
            // on the method's own type is to carry the binding down from the
            // declaration. A local variable shadowing the receiver name would be
            // read as a self-call, which is why the resolver still checks that
            // the enclosing type really defines the callee before drawing an
            // edge — no type analysis, and no guess either.
            let on_self = pkg.is_none()
                && receiver_binding
                    .zip(operand)
                    .is_some_and(|(binding, o)| node_text(o, src) == binding);
            out.push(CallRef {
                caller: caller.to_string(),
                module: pkg.map(|path| format!("{path}.{callee}")),
                is_method: pkg.is_none() && !on_self,
                on_self,
                callee,
            });
        }
        _ => {}
    }
}

// ── routes (gin / chi / echo) ──────────────────────────────────────────────────

const HTTP_METHODS: &[&str] = &["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

/// Walk the file for HTTP route registrations on a router or group value. Two
/// shapes cover gin, chi and echo: `r.GET("/path", h)` / `r.Get("/path", h)`
/// (the method names the verb) and `r.Handle("GET", "/path", h)` /
/// `r.Method("GET", "/path", h)` (the verb is the first string argument).
fn collect_routes(node: Node, src: &[u8], out: &mut Vec<RouteDef>) {
    if let Some((method, path, handler, span)) = route_call(node, src) {
        out.push(RouteDef {
            method,
            path,
            handler,
            span,
        });
    }
    for child in named(node) {
        collect_routes(child, src, out);
    }
}

/// If `node` is a router route registration, its `(method, path, handler,
/// span)`. Only paths beginning with `/` count, which keeps unrelated
/// `.Get("key")`-style calls out.
///
/// The handler is the named function the registration dispatches to. Go used to
/// leave it `None` unconditionally, which — with Python doing the same — made
/// `RouteDef::handler` a field two languages filled in and two did not, and that
/// nothing read.
fn route_call(node: Node, src: &[u8]) -> Option<(String, String, Option<String>, Span)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let func = node.child_by_field_name("function")?;
    if func.kind() != "selector_expression" {
        return None;
    }
    let field = field_text(func, "field", src)?;
    let args = named(node.child_by_field_name("arguments")?);

    // Verb-named method: `r.GET("/path", ...)` / chi's `r.Get("/path", ...)`.
    let verb = field.to_uppercase();
    if HTTP_METHODS.contains(&verb.as_str()) {
        let path = go_string(*args.first()?, src).filter(|p| p.starts_with('/'))?;
        return Some((verb, path, handler_arg(args.get(1), src), span_of(node)));
    }

    // Verb-as-argument: `r.Handle("GET", "/path", ...)` / `r.Method(...)`.
    if matches!(field.as_str(), "Handle" | "Method" | "MethodFunc") {
        let verb = go_string(*args.first()?, src)?.to_uppercase();
        if !HTTP_METHODS.contains(&verb.as_str()) {
            return None;
        }
        let path = go_string(*args.get(1)?, src).filter(|p| p.starts_with('/'))?;
        return Some((verb, path, handler_arg(args.get(2), src), span_of(node)));
    }
    None
}

/// The name of the function a registration dispatches to, when the argument is
/// one this file can name: a bare `handleCharge`, a method value
/// `h.HandleCharge`, or `http.HandlerFunc(handleCharge)`. An inline closure has
/// no name to resolve, and a wrapped handler (`mw(Auth(h))`) names a middleware
/// rather than the handler, so both yield `None` — the route is still recorded,
/// it simply has no symbol to point at.
fn handler_arg(node: Option<&Node>, src: &[u8]) -> Option<String> {
    let node = *node?;
    match node.kind() {
        "identifier" => Some(node_text(node, src).to_string()),
        "selector_expression" => field_text(node, "field", src),
        // `http.HandlerFunc(h)` — a conversion around the real handler.
        "call_expression" => {
            let func = node.child_by_field_name("function")?;
            if field_text(func, "field", src).as_deref() != Some("HandlerFunc") {
                return None;
            }
            handler_arg(named(node.child_by_field_name("arguments")?).first(), src)
        }
        _ => None,
    }
}

/// The content of a Go string literal (interpreted `"..."` or raw `` `...` ``),
/// or `None` for any other node.
fn go_string(node: Node, src: &[u8]) -> Option<String> {
    if !matches!(
        node.kind(),
        "interpreted_string_literal" | "raw_string_literal"
    ) {
        return None;
    }
    Some(
        named(node)
            .first()
            .map(|n| node_text(*n, src).to_string())
            .unwrap_or_else(|| node_text(node, src).trim_matches(['"', '`']).to_string()),
    )
}

// ── imports ──────────────────────────────────────────────────────────────────

fn collect_imports(
    root: Node,
    src: &[u8],
    out: &mut Vec<ImportRef>,
    map: &mut HashMap<String, String>,
) {
    for child in named(root) {
        if child.kind() != "import_declaration" {
            continue;
        }
        // A declaration wraps either a single `import_spec` or a spec list.
        for node in named(child) {
            let specs = if node.kind() == "import_spec_list" {
                named(node)
            } else {
                vec![node]
            };
            for spec in specs.into_iter().filter(|n| n.kind() == "import_spec") {
                if let Some((local, module)) = import_binding(spec, src) {
                    map.entry(local.clone()).or_insert_with(|| module.clone());
                    out.push(ImportRef { local, module });
                }
            }
        }
    }
}

/// The local name and import path an `import_spec` binds. Skips `.` (dot) and `_`
/// (blank) imports, which bind no usable package name. The local name defaults to
/// the path's last segment.
fn import_binding(spec: Node, src: &[u8]) -> Option<(String, String)> {
    let path_node = spec.child_by_field_name("path")?;
    let content = named(path_node)
        .first()
        .map(|n| node_text(*n, src).to_string())
        .unwrap_or_default();
    if content.is_empty() {
        return None;
    }
    let local = match spec
        .child_by_field_name("name")
        .map(|n| node_text(n, src).to_string())
    {
        Some(n) if n == "." || n == "_" => return None,
        Some(n) => n,
        None => content.rsplit('/').next().unwrap_or(&content).to_string(),
    };
    Some((local, content))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn facts(path: &str, source: &str) -> FileFacts {
        let tree = riftr_scan_sitter::parse(source, riftr_scan_sitter::Lang::Go).expect("parses");
        extract(&SourceFile { path, source }, &tree)
    }

    #[test]
    fn package_prefix_is_directory() {
        assert_eq!(
            package_prefix("internal/pay/refund.go", "pay"),
            "internal/pay"
        );
        assert_eq!(package_prefix("main.go", "main"), "main");
    }

    #[test]
    fn extracts_func_type_and_method_producers() {
        let f = facts(
            "internal/pay/pay.go",
            "package pay\ntype Ledger struct{ n int }\nfunc (l *Ledger) Charge() {}\nfunc ProcessRefund() {}\nfunc helper() {}",
        );
        let names: Vec<&str> = f
            .symbols
            .iter()
            .map(|s| s.qualified_name.as_str())
            .collect();
        assert!(names.contains(&"internal/pay.Ledger"));
        assert!(names.contains(&"internal/pay.Ledger.Charge"));
        assert!(names.contains(&"internal/pay.ProcessRefund"));
        assert!(names.contains(&"internal/pay.helper"));

        let charge = f.symbols.iter().find(|s| s.name == "Charge").unwrap();
        assert_eq!(charge.kind, SymbolKind::Method);
        let refund = f
            .symbols
            .iter()
            .find(|s| s.name == "ProcessRefund")
            .unwrap();
        assert_eq!(refund.visibility, Visibility::Public);
        let helper = f.symbols.iter().find(|s| s.name == "helper").unwrap();
        assert_eq!(helper.visibility, Visibility::Private);
    }

    #[test]
    fn classifies_interface_and_const_and_var() {
        let f = facts(
            "svc/svc.go",
            "package svc\ntype Doer interface{ Do() }\nconst Rate = 3\nvar Total int",
        );
        let kind = |n: &str| f.symbols.iter().find(|s| s.name == n).map(|s| s.kind);
        assert_eq!(kind("Doer"), Some(SymbolKind::Interface));
        assert_eq!(kind("Rate"), Some(SymbolKind::Const));
        assert_eq!(kind("Total"), Some(SymbolKind::Static));
    }

    #[test]
    fn same_package_call_has_no_module() {
        let f = facts("svc/svc.go", "package svc\nfunc a() { b() }\nfunc b() {}");
        let call = f.calls.iter().find(|c| c.callee == "b").unwrap();
        assert_eq!(call.caller, "svc.a");
        assert_eq!(call.module, None);
        assert!(!call.is_method);
    }

    #[test]
    fn package_call_keys_on_import_path() {
        let f = facts(
            "svc/svc.go",
            "package svc\nimport \"github.com/x/pay\"\nfunc a() { pay.Refund() }",
        );
        let call = f.calls.iter().find(|c| c.callee == "Refund").unwrap();
        assert_eq!(call.module.as_deref(), Some("github.com/x/pay.Refund"));
        assert!(!call.is_method);
    }

    #[test]
    fn a_call_on_the_methods_own_receiver_is_a_self_call() {
        // Go names its receiver instead of reserving a keyword, so `l.audit()`
        // looks exactly like a call on any other value — and every method call
        // in Go was therefore abandoned unresolved, including the one case the
        // resolver can settle with no type analysis at all. The receiver's name
        // is right there on the declaration.
        let f = facts(
            "internal/pay/pay.go",
            "package pay\n\
             type Ledger struct{}\n\
             func (l *Ledger) Charge() { l.audit() }\n\
             func (l Ledger) audit() {}",
        );
        let call = f.calls.iter().find(|c| c.callee == "audit").unwrap();
        assert_eq!(call.caller, "internal/pay.Ledger.Charge");
        assert!(call.on_self, "`l` is this method's own receiver");
        assert!(
            !call.is_method,
            "a self-call is not the unresolvable kind of method call"
        );
    }

    #[test]
    fn a_call_on_any_other_value_is_not_a_self_call() {
        // The receiver name is a *binding*, not a convention: a call on a
        // different value in the same method must stay unresolved, and a method
        // that binds no receiver name at all has nothing to match.
        let f = facts(
            "internal/pay/pay.go",
            "package pay\n\
             type Ledger struct{}\n\
             func (l *Ledger) Charge(other *Ledger) { other.audit() }\n\
             func (*Ledger) Settle(l *Ledger) { l.audit() }",
        );
        for callee in ["audit"] {
            for call in f.calls.iter().filter(|c| c.callee == callee) {
                assert!(
                    !call.on_self,
                    "{} is not a call on its method's own receiver",
                    call.caller
                );
                assert!(call.is_method);
            }
        }
        assert_eq!(f.calls.iter().filter(|c| c.callee == "audit").count(), 2);
    }

    #[test]
    fn value_method_call_is_marked_method() {
        let f = facts("svc/svc.go", "package svc\nfunc a(l Ledger) { l.Charge() }");
        let call = f.calls.iter().find(|c| c.callee == "Charge").unwrap();
        assert!(call.is_method);
        assert_eq!(call.module, None);
    }

    #[test]
    fn extracts_gin_chi_echo_routes() {
        let f = facts(
            "internal/api/server.go",
            "package api\nfunc setup(r *gin.Engine) {\n\
               r.GET(\"/orgs\", listOrgs)\n\
               r.POST(\"/orgs/:id/repos\", addRepo)\n\
               r.Get(\"/health\", health)\n\
               r.Handle(\"DELETE\", \"/orgs/:id\", delOrg)\n\
               cache.Get(\"some-key\")\n\
             }",
        );
        let routes: Vec<(&str, &str)> = f
            .routes
            .iter()
            .map(|r| (r.method.as_str(), r.path.as_str()))
            .collect();
        assert!(routes.contains(&("GET", "/orgs")), "{routes:?}");
        assert!(routes.contains(&("POST", "/orgs/:id/repos")), "{routes:?}");
        assert!(routes.contains(&("GET", "/health")), "{routes:?}");
        assert!(routes.contains(&("DELETE", "/orgs/:id")), "{routes:?}");
        // `cache.Get("some-key")` is not a route: its path lacks a leading `/`.
        assert!(!routes.iter().any(|(_, p)| *p == "some-key"), "{routes:?}");
    }

    #[test]
    fn extracts_net_http_client_calls() {
        let f = facts(
            "internal/client/client.go",
            "package client\nfunc fetch() {\n\
               http.Get(\"http://svc/orgs\")\n\
               http.Post(\"/orgs\", \"application/json\", nil)\n\
               http.NewRequest(\"DELETE\", \"/orgs/42\", nil)\n\
             }",
        );
        let calls: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert!(calls.contains(&("GET", "/orgs")), "{calls:?}"); // host stripped
        assert!(calls.contains(&("POST", "/orgs")), "{calls:?}");
        assert!(calls.contains(&("DELETE", "/orgs/42")), "{calls:?}");
    }

    #[test]
    fn extracts_sprintf_constructed_client_urls() {
        let f = facts(
            "internal/client/client.go",
            "package client\nfunc fetch(id int, name string) {\n\
               http.Get(fmt.Sprintf(\"http://svc/orgs/%d/members\", id))\n\
               http.NewRequest(\"GET\", fmt.Sprintf(\"/orgs/%03d/%s\", id, name), nil)\n\
             }",
        );
        let calls: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert!(calls.contains(&("GET", "/orgs/{}/members")), "{calls:?}");
        assert!(calls.contains(&("GET", "/orgs/{}/{}")), "{calls:?}");
    }

    #[test]
    fn extracts_instance_client_calls_and_ignores_non_http_getters() {
        let f = facts(
            "internal/client/client.go",
            "package client\nfunc fetch(c *http.Client, cache Cache) {\n\
               c.Get(\"http://svc/orgs\")\n\
               c.Post(\"/pay/charge\", \"application/json\", nil)\n\
               cache.Get(\"some-key\")\n\
             }",
        );
        let calls: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert!(calls.contains(&("GET", "/orgs")), "{calls:?}");
        assert!(calls.contains(&("POST", "/pay/charge")), "{calls:?}");
        // `cache.Get("some-key")` lacks a leading slash → not HTTP.
        assert_eq!(f.http_calls.len(), 2, "{calls:?}");
    }

    #[test]
    fn resolves_url_from_a_local_variable() {
        // The URL is bound to a variable — a literal, a `Sprintf`, and a `+`
        // concatenation — then passed to the request call by name.
        let f = facts(
            "internal/client/client.go",
            "package client\nfunc fetch(id int) {\n\
               url := \"/orgs/list\"\n\
               http.Get(url)\n\
               u2 := fmt.Sprintf(\"/orgs/%d/members\", id)\n\
               http.Get(u2)\n\
               u3 := \"/repos/\" + strconv.Itoa(id)\n\
               http.Get(u3)\n\
             }",
        );
        let calls: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert!(calls.contains(&("GET", "/orgs/list")), "{calls:?}");
        assert!(calls.contains(&("GET", "/orgs/{}/members")), "{calls:?}");
        assert!(calls.contains(&("GET", "/repos/{}")), "{calls:?}");
    }

    #[test]
    fn resolves_new_request_url_from_a_variable_used_by_do() {
        // The `http.Client.Do(req)` idiom: the route is carried by the separate
        // `http.NewRequest`, whose URL is a variable. It's captured once, at the
        // NewRequest site; `Do(req)` adds no duplicate.
        let f = facts(
            "internal/client/client.go",
            "package client\nfunc fetch(c *http.Client, id int) {\n\
               url := fmt.Sprintf(\"/orgs/%d\", id)\n\
               req, _ := http.NewRequest(\"GET\", url, nil)\n\
               c.Do(req)\n\
             }",
        );
        let calls: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert_eq!(calls, vec![("GET", "/orgs/{}")], "{calls:?}");
    }

    #[test]
    fn aliased_import_binds_alias() {
        let f = facts(
            "svc/svc.go",
            "package svc\nimport p \"github.com/x/pay\"\nfunc a() { p.Refund() }",
        );
        assert!(
            f.imports
                .iter()
                .any(|i| i.local == "p" && i.module == "github.com/x/pay")
        );
        let call = f.calls.iter().find(|c| c.callee == "Refund").unwrap();
        assert_eq!(call.module.as_deref(), Some("github.com/x/pay.Refund"));
    }
}
