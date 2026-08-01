//! Python extractor. Walks the tree-sitter-python CST and emits producers
//! (functions, classes + methods, module-level constants) and consumers
//! (imports, calls).
//!
//! A module's identity is its file path without extension (`src/pay/refund.py` →
//! `src/pay/refund`), with a package's `__init__.py` collapsing to its directory.
//! Relative imports (`from .pay import f`) resolve against the file's package and
//! absolute dotted imports (`from svc.core import f`) map dots to a path, so both
//! bind `f` to an in-repo qualified name when the target lives in the repo.

use std::collections::HashMap;

use riftr_scan_model::{Span, SymbolKind, Visibility};
use riftr_scan_sitter::{Node, Tree, field_text, node_text};

use crate::{CallRef, FileFacts, HttpCallRef, ImportRef, RouteDef, SourceFile, SymbolDef};

/// Resolved import bindings: names from `from X import a` and namespaces from
/// `import X` / `import X as ns`, both mapped to in-repo module paths.
#[derive(Default)]
struct Imports {
    named: HashMap<String, String>,
    ns: HashMap<String, String>,
}

struct Ctx<'a> {
    module: &'a str,
    imports: &'a Imports,
}

pub fn extract(file: &SourceFile, tree: &Tree) -> FileFacts {
    let mut facts = FileFacts {
        path: file.path.to_string(),
        lang: "python".to_string(),
        ..Default::default()
    };
    let src = file.source.as_bytes();
    let root = tree.root_node();

    let mut imports = Imports::default();
    collect_imports(root, src, file.path, &mut facts.imports, &mut imports);

    let module = module_prefix(file.path);
    let ctx = Ctx {
        module: &module,
        imports: &imports,
    };
    walk_items(root, src, &ctx, &mut facts);

    // Served HTTP routes (Flask / FastAPI decorators).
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

/// A file's module identity: path minus extension, with a package's `__init__`
/// collapsing to its directory (`pkg/__init__.py` → `pkg`).
fn module_prefix(path: &str) -> String {
    let stem = path
        .strip_suffix(".pyi")
        .or_else(|| path.strip_suffix(".py"))
        .unwrap_or(path);
    match stem.rsplit_once('/') {
        Some((dir, "__init__")) => dir.to_string(),
        None if stem == "__init__" => String::new(),
        _ => stem.to_string(),
    }
}

/// The directory holding a file (`src/svc/api.py` → `src/svc`).
fn parent_dir(path: &str) -> &str {
    path.rsplit_once('/').map(|(d, _)| d).unwrap_or("")
}

/// Resolve a relative import to an in-repo module path. `level` is the leading
/// dot count (1 = the file's own package/dir), `dotted` the module after the dots.
///
/// `None` when the dots walk above the scan root: `from ....pay import refund` in
/// `src/svc/api.py` names a package outside anything this scan can see. Saturating
/// at the root instead would silently rewrite it as the root's own `pay`, which is
/// a different module — and a scan root below the project root (a subdirectory, an
/// editable install) makes that an everyday occurrence, not a pathological one.
fn resolve_relative(from_path: &str, level: usize, dotted: &str) -> Option<String> {
    let dir = parent_dir(from_path);
    let mut segs: Vec<&str> = if dir.is_empty() {
        Vec::new()
    } else {
        dir.split('/').collect()
    };
    for _ in 1..level {
        segs.pop()?;
    }
    for part in dotted.split('.').filter(|s| !s.is_empty()) {
        segs.push(part);
    }
    Some(segs.join("/"))
}

/// Python name-cased visibility: a leading underscore marks a private symbol.
fn visibility(name: &str) -> Visibility {
    if name.starts_with('_') {
        Visibility::Private
    } else {
        Visibility::Public
    }
}

// ── symbols + calls ──────────────────────────────────────────────────────────

fn walk_items(root: Node, src: &[u8], ctx: &Ctx, facts: &mut FileFacts) {
    for child in named(root) {
        emit_item(child, src, ctx, facts);
    }
}

fn emit_item(node: Node, src: &[u8], ctx: &Ctx, facts: &mut FileFacts) {
    match node.kind() {
        "function_definition" => emit_fn(node, src, ctx, None, facts),
        "class_definition" => emit_class(node, src, ctx, facts),
        // A decorated `def`/`class`: unwrap and emit the definition it wraps.
        "decorated_definition" => {
            if let Some(def) = node.child_by_field_name("definition") {
                emit_item(def, src, ctx, facts);
            }
        }
        "expression_statement" => emit_module_const(node, src, ctx, facts),
        _ => {}
    }
}

/// `{module}.{name}` or, for a class member, `{module}.{Class}.{name}`.
fn qualify(module: &str, class: Option<&str>, name: &str) -> String {
    match class {
        Some(c) => format!("{module}.{c}.{name}"),
        None => format!("{module}.{name}"),
    }
}

fn emit_fn(node: Node, src: &[u8], ctx: &Ctx, class: Option<&str>, facts: &mut FileFacts) {
    let Some(name) = field_text(node, "name", src) else {
        return;
    };
    let kind = if class.is_some() {
        SymbolKind::Method
    } else {
        SymbolKind::Fn
    };
    let qualified = qualify(ctx.module, class, &name);
    facts.symbols.push(SymbolDef {
        visibility: visibility(&name),
        name,
        qualified_name: qualified.clone(),
        kind,
        span: span_of(node),
    });
    if let Some(body) = node.child_by_field_name("body") {
        collect_calls(body, src, ctx.imports, &qualified, facts);
    }
}

fn emit_class(node: Node, src: &[u8], ctx: &Ctx, facts: &mut FileFacts) {
    let Some(name) = field_text(node, "name", src) else {
        return;
    };
    facts.symbols.push(SymbolDef {
        qualified_name: qualify(ctx.module, None, &name),
        visibility: visibility(&name),
        name: name.clone(),
        kind: SymbolKind::Class,
        span: span_of(node),
    });
    let Some(body) = node.child_by_field_name("body") else {
        return;
    };
    for member in named(body) {
        let def = if member.kind() == "decorated_definition" {
            member.child_by_field_name("definition")
        } else {
            Some(member)
        };
        if let Some(def) = def
            && def.kind() == "function_definition"
        {
            emit_fn(def, src, ctx, Some(&name), facts);
        }
    }
}

/// A module-level `NAME = ...` binding is a constant producer. Tuple targets and
/// non-identifier assignment targets are skipped.
fn emit_module_const(node: Node, src: &[u8], ctx: &Ctx, facts: &mut FileFacts) {
    let Some(assign) = named(node).into_iter().find(|n| n.kind() == "assignment") else {
        return;
    };
    let Some(left) = assign.child_by_field_name("left") else {
        return;
    };
    if left.kind() != "identifier" {
        return;
    }
    let name = node_text(left, src).to_string();
    facts.symbols.push(SymbolDef {
        qualified_name: qualify(ctx.module, None, &name),
        visibility: visibility(&name),
        name,
        kind: SymbolKind::Const,
        span: span_of(node),
    });
}

/// Recurse a body, recording every call site as a consumer of its callee — and,
/// when a call is an outbound HTTP request, as a network consumer of a route.
fn collect_calls(node: Node, src: &[u8], imports: &Imports, caller: &str, facts: &mut FileFacts) {
    if node.kind() == "call" {
        if let Some(func) = node.child_by_field_name("function") {
            push_call(func, src, imports, caller, &mut facts.calls);
        }
        if let Some(hc) = http_call(node, src, caller) {
            facts.http_calls.push(hc);
        }
    }
    for child in named(node) {
        collect_calls(child, src, imports, caller, facts);
    }
}

/// Recognize an outbound HTTP call via `requests`/`httpx`: `requests.get(url)` …
/// (the attribute names the verb) or `requests.request("GET", url)` (verb as the
/// first argument). Handles f-string URLs (interpolations collapse to `{}`).
/// `None` otherwise.
fn http_call(call: Node, src: &[u8], caller: &str) -> Option<HttpCallRef> {
    let func = call.child_by_field_name("function")?;
    if func.kind() != "attribute" {
        return None;
    }
    let obj = func.child_by_field_name("object")?;
    let attr = field_text(func, "attribute", src)?;
    let positional: Vec<Node> = named(call.child_by_field_name("arguments")?)
        .into_iter()
        .filter(|n| n.kind() != "keyword_argument")
        .collect();

    // Instance/attribute client on an opaque receiver: `self.session.get('/x')`,
    // or a bare client variable (`session.get('/x')`). Require an HTTP-verb method
    // *and* a path-shaped URL, so `cache.get('key')` stays out; bare receivers are
    // further restricted to conventional client names, so `d.get('/k')` on a plain
    // dict stays out too. A literal `requests`/`httpx` receiver is handled below.
    let verb = attr.to_uppercase();
    if client_receiver(obj, src) && HTTP_METHODS.contains(&verb.as_str()) {
        let (host, path) =
            py_url_path(*positional.first()?, src).filter(|(_, p)| p.starts_with('/'))?;
        return Some(HttpCallRef {
            method: verb,
            path,
            caller: Some(caller.to_string()),
            span: span_of(call),
            host,
        });
    }
    if obj.kind() != "identifier" || !matches!(node_text(obj, src), "requests" | "httpx") {
        return None;
    }

    let (method, url_node) = if HTTP_METHODS.contains(&verb.as_str()) {
        (verb, *positional.first()?)
    } else if attr == "request" {
        let v = py_string(*positional.first()?, src)?.to_uppercase();
        if !HTTP_METHODS.contains(&v.as_str()) {
            return None;
        }
        (v, *positional.get(1)?)
    } else {
        return None;
    };
    let (host, path) = py_url_path(url_node, src)?;
    Some(HttpCallRef {
        method,
        path,
        caller: Some(caller.to_string()),
        span: span_of(call),
        host,
    })
}

/// Whether a request receiver looks like an HTTP client: any attribute receiver
/// (`self.session`, `self.api`), or a bare variable with a conventional client
/// name (`session`, `client`, `http`, `api`, `conn`, or a `*_session`/`*_client`
/// name). A bare identifier outside this set is treated as a plain value. Bare
/// `requests`/`httpx` are intentionally excluded here — they flow to the dedicated
/// namespace branch, which also handles their `request(verb, url)` form.
fn client_receiver(obj: Node, src: &[u8]) -> bool {
    if obj.kind() != "identifier" {
        return true;
    }
    let name = node_text(obj, src).to_ascii_lowercase();
    matches!(
        name.as_str(),
        "session" | "client" | "http" | "api" | "conn" | "sess"
    ) || name.ends_with("_session")
        || name.ends_with("_client")
        || name.ends_with("_api")
}

/// A request URL argument reduced to a route path: a plain string, an f-string
/// whose `{...}` interpolations collapse to `{}`, a `+`-concatenation whose
/// literal parts are kept and other operands collapse to `{}`, or a
/// `urljoin(base, path)` call reduced to its final path argument. `None` for a
/// bare variable or any other expression.
fn py_url_path(node: Node, src: &[u8]) -> Option<(Option<String>, String)> {
    crate::split_url(&py_url_raw(node, src)?)
}

/// The raw path text of a URL expression before host/query cleanup.
fn py_url_raw(node: Node, src: &[u8]) -> Option<String> {
    match node.kind() {
        "string" => {
            let mut raw = String::new();
            for child in named(node) {
                match child.kind() {
                    "string_content" => raw.push_str(node_text(child, src)),
                    "interpolation" => raw.push_str("{}"),
                    _ => {} // string_start / string_end
                }
            }
            Some(raw)
        }
        "binary_operator" if field_text(node, "operator", src).as_deref() == Some("+") => {
            let left = node.child_by_field_name("left")?;
            let right = node.child_by_field_name("right")?;
            Some(format!(
                "{}{}",
                py_url_raw(left, src).unwrap_or_else(|| "{}".to_string()),
                py_url_raw(right, src).unwrap_or_else(|| "{}".to_string()),
            ))
        }
        // `urljoin(base, path)` resolves `path` against `base`; the request path is
        // carried by the last argument, so read it and drop the base.
        "call" => {
            let f = node.child_by_field_name("function")?;
            if !node_text(f, src).rsplit('.').next()?.eq("urljoin") {
                return None;
            }
            let args: Vec<Node> = named(node.child_by_field_name("arguments")?)
                .into_iter()
                .filter(|n| n.kind() != "keyword_argument")
                .collect();
            py_url_raw(*args.last()?, src)
        }
        _ => None,
    }
}

/// Classify a call site. A bare `identifier` may be a `from`-imported name; an
/// `attribute` whose object is an imported name/namespace is a qualified call
/// into that module; any other attribute call is on a value (`self.x()`).
fn push_call(func: Node, src: &[u8], imports: &Imports, caller: &str, out: &mut Vec<CallRef>) {
    match func.kind() {
        "identifier" => {
            let callee = node_text(func, src).to_string();
            let module = imports.named.get(&callee).cloned();
            out.push(CallRef {
                caller: caller.to_string(),
                callee,
                module,
                is_method: false,
                on_self: false,
            });
        }
        "attribute" => {
            let Some(callee) = field_text(func, "attribute", src) else {
                return;
            };
            let object = func.child_by_field_name("object");
            let base = object.filter(|o| o.kind() == "identifier").and_then(|o| {
                let name = node_text(o, src);
                imports.ns.get(name).or_else(|| imports.named.get(name))
            });
            out.push(CallRef {
                caller: caller.to_string(),
                module: base.map(|m| format!("{m}.{callee}")),
                is_method: base.is_none(),
                on_self: object
                    .is_some_and(|o| o.kind() == "identifier" && node_text(o, src) == "self"),
                callee,
            });
        }
        _ => {}
    }
}

// ── routes (Flask / FastAPI) ────────────────────────────────────────────────────

const HTTP_METHODS: &[&str] = &["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

/// Walk the file for route decorators — FastAPI's `@app.get("/path")` /
/// `@router.post(...)` (the verb is the decorator method) and Flask's
/// `@app.route("/path", methods=["GET", "POST"])` (methods listed, default GET).
fn collect_routes(node: Node, src: &[u8], out: &mut Vec<RouteDef>) {
    if node.kind() == "decorator" {
        decorator_routes(node, src, out);
    }
    for child in named(node) {
        collect_routes(child, src, out);
    }
}

/// The function a route decorator is attached to — its handler.
///
/// A decorator sits inside a `decorated_definition` whose `definition` is the
/// function it decorates, so the handler is available right where the route is
/// read. Python used to leave `RouteDef::handler` `None` unconditionally, which
/// — with Go doing the same — made the field something two languages filled in,
/// two did not, and nothing read.
fn decorated_handler(dec: Node, src: &[u8]) -> Option<String> {
    let definition = dec.parent()?.child_by_field_name("definition")?;
    matches!(definition.kind(), "function_definition")
        .then(|| field_text(definition, "name", src))
        .flatten()
}

/// Extract any routes a single decorator declares.
fn decorator_routes(dec: Node, src: &[u8], out: &mut Vec<RouteDef>) {
    let Some(call) = named(dec).into_iter().find(|n| n.kind() == "call") else {
        return;
    };
    let Some(func) = call.child_by_field_name("function") else {
        return;
    };
    if func.kind() != "attribute" {
        return;
    }
    let Some(attr) = field_text(func, "attribute", src) else {
        return;
    };
    let Some(args) = call.child_by_field_name("arguments") else {
        return;
    };
    let path = named(args)
        .into_iter()
        .find(|n| n.kind() == "string")
        .and_then(|n| py_string(n, src))
        .filter(|p| p.starts_with('/'));
    let Some(path) = path else {
        return;
    };
    let span = span_of(dec);
    let handler = decorated_handler(dec, src);

    let verb = attr.to_uppercase();
    if HTTP_METHODS.contains(&verb.as_str()) {
        out.push(RouteDef {
            method: verb,
            path,
            handler,
            span,
        });
    } else if matches!(attr.as_str(), "route" | "api_route") {
        let mut methods = methods_kwarg(args, src);
        if methods.is_empty() {
            methods.push("GET".to_string());
        }
        for method in methods {
            out.push(RouteDef {
                method,
                path: path.clone(),
                handler: handler.clone(),
                span,
            });
        }
    }
}

/// The uppercased HTTP methods from a `methods=[...]` keyword argument, or empty
/// when absent.
fn methods_kwarg(args: Node, src: &[u8]) -> Vec<String> {
    for kw in named(args)
        .into_iter()
        .filter(|n| n.kind() == "keyword_argument")
    {
        if field_text(kw, "name", src).as_deref() != Some("methods") {
            continue;
        }
        if let Some(list) = kw
            .child_by_field_name("value")
            .filter(|v| v.kind() == "list")
        {
            return named(list)
                .into_iter()
                .filter_map(|n| py_string(n, src))
                .map(|m| m.to_uppercase())
                .collect();
        }
    }
    Vec::new()
}

/// The content of a Python string literal (`"/x"` / `'/x'`), or `None`.
fn py_string(node: Node, src: &[u8]) -> Option<String> {
    if node.kind() != "string" {
        return None;
    }
    let content = named(node)
        .into_iter()
        .find(|n| n.kind() == "string_content")
        .map(|n| node_text(n, src).to_string());
    Some(content.unwrap_or_else(|| node_text(node, src).trim_matches(['"', '\'']).to_string()))
}

// ── imports ──────────────────────────────────────────────────────────────────

fn collect_imports(
    root: Node,
    src: &[u8],
    from_path: &str,
    out: &mut Vec<ImportRef>,
    imports: &mut Imports,
) {
    for stmt in named(root) {
        match stmt.kind() {
            "import_statement" => import_plain(stmt, src, out, imports),
            "import_from_statement" => import_from(stmt, src, from_path, out, imports),
            _ => {}
        }
    }
}

/// `import a.b`, `import a.b as ns` — each binds a namespace to the module path.
fn import_plain(stmt: Node, src: &[u8], out: &mut Vec<ImportRef>, imports: &mut Imports) {
    let mut cur = stmt.walk();
    for spec in stmt.children_by_field_name("name", &mut cur) {
        let (local, dotted) = match spec.kind() {
            "aliased_import" => {
                match (
                    field_text(spec, "name", src),
                    field_text(spec, "alias", src),
                ) {
                    (Some(dotted), Some(alias)) => (alias, dotted),
                    _ => continue,
                }
            }
            // `import a.b` binds the top name `a`; usage goes through `a.b.x`.
            "dotted_name" => {
                let dotted = node_text(spec, src).to_string();
                let top = dotted.split('.').next().unwrap_or(&dotted).to_string();
                (top, dotted)
            }
            _ => continue,
        };
        let module = dotted.replace('.', "/");
        out.push(ImportRef {
            local: local.clone(),
            module: module.clone(),
        });
        imports.ns.insert(local, module);
    }
}

/// `from X import a, b as c` / `from .pkg import a` — resolve the source module,
/// then bind each imported name (or alias) to `{module}.{imported}`.
fn import_from(
    stmt: Node,
    src: &[u8],
    from_path: &str,
    out: &mut Vec<ImportRef>,
    imports: &mut Imports,
) {
    let Some(module_node) = stmt.child_by_field_name("module_name") else {
        return;
    };
    // An import that walks above the scan root names nothing this scan can see;
    // binding its names to a saturated-at-the-root path would invent a target.
    let Some(module) = resolve_module(module_node, src, from_path) else {
        return;
    };
    out.push(ImportRef {
        local: node_text(module_node, src).to_string(),
        module: module.clone(),
    });
    let mut cur = stmt.walk();
    for name in stmt.children_by_field_name("name", &mut cur) {
        let (imported, local) = match name.kind() {
            "aliased_import" => {
                match (
                    field_text(name, "name", src),
                    field_text(name, "alias", src),
                ) {
                    (Some(imp), Some(alias)) => (imp, alias),
                    _ => continue,
                }
            }
            "dotted_name" => {
                let text = node_text(name, src).to_string();
                (text.clone(), text)
            }
            _ => continue, // wildcard_import
        };
        imports.named.insert(local, format!("{module}.{imported}"));
    }
}

/// The in-repo module path a `from` clause points at: a relative import resolves
/// against the file's package; an absolute dotted path maps dots to slashes.
/// `None` when a relative import walks above the scan root.
fn resolve_module(module_node: Node, src: &[u8], from_path: &str) -> Option<String> {
    if module_node.kind() == "relative_import" {
        let level = named(module_node)
            .iter()
            .find(|n| n.kind() == "import_prefix")
            .map(|n| node_text(*n, src).matches('.').count())
            .unwrap_or(1);
        let dotted = named(module_node)
            .into_iter()
            .find(|n| n.kind() == "dotted_name")
            .map(|n| node_text(n, src).to_string())
            .unwrap_or_default();
        resolve_relative(from_path, level, &dotted)
    } else {
        Some(node_text(module_node, src).replace('.', "/"))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn facts(path: &str, source: &str) -> FileFacts {
        let tree =
            riftr_scan_sitter::parse(source, riftr_scan_sitter::Lang::Python).expect("parses");
        extract(&SourceFile { path, source }, &tree)
    }

    #[test]
    fn module_prefix_collapses_package_init() {
        assert_eq!(module_prefix("src/svc/api.py"), "src/svc/api");
        assert_eq!(module_prefix("src/svc/__init__.py"), "src/svc");
    }

    #[test]
    fn resolve_relative_walks_package_levels() {
        let rel = |path: &str, level: usize, dotted: &str| resolve_relative(path, level, dotted);
        assert_eq!(
            rel("src/svc/api.py", 1, "pay").as_deref(),
            Some("src/svc/pay")
        );
        assert_eq!(rel("src/svc/api.py", 2, "lib").as_deref(), Some("src/lib"));
        assert_eq!(rel("src/svc/api.py", 1, "").as_deref(), Some("src/svc"));
        // `....pay` from two directories deep walks above the scan root: that
        // package is outside the tree, not the root's own `pay`.
        assert_eq!(rel("src/svc/api.py", 4, "pay"), None);
        assert_eq!(rel("src/svc/api.py", 3, "pay").as_deref(), Some("pay"));
    }

    #[test]
    fn extracts_fn_class_method_and_const() {
        let f = facts(
            "src/svc/pay.py",
            "def process_refund():\n    pass\n\nclass Service:\n    def charge(self):\n        pass\n\nRATE = 3\n_secret = 1",
        );
        let q: Vec<&str> = f
            .symbols
            .iter()
            .map(|s| s.qualified_name.as_str())
            .collect();
        assert!(q.contains(&"src/svc/pay.process_refund"));
        assert!(q.contains(&"src/svc/pay.Service"));
        assert!(q.contains(&"src/svc/pay.Service.charge"));
        assert!(q.contains(&"src/svc/pay.RATE"));

        let charge = f.symbols.iter().find(|s| s.name == "charge").unwrap();
        assert_eq!(charge.kind, SymbolKind::Method);
        let rate = f.symbols.iter().find(|s| s.name == "RATE").unwrap();
        assert_eq!(rate.kind, SymbolKind::Const);
        let secret = f.symbols.iter().find(|s| s.name == "_secret").unwrap();
        assert_eq!(secret.visibility, Visibility::Private);
    }

    #[test]
    fn decorated_definition_is_unwrapped() {
        let f = facts(
            "src/svc/api.py",
            "@app.route('/x')\ndef handle():\n    pass",
        );
        assert!(
            f.symbols
                .iter()
                .any(|s| s.qualified_name == "src/svc/api.handle")
        );
    }

    #[test]
    fn extracts_fastapi_and_flask_routes() {
        let f = facts(
            "app/api.py",
            "@app.get('/orgs')\ndef list_orgs():\n    pass\n\n\
             @router.post('/orgs/{id}/repos')\ndef add_repo():\n    pass\n\n\
             @app.route('/health', methods=['GET', 'POST'])\ndef health():\n    pass\n\n\
             @app.route('/ping')\ndef ping():\n    pass",
        );
        let routes: Vec<(&str, &str)> = f
            .routes
            .iter()
            .map(|r| (r.method.as_str(), r.path.as_str()))
            .collect();
        assert!(routes.contains(&("GET", "/orgs")), "{routes:?}");
        assert!(routes.contains(&("POST", "/orgs/{id}/repos")), "{routes:?}");
        // Flask `methods=[...]` expands to one route per verb.
        assert!(routes.contains(&("GET", "/health")), "{routes:?}");
        assert!(routes.contains(&("POST", "/health")), "{routes:?}");
        // `@app.route` with no `methods` defaults to GET.
        assert!(routes.contains(&("GET", "/ping")), "{routes:?}");
    }

    #[test]
    fn extracts_requests_and_httpx_client_calls() {
        let f = facts(
            "app/client.py",
            "def fetch(org_id):\n\
            \x20   requests.get(f'https://svc/orgs/{org_id}/members')\n\
            \x20   httpx.post('/orgs')\n\
            \x20   requests.request('DELETE', f'/orgs/{org_id}')",
        );
        let calls: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        // f-string interpolation collapses to `{}`; host is stripped.
        assert!(calls.contains(&("GET", "/orgs/{}/members")), "{calls:?}");
        assert!(calls.contains(&("POST", "/orgs")), "{calls:?}");
        assert!(calls.contains(&("DELETE", "/orgs/{}")), "{calls:?}");
    }

    #[test]
    fn extracts_concatenated_client_urls() {
        // A literal-rooted `+` concatenation keeps its path; the variable segment
        // collapses to `{}`, matching a served `/orgs/{org_id}` route.
        let f = facts(
            "app/client.py",
            "def fetch(org_id):\n\
            \x20   requests.get('/orgs/' + org_id + '/members')\n\
            \x20   httpx.delete('/repos/' + str(org_id))",
        );
        let calls: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert!(calls.contains(&("GET", "/orgs/{}/members")), "{calls:?}");
        assert!(calls.contains(&("DELETE", "/repos/{}")), "{calls:?}");
    }

    #[test]
    fn extracts_instance_client_calls_and_ignores_dict_getters() {
        let f = facts(
            "app/client.py",
            "class C:\n\
            \x20   def run(self, org):\n\
            \x20       self.session.get('/orgs/list')\n\
            \x20       self.http.post('/pay/charge', json=org)\n\
            \x20       val = self.cache.get('some-key')",
        );
        let calls: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert!(calls.contains(&("GET", "/orgs/list")), "{calls:?}");
        assert!(calls.contains(&("POST", "/pay/charge")), "{calls:?}");
        // `self.cache.get('some-key')` lacks a leading slash → not HTTP.
        assert_eq!(f.http_calls.len(), 2, "{calls:?}");
    }

    #[test]
    fn extracts_bare_client_variable_calls_and_ignores_plain_values() {
        // A conventionally-named client variable (`session`, `client`) is treated
        // as HTTP; a plain `config`/`store` variable with the same shape is not.
        let f = facts(
            "app/client.py",
            "def run(org):\n\
            \x20   session.get('/orgs/list')\n\
            \x20   api_client.post('/pay/charge', json=org)\n\
            \x20   flag = config.get('/feature/x')\n\
            \x20   row = store.get('/some/key')",
        );
        let calls: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert!(calls.contains(&("GET", "/orgs/list")), "{calls:?}");
        assert!(calls.contains(&("POST", "/pay/charge")), "{calls:?}");
        // `config`/`store` are not client names → ignored despite path-shaped args.
        assert_eq!(f.http_calls.len(), 2, "{calls:?}");
    }

    #[test]
    fn extracts_urljoin_constructed_urls() {
        // `urljoin(BASE, '/orgs')` carries its path in the last argument; the base
        // is dropped, leaving a route path that matches a served `/orgs/{id}`.
        let f = facts(
            "app/client.py",
            "from urllib.parse import urljoin\n\
             def fetch(org_id):\n\
            \x20   requests.get(urljoin(BASE, '/orgs'))\n\
            \x20   httpx.get(urljoin(BASE, '/orgs/' + org_id))",
        );
        let calls: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert!(calls.contains(&("GET", "/orgs")), "{calls:?}");
        assert!(calls.contains(&("GET", "/orgs/{}")), "{calls:?}");
    }

    #[test]
    fn relative_from_import_resolves_call() {
        let f = facts(
            "src/svc/api.py",
            "from .pay import process_refund\n\ndef handle():\n    process_refund()",
        );
        let call = f
            .calls
            .iter()
            .find(|c| c.callee == "process_refund")
            .unwrap();
        assert_eq!(call.module.as_deref(), Some("src/svc/pay.process_refund"));
        assert!(!call.is_method);
    }

    #[test]
    fn aliased_from_import_binds_alias() {
        let f = facts(
            "src/svc/api.py",
            "from .pay import Ledger as L\n\ndef handle():\n    L.charge()",
        );
        let call = f.calls.iter().find(|c| c.callee == "charge").unwrap();
        assert_eq!(call.module.as_deref(), Some("src/svc/pay.Ledger.charge"));
    }

    #[test]
    fn absolute_import_maps_dots_to_path() {
        let f = facts(
            "app/main.py",
            "from svc.core import compute\n\ndef handle():\n    compute()",
        );
        let call = f.calls.iter().find(|c| c.callee == "compute").unwrap();
        assert_eq!(call.module.as_deref(), Some("svc/core.compute"));
    }

    #[test]
    fn aliased_module_import_keys_on_module() {
        let f = facts(
            "app/main.py",
            "import foo.bar as fb\n\ndef handle():\n    fb.baz()",
        );
        let call = f.calls.iter().find(|c| c.callee == "baz").unwrap();
        assert_eq!(call.module.as_deref(), Some("foo/bar.baz"));
        assert!(!call.is_method);
    }

    #[test]
    fn self_method_call_is_marked_method() {
        let f = facts(
            "src/svc/api.py",
            "class S:\n    def charge(self):\n        self.helper()",
        );
        let call = f.calls.iter().find(|c| c.callee == "helper").unwrap();
        assert!(call.is_method);
        assert_eq!(call.module, None);
    }
}
