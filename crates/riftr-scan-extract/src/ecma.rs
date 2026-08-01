//! ECMAScript-family extractor: TypeScript, TSX, and JavaScript share one CST
//! shape (the tree-sitter grammars agree on every node this reads), so one walk
//! serves all three. Emits producers (functions, classes + methods, and — in
//! TS — interfaces, types, enums, plus consts) and consumers (imports, calls).
//!
//! A module's identity is its file path without extension (`src/svc/pay.ts` →
//! `src/svc/pay`), and relative import specifiers are resolved against the
//! importing file's directory — so `import { f } from './pay'` binds `f` to
//! `src/svc/pay.f`, letting cross-file calls resolve within the repo. CommonJS
//! `require()` bindings are resolved the same way.

use std::collections::HashMap;

use riftr_scan_model::{Span, SymbolKind, Visibility};
use riftr_scan_sitter::{Lang, Node, Tree, field_text, node_text};

use crate::{CallRef, FileFacts, HttpCallRef, ImportRef, RouteDef, SourceFile, SymbolDef};

/// Resolved import bindings for one file: names brought in by `import { .. }` and
/// namespaces brought in by `import * as ns`, both mapped to in-repo module paths.
#[derive(Default)]
struct Imports {
    named: HashMap<String, String>,
    ns: HashMap<String, String>,
}

/// Per-file context threaded through the walk.
struct Ctx<'a> {
    module: &'a str,
    imports: &'a Imports,
    wrappers: &'a Wrappers,
}

pub fn extract(file: &SourceFile, lang: Lang, tree: &Tree) -> FileFacts {
    let mut facts = FileFacts {
        path: file.path.to_string(),
        lang: lang.tag().to_string(),
        ..Default::default()
    };
    let src = file.source.as_bytes();
    let root = tree.root_node();

    let mut imports = Imports::default();
    collect_imports(root, src, file.path, &mut facts.imports, &mut imports);

    let module = module_prefix(file.path);
    let wrappers = collect_http_wrappers(root, src);
    let ctx = Ctx {
        module: &module,
        imports: &imports,
        wrappers: &wrappers,
    };
    walk_items(root, src, &ctx, &mut facts);

    // Served HTTP routes (Express registrations + NestJS decorators).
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

const CODE_EXTS: [&str; 8] = [".tsx", ".ts", ".jsx", ".js", ".mts", ".cts", ".mjs", ".cjs"];

/// A path with any code extension stripped (`src/pay.ts` → `src/pay`).
fn strip_ext(path: &str) -> &str {
    CODE_EXTS
        .iter()
        .find_map(|ext| path.strip_suffix(ext))
        .unwrap_or(path)
}

/// A file's module identity: its path minus the extension.
fn module_prefix(path: &str) -> String {
    strip_ext(path).to_string()
}

/// Resolve an import specifier to an in-repo module path. Relative specifiers
/// (`./x`, `../y`) are joined against the importing file's directory and
/// normalized; bare package names (`react`) are returned unchanged (external).
fn resolve_specifier(from_path: &str, spec: &str) -> String {
    if !spec.starts_with('.') {
        return spec.to_string();
    }
    let dir = from_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    let mut segs: Vec<&str> = if dir.is_empty() {
        Vec::new()
    } else {
        dir.split('/').collect()
    };
    for part in strip_ext(spec).split('/') {
        match part {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            p => segs.push(p),
        }
    }
    segs.join("/")
}

fn visibility(exported: bool) -> Visibility {
    if exported {
        Visibility::Public
    } else {
        Visibility::Private
    }
}

// ── symbols + calls ──────────────────────────────────────────────────────────

/// Emit every declaration a scope holds, descending into the statements that
/// can hold more.
///
/// Only the file's direct children used to be read, so three very common
/// producers were absent from the graph entirely: declarations nested in a
/// block, an `if`, a `try` or a TypeScript `namespace`; and — worse, because
/// nothing about them is unusual — the calls inside those bodies, since
/// `collect_calls` only ever runs from an emitted symbol. A file's outbound HTTP
/// calls disappeared along with them.
///
/// A namespace extends the qualifying prefix (`src/svc` → `src/svc.NS`), which
/// is what the language means by it. A plain block does not: a function declared
/// inside an `if` is still `{module}.{name}`, so it shares an identity with a
/// top-level function of the same name in the same file. That is a real, if
/// narrow, limitation — one name, one node — and the alternative, inventing a
/// synthetic scope name, would put a node in the graph that matches nothing a
/// reader could look up.
fn walk_items(root: Node, src: &[u8], ctx: &Ctx, facts: &mut FileFacts) {
    for child in named(root) {
        walk_item(child, src, ctx, facts);
    }
}

fn walk_item(child: Node, src: &[u8], ctx: &Ctx, facts: &mut FileFacts) {
    match child.kind() {
        "export_statement" => {
            // `export default function f() {}` and `export default class C {}`
            // both hang the declaration off `declaration`, same as a named
            // export, so both arrive here.
            if let Some(decl) = child.child_by_field_name("declaration") {
                emit_decl(decl, src, ctx, true, facts);
            }
        }
        "import_statement" => {} // handled in collect_imports
        kind if HOLDS_STATEMENTS.contains(&kind) => walk_items(child, src, ctx, facts),
        _ => emit_decl(child, src, ctx, false, facts),
    }
}

/// Statements that can hold declarations, and are therefore descended into. A
/// child of one that is not a declaration falls through `emit_decl` untouched,
/// so listing a container costs nothing but the walk. Depth is already bounded:
/// `extract` refuses a file nested past `Limits::max_depth` before any walk
/// starts.
const HOLDS_STATEMENTS: &[&str] = &[
    "statement_block",
    "expression_statement", // wraps a `namespace` declaration
    "if_statement",
    "else_clause",
    "try_statement",
    "catch_clause",
    "finally_clause",
    "for_statement",
    "for_in_statement",
    "while_statement",
    "do_statement",
    "switch_statement",
    "switch_body",
    "switch_case",
    "switch_default",
    "labeled_statement",
];

fn emit_decl(decl: Node, src: &[u8], ctx: &Ctx, exported: bool, facts: &mut FileFacts) {
    match decl.kind() {
        "function_declaration" | "generator_function_declaration" => {
            emit_fn(decl, src, ctx, None, exported, facts)
        }
        "class_declaration" | "abstract_class_declaration" => {
            emit_class(decl, src, ctx, exported, facts)
        }
        "interface_declaration" => {
            emit_named_type(decl, src, ctx, SymbolKind::Interface, exported, facts)
        }
        "type_alias_declaration" => {
            emit_named_type(decl, src, ctx, SymbolKind::TypeAlias, exported, facts)
        }
        "enum_declaration" => emit_named_type(decl, src, ctx, SymbolKind::Enum, exported, facts),
        "lexical_declaration" | "variable_declaration" => {
            emit_vars(decl, src, ctx, exported, facts)
        }
        // A TypeScript namespace, reached either bare (wrapped in an
        // `expression_statement`) or as `export namespace NS { … }`, where it is
        // the export's `declaration`. Both arrive here.
        "internal_module" | "module" => walk_namespace(decl, src, ctx, facts),
        _ => {}
    }
}

/// Walk a namespace's body with its name folded into the qualifying prefix
/// (`src/svc` → `src/svc.NS`), which is what the language means by it.
fn walk_namespace(node: Node, src: &[u8], ctx: &Ctx, facts: &mut FileFacts) {
    let Some(body) = node.child_by_field_name("body") else {
        return;
    };
    let inner = match field_text(node, "name", src) {
        Some(name) => format!("{}.{name}", ctx.module),
        None => ctx.module.to_string(),
    };
    walk_items(
        body,
        src,
        &Ctx {
            module: &inner,
            imports: ctx.imports,
            wrappers: ctx.wrappers,
        },
        facts,
    );
}

/// `{module}.{name}` or, for a class member, `{module}.{Class}.{name}`.
fn qualify(module: &str, class: Option<&str>, name: &str) -> String {
    match class {
        Some(c) => format!("{module}.{c}.{name}"),
        None => format!("{module}.{name}"),
    }
}

fn emit_fn(
    node: Node,
    src: &[u8],
    ctx: &Ctx,
    class: Option<&str>,
    exported: bool,
    facts: &mut FileFacts,
) {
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
        name,
        qualified_name: qualified.clone(),
        kind,
        visibility: visibility(exported),
        span: span_of(node),
    });
    if let Some(body) = node.child_by_field_name("body") {
        collect_calls(body, src, ctx, &qualified, facts);
    }
}

fn emit_class(node: Node, src: &[u8], ctx: &Ctx, exported: bool, facts: &mut FileFacts) {
    let Some(name) = field_text(node, "name", src) else {
        return;
    };
    facts.symbols.push(SymbolDef {
        qualified_name: qualify(ctx.module, None, &name),
        name: name.clone(),
        kind: SymbolKind::Class,
        visibility: visibility(exported),
        span: span_of(node),
    });
    emit_members(node, src, ctx, &name, exported, facts);
}

/// A class body's function-valued members.
///
/// `method_definition` was the only shape read, which left out the arrow-valued
/// class property — `handleClick = () => {}` — that is the dominant idiom in
/// React components and common in NestJS providers. Every such member was
/// missing from the graph, and so was every call in its body, `fetch` included.
fn emit_members(
    class: Node,
    src: &[u8],
    ctx: &Ctx,
    name: &str,
    exported: bool,
    facts: &mut FileFacts,
) {
    let Some(body) = class.child_by_field_name("body") else {
        return;
    };
    for member in named(body) {
        match member.kind() {
            "method_definition" => emit_fn(member, src, ctx, Some(name), exported, facts),
            "public_field_definition" | "field_definition" => {
                emit_field_fn(member, src, ctx, name, exported, facts)
            }
            _ => {}
        }
    }
}

/// A class field whose value is a function: a producer, and a scope whose calls
/// belong to it. A field holding anything else is data, and stays out.
fn emit_field_fn(
    member: Node,
    src: &[u8],
    ctx: &Ctx,
    class: &str,
    exported: bool,
    facts: &mut FileFacts,
) {
    let Some(value) = member.child_by_field_name("value") else {
        return;
    };
    if !matches!(
        value.kind(),
        "arrow_function" | "function_expression" | "function"
    ) {
        return;
    }
    let Some(name) = field_text(member, "name", src) else {
        return;
    };
    let qualified = qualify(ctx.module, Some(class), &name);
    facts.symbols.push(SymbolDef {
        name,
        qualified_name: qualified.clone(),
        kind: SymbolKind::Method,
        visibility: visibility(exported),
        span: span_of(member),
    });
    // An arrow's body is an expression as often as a block; both are the `body`
    // field, and both hold calls.
    if let Some(body) = value.child_by_field_name("body") {
        collect_calls(body, src, ctx, &qualified, facts);
    }
}

fn emit_named_type(
    node: Node,
    src: &[u8],
    ctx: &Ctx,
    kind: SymbolKind,
    exported: bool,
    facts: &mut FileFacts,
) {
    let Some(name) = field_text(node, "name", src) else {
        return;
    };
    facts.symbols.push(SymbolDef {
        qualified_name: qualify(ctx.module, None, &name),
        visibility: visibility(exported),
        name,
        kind,
        span: span_of(node),
    });
}

/// A `const`/`let`/`var` declaration. A declarator whose value is a function
/// expression is a function producer (`const f = () => {}`); anything else is a
/// plain binding.
fn emit_vars(decl: Node, src: &[u8], ctx: &Ctx, exported: bool, facts: &mut FileFacts) {
    for d in named(decl)
        .into_iter()
        .filter(|n| n.kind() == "variable_declarator")
    {
        let value = d.child_by_field_name("value");
        // `const x = require('..')` is an import binding, not a producer.
        if value.is_some_and(|v| require_spec(v, src).is_some()) {
            continue;
        }
        let Some(name) = field_text(d, "name", src) else {
            continue;
        };
        // `const C = class { … }` — a class producer whose declaration form the
        // grammar spells `class`, not `class_declaration`. It used to be emitted
        // as a plain `Const`, and its methods not at all.
        if let Some(class) = value.filter(|v| v.kind() == "class") {
            facts.symbols.push(SymbolDef {
                qualified_name: qualify(ctx.module, None, &name),
                name: name.clone(),
                kind: SymbolKind::Class,
                visibility: visibility(exported),
                span: span_of(d),
            });
            emit_members(class, src, ctx, &name, exported, facts);
            continue;
        }
        let is_fn = matches!(
            value.map(|v| v.kind()),
            Some("arrow_function" | "function_expression" | "function")
        );
        let qualified = qualify(ctx.module, None, &name);
        facts.symbols.push(SymbolDef {
            name,
            qualified_name: qualified.clone(),
            kind: if is_fn {
                SymbolKind::Fn
            } else {
                SymbolKind::Const
            },
            visibility: visibility(exported),
            span: span_of(d),
        });
        // Walk a function body for its calls; for any other initializer, walk the
        // value itself, so calls inside nested arrows — e.g. an object literal of
        // API methods — are still seen, attributed to this binding.
        let scope = match value {
            Some(v) if is_fn => v.child_by_field_name("body"),
            other => other,
        };
        if let Some(node) = scope {
            collect_calls(node, src, ctx, &qualified, facts);
        }
    }
}

/// Recurse a body, recording every call site as a consumer of its callee — and,
/// when a call is an outbound HTTP request, as a network consumer of a route.
fn collect_calls(node: Node, src: &[u8], ctx: &Ctx, caller: &str, facts: &mut FileFacts) {
    if node.kind() == "call_expression" {
        if let Some(func) = node.child_by_field_name("function") {
            push_call(func, src, ctx.imports, caller, &mut facts.calls);
        }
        if let Some(hc) = http_call(node, src, caller, ctx.wrappers) {
            facts.http_calls.push(hc);
        }
    }
    for child in named(node) {
        collect_calls(child, src, ctx, caller, facts);
    }
}

// ── client wrappers ────────────────────────────────────────────────────────────

/// Local functions that forward a parameter into `fetch`/`axios`, by name.
type Wrappers = HashMap<String, Wrapper>;

/// What a call site needs to know about one of this file's client wrappers.
///
/// The one question a call site asks is *where the verb comes from*, and the
/// wrapper's own body is the only thing that answers it. Every field here is a
/// position read out of that body, so nothing is inferred from what a call site
/// happens to spell.
struct Wrapper {
    /// The parameter carrying the request path.
    ///
    /// This is what a call site's arguments are read against: the path sits at
    /// this position and nowhere else.
    index: usize,
    /// The verb the wrapper's own client call names, and whether the call site
    /// can change it.
    ///
    /// This is what makes a verb-specialized helper readable. `const post = (p,
    /// b) => fetch(url(p), { method: 'POST', body: b })` is the most common
    /// shape there is, and nothing at the call site `post('/v1/sessions',
    /// payload)` names a verb — so without this every such call was recorded as
    /// `GET`, minting a route no service serves and losing the dependency the
    /// server's `POST` would have matched.
    method: Option<WrapperVerb>,
    /// The parameter the wrapper hands its client as the options object —
    /// `fetch(url, init)`, `fetch(url, { ...init, … })`, the axios config.
    ///
    /// It is the only argument position at which something a call site writes
    /// reaches the request as options. A wrapper whose second parameter is a
    /// *body* forwards it as a body, so `post('/v1/webhooks', { url, method:
    /// 'PUT' })` names a webhook's delivery method and not the request's.
    init: Option<usize>,
    /// The parameter the wrapper binds to the options `method` — `{ method }`
    /// or `{ method: m }`.
    ///
    /// It is the only argument position at which a bare verb literal reaches
    /// the request. `request('POST', '/orgs')` and `atRef('HEAD',
    /// '/v1/repos/tree')` are the same shape from the call site; what tells
    /// them apart is that `request` binds argument 0 into `method` and `atRef`
    /// binds it into a query string.
    verb_param: Option<usize>,
}

/// The verb a wrapper's own client call names, and whether a call site can
/// override it.
///
/// The two are the same node. `{ method: 'GET', ...init }` and `{ ...init,
/// method: 'POST' }` differ only in the order of two children, and that order
/// is exactly whether a `method` the caller passes survives: a later key wins
/// in an object literal, so a spread *after* the pair leaves the verb to the
/// caller, and a spread before it — or no spread at all, or an `axios.<verb>`
/// callee where the verb is structural — fixes it. Whether the call site *can*
/// override is decidable from the source, so it is read rather than guessed at
/// with a flat precedence order.
enum WrapperVerb {
    /// Nothing a call site passes changes it: `axios.delete(url, cfg)`, or a
    /// `method` literal that no spread follows.
    Fixed(String),
    /// A default the call site's own options object overrides.
    Defaulted(String),
}

impl WrapperVerb {
    fn verb(&self) -> &str {
        match self {
            Self::Fixed(v) | Self::Defaulted(v) => v,
        }
    }
}

/// Find this file's HTTP client wrappers.
///
/// Almost no application calls `fetch` at its call sites. It calls them through
/// one local helper — `request(path, init)` — that adds the base URL, the
/// credentials, and the error handling, and the only literal route in the file
/// is the argument each call site passes to *that*. Reading only direct `fetch`
/// calls therefore sees one request with an unresolvable URL where the file
/// holds a dozen named routes.
///
/// A wrapper is a named function whose body reaches `fetch`/`axios` with one of
/// its own parameters somewhere in the URL argument — `fetch(apiUrl(path))`,
/// `` fetch(`${base}${path}`) ``, `axios.get(url)`. That parameter is the path,
/// and its position is what a call site's arguments are read against. Nothing is
/// inferred from a name: a helper called `request` that never reaches a client
/// is not a wrapper, and a wrapper called anything else still is one.
fn collect_http_wrappers(root: Node, src: &[u8]) -> Wrappers {
    let mut out = Wrappers::new();
    walk_wrappers(root, src, &mut out);
    out
}

fn walk_wrappers(node: Node, src: &[u8], out: &mut Wrappers) {
    if let Some((name, params, body)) = wrapper_shape(node, src)
        && let Some(wrapper) = forwarded_url_param(body, src, &params)
    {
        out.entry(name).or_insert(wrapper);
    }
    for child in named(node) {
        walk_wrappers(child, src, out);
    }
}

/// A named function's `(name, parameter names, body)` — from a `function` /
/// `function*` declaration, or from a `const f = (…) => …` binding. A parameter
/// this reads as an empty name is a destructured or otherwise unnamed one: it
/// holds its position so later parameters keep their index, and never matches.
fn wrapper_shape<'a>(node: Node<'a>, src: &[u8]) -> Option<(String, Vec<String>, Node<'a>)> {
    let (name, func) = match node.kind() {
        "function_declaration" | "generator_function_declaration" => {
            (field_text(node, "name", src)?, node)
        }
        "variable_declarator" => {
            let value = node.child_by_field_name("value")?;
            if !matches!(
                value.kind(),
                "arrow_function" | "function_expression" | "function"
            ) {
                return None;
            }
            (field_text(node, "name", src)?, value)
        }
        _ => return None,
    };
    let params = named(func.child_by_field_name("parameters")?)
        .into_iter()
        .map(|p| param_name(p, src).unwrap_or_default())
        .collect();
    Some((name, params, func.child_by_field_name("body")?))
}

/// The identifier a parameter binds, or `None` for a destructuring pattern.
fn param_name(param: Node, src: &[u8]) -> Option<String> {
    if param.kind() == "identifier" {
        return Some(node_text(param, src).to_string());
    }
    let pattern = param.child_by_field_name("pattern")?;
    (pattern.kind() == "identifier").then(|| node_text(pattern, src).to_string())
}

/// The [`Wrapper`] a function body describes: the parameter it forwards into a
/// client call's URL argument, and every other position that client call reads a
/// parameter at.
fn forwarded_url_param(body: Node, src: &[u8], params: &[String]) -> Option<Wrapper> {
    let visible = visible_params(body, src, params);
    forwarded_url_param_in(body, src, params, &visible)
}

fn forwarded_url_param_in(
    body: Node,
    src: &[u8],
    params: &[String],
    visible: &[(String, usize)],
) -> Option<Wrapper> {
    if body.kind() == "call_expression"
        && let Some(url) = client_url_arg(body, src)
        && let Some(index) = mentioned_param(url, src, params)
    {
        return Some(Wrapper {
            index,
            method: client_method(body, src),
            init: client_init_param(body, src, visible),
            verb_param: client_verb_param(body, src, visible),
        });
    }
    named(body)
        .into_iter()
        .find_map(|child| forwarded_url_param_in(child, src, params, visible))
}

/// Every name a wrapper's body can reach one of its parameters under: the
/// parameters themselves, plus local bindings that forward one whole.
///
/// A wrapper rarely hands its `init` straight to `fetch`. It takes one option
/// out and passes the rest on — `const { timeoutMs, ...rest } = init ?? {}`,
/// then `fetch(url, { credentials, ...rest })` — which is what this org's own
/// frontend client does. Reading only the parameter's own name finds no
/// forwarded options there at all, and every `request(path, { method: 'POST' })`
/// in the file collapses to `GET`: five real edges, dropped silently.
///
/// A pattern that names `method` itself is not an alias for this purpose — the
/// rest binding no longer carries it, so nothing the call site writes as
/// `method` reaches the request through it.
fn visible_params(body: Node, src: &[u8], params: &[String]) -> Vec<(String, usize)> {
    let mut out: Vec<(String, usize)> = params
        .iter()
        .enumerate()
        .filter(|(_, p)| !p.is_empty())
        .map(|(i, p)| (p.clone(), i))
        .collect();
    collect_aliases(body, src, params, &mut out);
    out
}

fn collect_aliases(node: Node, src: &[u8], params: &[String], out: &mut Vec<(String, usize)>) {
    if node.kind() == "variable_declarator"
        && let Some(value) = node.child_by_field_name("value")
        && let Some(i) = mentioned_param(value, src, params)
        && let Some(name) = node.child_by_field_name("name")
    {
        match name.kind() {
            "identifier" => out.push((node_text(name, src).to_string(), i)),
            "object_pattern" if !pattern_takes_method(name, src) => {
                for rest in named(name)
                    .into_iter()
                    .filter(|n| n.kind() == "rest_pattern")
                {
                    if let Some(id) = named(rest).first().filter(|n| n.kind() == "identifier") {
                        out.push((node_text(*id, src).to_string(), i));
                    }
                }
            }
            _ => {}
        }
    }
    for child in named(node) {
        collect_aliases(child, src, params, out);
    }
}

/// Whether a destructuring pattern binds `method` out of the object, so what is
/// left over no longer carries it.
fn pattern_takes_method(pattern: Node, src: &[u8]) -> bool {
    named(pattern).into_iter().any(|child| match child.kind() {
        "shorthand_property_identifier_pattern" => node_text(child, src) == "method",
        "pair_pattern" => {
            field_text(child, "key", src).is_some_and(|k| k.trim_matches(['"', '\'']) == "method")
        }
        _ => false,
    })
}

/// The index of the parameter a client call hands over as its options object:
/// passed whole (`fetch(url, init)`) or spread into a literal (`fetch(url, {
/// ...init, method: 'POST' })`, the axios config).
///
/// The parameter has to arrive *whole*, but it rarely arrives bare. `init?:
/// RequestInit` is optional by convention, so a wrapper guards or asserts it on
/// the way through — `{ ...(init ?? {}) }`, `{ ...(opts || {}) }`, `{ ...(init
/// as RequestInit) }`, `{ ...init! }`, `fetch(url, init ?? {})` — or merges it
/// with `Object.assign({}, init)`. Matching only the two literal shapes "the
/// argument *is* an identifier" and "a spread whose operand *is* an identifier"
/// recognizes none of those, so every guarded forwarding collapsed to `GET` —
/// the dropped-edge failure this detection exists to prevent, on the shape it
/// is most often written in. So the search descends, the way [`collect_aliases`]
/// already descends the declarator side of the identical `init ?? {}`.
///
/// It descends only through what hands the value on unchanged, though. A
/// parameter merely *mentioned* in the options object is not the options object
/// — `{ method: 'POST', body }` forwards `body` as a body, `{ body:
/// JSON.stringify(init) }` a serialized copy, `{ signal: init.signal }` one
/// field — and reading a call site's argument as options because a wrapper
/// spelled the parameter's name somewhere inside it is how a payload's own
/// `method` field became the request's method. A plain [`mentioned_param`] over
/// the argument, which is what the URL side wants, would walk straight back into
/// that: the URL asks whether the parameter *reaches* the expression, options
/// asks whether it *is* the expression.
fn client_init_param(call: Node, src: &[u8], visible: &[(String, usize)]) -> Option<usize> {
    named(call.child_by_field_name("arguments")?)
        .into_iter()
        .skip(1)
        .find_map(|arg| forwarded_options(arg, src, visible))
}

/// The index of the parameter an expression hands on whole as an options object,
/// looking through the guards, assertions and merges that leave it whole.
fn forwarded_options(node: Node, src: &[u8], visible: &[(String, usize)]) -> Option<usize> {
    match node.kind() {
        "identifier" => param_index(node, src, visible),
        // `(init)`, `init!`, `init as RequestInit`, `init satisfies RequestInit`
        // — parentheses and type-level assertions are the same value either
        // side, and the first named child is the expression they wrap.
        "parenthesized_expression"
        | "non_null_expression"
        | "as_expression"
        | "satisfies_expression" => named(node)
            .first()
            .and_then(|inner| forwarded_options(*inner, src, visible)),
        // `init ?? {}`, `opts || {}` — the whole point of the guard is that the
        // parameter is what flows when the caller passed one. Restricted to
        // those two operators: `base + path` mentions a parameter without ever
        // being an options object.
        "binary_expression"
            if matches!(
                field_text(node, "operator", src).as_deref(),
                Some("??" | "||")
            ) =>
        {
            [
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ]
            .into_iter()
            .flatten()
            .find_map(|side| forwarded_options(side, src, visible))
        }
        // A spread merges the whole object in; a `pair` names one field of it,
        // so only spreads are followed.
        "object" => named(node)
            .into_iter()
            .filter(|n| n.kind() == "spread_element")
            .find_map(|s| {
                named(s)
                    .first()
                    .and_then(|v| forwarded_options(*v, src, visible))
            }),
        // `Object.assign({}, init)` — the object spread written as a call, and
        // still the idiom in code that predates it or targets ES5.
        "call_expression" if is_object_assign(node, src) => {
            named(node.child_by_field_name("arguments")?)
                .into_iter()
                .find_map(|arg| forwarded_options(arg, src, visible))
        }
        _ => None,
    }
}

/// Whether a call is `Object.assign(…)` — the one callee that hands its
/// arguments on as one merged options object rather than reading them.
fn is_object_assign(call: Node, src: &[u8]) -> bool {
    call.child_by_field_name("function").is_some_and(|func| {
        func.kind() == "member_expression"
            && func
                .child_by_field_name("object")
                .is_some_and(|obj| obj.kind() == "identifier" && node_text(obj, src) == "Object")
            && field_text(func, "property", src).as_deref() == Some("assign")
    })
}

/// The index of the parameter a client call binds to its options `method` —
/// `{ method }` or `{ method: m }` — and so the one argument position at which a
/// call site's bare string literal is a verb.
fn client_verb_param(call: Node, src: &[u8], visible: &[(String, usize)]) -> Option<usize> {
    named(call.child_by_field_name("arguments")?)
        .into_iter()
        .skip(1)
        .find_map(|arg| object_verb_param(arg, src, visible))
}

/// The parameter an object literal's `method` entry holds, by index.
fn object_verb_param(node: Node, src: &[u8], visible: &[(String, usize)]) -> Option<usize> {
    if node.kind() != "object" {
        return None;
    }
    named(node)
        .into_iter()
        .find_map(|child| match child.kind() {
            // `{ method }` — the shorthand names the parameter itself.
            "shorthand_property_identifier" => (node_text(child, src) == "method")
                .then(|| name_index("method", visible))
                .flatten(),
            "pair" => {
                let key = field_text(child, "key", src)?;
                (key.trim_matches(['"', '\'']) == "method")
                    .then(|| param_index(child.child_by_field_name("value")?, src, visible))
                    .flatten()
            }
            _ => None,
        })
}

/// The index of the parameter an identifier node reaches, when it reaches one —
/// under its own name or under a local binding that forwards it.
fn param_index(node: Node, src: &[u8], visible: &[(String, usize)]) -> Option<usize> {
    (node.kind() == "identifier")
        .then(|| name_index(node_text(node, src), visible))
        .flatten()
}

fn name_index(name: &str, visible: &[(String, usize)]) -> Option<usize> {
    visible.iter().find(|(n, _)| n == name).map(|(_, i)| *i)
}

/// The URL argument of a call to a client by name — `fetch(url, …)`,
/// `axios(url, …)`, `axios.get(url)` — whatever shape that argument has. Unlike
/// [`http_call`], this does not require the URL to reduce to a literal path: an
/// unreducible URL is exactly what marks the enclosing function as the wrapper
/// its call sites go through.
///
/// That is also why the callee must be named. [`http_call`] can afford to accept
/// `client.post(url)` on an opaque receiver, because it *also* requires the
/// argument to be a `/`-prefixed path, and that second condition is what keeps
/// `cache.get('key')` out. Here the second condition is gone by design, so
/// "the property is spelled like a verb" would be the only thing left — and it
/// matches any receiver at all. `const radius = (key) => byKey().get(key)` would
/// register `radius` as an HTTP wrapper, and every later `radius('/…')` in the
/// file would mint a route node for an endpoint nobody serves. A named client is
/// evidence; a verb-shaped property name on an unknown object is not.
///
/// The cost is a wrapper built on a configured instance — `const request = (p) =>
/// client.post(base + p)`. It is not detected, and its call sites are read only
/// by the shapes [`http_call`] recognizes on its own. A missed dependency is the
/// failure this crate accepts; an invented one is not.
fn client_url_arg<'a>(call: Node<'a>, src: &[u8]) -> Option<Node<'a>> {
    let func = call.child_by_field_name("function")?;
    let is_client = match func.kind() {
        "identifier" => matches!(node_text(func, src), "fetch" | "axios"),
        "member_expression" => axios_verb(func, src).is_some(),
        _ => false,
    };
    is_client
        .then(|| {
            named(call.child_by_field_name("arguments")?)
                .first()
                .copied()
        })
        .flatten()
}

/// The HTTP method a wrapper's own client call names, and whether the call site
/// can override it: `axios.post(…)` fixes it structurally, and a literal `{
/// method: 'POST' }` among the arguments after the URL fixes it unless a spread
/// follows the pair.
///
/// `None` when the wrapper leaves the verb to its caller — `fetch(url, init)` or
/// `{ method }` shorthand — which is the signal to read it at the call site.
fn client_method(call: Node, src: &[u8]) -> Option<WrapperVerb> {
    let func = call.child_by_field_name("function")?;
    if let Some(verb) = axios_verb(func, src) {
        return Some(WrapperVerb::Fixed(verb));
    }
    named(call.child_by_field_name("arguments")?)
        .into_iter()
        .skip(1)
        .find_map(|arg| object_method(arg, src))
}

/// The verb an object literal's `method` entry names, and whether a spread after
/// it leaves the entry overridable.
fn object_method(node: Node, src: &[u8]) -> Option<WrapperVerb> {
    let (pair, verb) = method_pair(node, src)?;
    let overridden_later = named(node)
        .into_iter()
        .skip_while(|n| n.id() != pair.id())
        .any(|n| n.kind() == "spread_element");
    Some(if overridden_later {
        WrapperVerb::Defaulted(verb)
    } else {
        WrapperVerb::Fixed(verb)
    })
}

/// The index of the first parameter named anywhere inside `node` — the URL
/// argument's whole subtree, so a parameter reaches it through a template
/// substitution, a concatenation, or a helper call like `apiUrl(path)`.
fn mentioned_param(node: Node, src: &[u8], params: &[String]) -> Option<usize> {
    if node.kind() == "identifier" {
        let text = node_text(node, src);
        if let Some(i) = params
            .iter()
            .position(|p| !p.is_empty() && p.as_str() == text)
        {
            return Some(i);
        }
    }
    named(node)
        .into_iter()
        .find_map(|child| mentioned_param(child, src, params))
}

/// Uppercase HTTP verbs a client call can name (via `axios.<verb>` or a `fetch`
/// options `method`).
const HTTP_METHODS: &[&str] = &["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

/// Recognize an outbound HTTP call and return its method and URL argument node.
/// Four shapes: `fetch(url[, {method}])` / `axios(url[, {method}])` by callee
/// name, `axios.<verb>(url)`, a call to one of this file's own client wrappers
/// (`request('/me', { method: 'POST' })`, see [`collect_http_wrappers`]), and —
/// for any other callee — a wrapper whose first two arguments are a verb literal
/// and a URL (`request('GET', '/orgs')`). `None` when the call fits none of
/// these.
fn http_call(call: Node, src: &[u8], caller: &str, wrappers: &Wrappers) -> Option<HttpCallRef> {
    let func = call.child_by_field_name("function")?;
    let args = named(call.child_by_field_name("arguments")?);

    // Instance/attribute client: `client.get('/path')`, `this.api.post('/x', body)`.
    // The receiver is opaque, so require an HTTP-verb method *and* a path-shaped
    // URL — that keeps `cache.get('key')` and `arr.map(...)` out. An Express route
    // registration (`app.get('/x', handler)`) has the same shape but is a producer,
    // not a call, so it's excluded here and picked up by `collect_routes`.
    if func.kind() == "member_expression"
        && let Some(method) = member_verb(func, src)
        && !is_express_route(func, &args, src)
        && let Some((host, path)) =
            url_path(*args.first()?, src).filter(|(_, p)| p.starts_with('/'))
    {
        return Some(HttpCallRef {
            method,
            path,
            caller: Some(caller.to_string()),
            span: span_of(call),
            host,
        });
    }

    // A call to one of this file's client wrappers: the path sits at the
    // parameter position the wrapper forwards. Path-shaped is still required: a
    // wrapper called with something that is not a route is not a request.
    //
    // The verb comes from wherever the wrapper's own body reads it — see
    // [`wrapper_call_method`].
    if func.kind() == "identifier"
        && let Some(wrapper) = wrappers.get(node_text(func, src))
        && let Some((host, path)) =
            url_path(*args.get(wrapper.index)?, src).filter(|(_, p)| p.starts_with('/'))
    {
        return Some(HttpCallRef {
            method: wrapper_call_method(wrapper, &args, src),
            path,
            caller: Some(caller.to_string()),
            span: span_of(call),
            host,
        });
    }

    let (method, url_node) = match func.kind() {
        "identifier" if matches!(node_text(func, src), "fetch" | "axios") => {
            let method = args
                .get(1)
                .and_then(|o| options_method(*o, src))
                .unwrap_or_else(|| "GET".to_string());
            (method, *args.first()?)
        }
        "member_expression" => match axios_verb(func, src) {
            Some(method) => (method, *args.first()?),
            None => (http_verb(*args.first()?, src)?, *args.get(1)?),
        },
        _ => (http_verb(*args.first()?, src)?, *args.get(1)?),
    };
    let (host, path) = url_path(url_node, src)?;
    Some(HttpCallRef {
        method,
        path,
        caller: Some(caller.to_string()),
        span: span_of(call),
        host,
    })
}

/// The verb a call to one of this file's wrappers carries.
///
/// The question is never "which argument spells a verb"; it is "can this call
/// site reach the request's method at all", and the wrapper's body already
/// answered it. So each source is read at the one position the body binds, and a
/// wrapper that binds nothing admits nothing:
///
/// - a [`WrapperVerb::Fixed`] verb wins outright. `axios.delete(url, cfg)` and
///   `{ ...init, method: 'POST' }` cannot be overridden in JavaScript, so no
///   argument at the call site is allowed to override them here either;
/// - otherwise the options object at [`Wrapper::init`] — the argument the
///   wrapper actually forwards as options. `request('/v1/sessions', { method:
///   'POST' })` over `{ method: 'GET', ...init }` is an override by
///   construction; `post('/v1/webhooks', { url, method: 'PUT' })` over
///   `fetch(url, { method: 'POST', body })` is a payload, because `post`
///   forwards its second parameter as a *body* and no `method` in it is ever
///   read by `fetch`;
/// - then a bare verb literal at [`Wrapper::verb_param`], the parameter the
///   wrapper binds into `method`. `request('POST', '/orgs')` is that;
///   `atRef('HEAD', '/v1/repos/tree')` is not, because `atRef` binds argument 0
///   into a query string — `'HEAD'` there is a ref name, as `'options'` in
///   `render('options', path)` is a display mode;
/// - then the wrapper's own default, and finally `GET`, which is what a client
///   defaults to when the verb is written nowhere.
fn wrapper_call_method(wrapper: &Wrapper, args: &[Node], src: &[u8]) -> String {
    if let Some(WrapperVerb::Fixed(verb)) = &wrapper.method {
        return verb.clone();
    }
    call_site_init_method(args, wrapper.init, src)
        .or_else(|| call_site_verb(args, wrapper.verb_param, src))
        .or_else(|| wrapper.method.as_ref().map(|m| m.verb().to_string()))
        .unwrap_or_else(|| "GET".to_string())
}

/// The HTTP method a wrapper call site names through the options object — the
/// `fetch` convention, `request('/v1/sessions', { method: 'POST' })` — read only
/// at the argument the wrapper forwards as options.
fn call_site_init_method(args: &[Node], init: Option<usize>, src: &[u8]) -> Option<String> {
    options_method(*args.get(init?)?, src)
}

/// The HTTP method a wrapper call site names as a bare verb literal, read only
/// at the argument the wrapper binds into `method`.
///
/// Anywhere else, a string that spells a verb is a value. `'HEAD'`, `'head'`,
/// `'options'` and `'get'` are a ref name, a display mode, a column key — and in
/// a repository whose domain is git they are ordinary ones. Scanning every
/// argument read `request('/v1/repos/tree', 'HEAD')` as `HEAD /v1/repos/tree`;
/// no server declares that, so the id intersection missed, the dependency was
/// dropped and a route nobody serves was published in its place. Reading it by
/// position instead only moved the problem to argument 0, where a git ref is at
/// least as common as a verb.
fn call_site_verb(args: &[Node], verb_param: Option<usize>, src: &[u8]) -> Option<String> {
    http_verb(*args.get(verb_param?)?, src)
}

/// The uppercased HTTP verb a member call names (`x.get(...)` → `GET`), for any
/// receiver, or `None` when the property isn't an HTTP method.
fn member_verb(func: Node, src: &[u8]) -> Option<String> {
    let verb = field_text(func, "property", src)?.to_uppercase();
    HTTP_METHODS.contains(&verb.as_str()).then_some(verb)
}

/// The uppercased HTTP verb of an `axios.<verb>(...)` callee, or `None`.
fn axios_verb(func: Node, src: &[u8]) -> Option<String> {
    let obj = func.child_by_field_name("object")?;
    if obj.kind() != "identifier" || node_text(obj, src) != "axios" {
        return None;
    }
    let verb = field_text(func, "property", src)?.to_uppercase();
    HTTP_METHODS.contains(&verb.as_str()).then_some(verb)
}

/// A string literal argument read as an uppercased HTTP verb, when it is one —
/// the signal that a call routes a request through a client wrapper.
fn http_verb(arg: Node, src: &[u8]) -> Option<String> {
    let verb = string_value(arg, src)?.to_uppercase();
    HTTP_METHODS.contains(&verb.as_str()).then_some(verb)
}

/// The content of a plain string literal node (not a template), or `None`.
fn string_value(node: Node, src: &[u8]) -> Option<String> {
    if node.kind() != "string" {
        return None;
    }
    named(node).first().map(|n| node_text(*n, src).to_string())
}

/// The request path from a URL argument: a plain string, or a template string
/// with `${...}` interpolations collapsed to `{}`. Scheme+host and any query or
/// fragment are stripped so the path matches a served route's identity. `None`
/// when the argument isn't a string or resolves to nothing.
fn url_path(node: Node, src: &[u8]) -> Option<(Option<String>, String)> {
    let raw = match node.kind() {
        "string" => string_value(node, src)?,
        "template_string" => template_path(node, src),
        "binary_expression" => concat_path(node, src)?,
        _ => return None,
    };
    crate::split_url(&raw)
}

/// A template string's text with each `${...}` reduced to `{}`.
fn template_path(node: Node, src: &[u8]) -> String {
    let mut s = String::new();
    for child in named(node) {
        if child.kind() == "template_substitution" {
            s.push_str("{}");
        } else {
            s.push_str(node_text(child, src));
        }
    }
    s
}

/// A `+`-concatenation read as a path: string and template operands contribute
/// their text, every other operand (a variable, a call) becomes `{}`. So
/// `'/orgs/' + id + '/members'` yields `/orgs/{}/members`. `None` for any other
/// operator.
fn concat_path(node: Node, src: &[u8]) -> Option<String> {
    if field_text(node, "operator", src).as_deref() != Some("+") {
        return None;
    }
    let left = node.child_by_field_name("left")?;
    let right = node.child_by_field_name("right")?;
    Some(format!(
        "{}{}",
        concat_operand(left, src),
        concat_operand(right, src)
    ))
}

/// One operand of a URL concatenation, as literal text or `{}`.
fn concat_operand(node: Node, src: &[u8]) -> String {
    match node.kind() {
        "string" => string_value(node, src).unwrap_or_default(),
        "template_string" => template_path(node, src),
        "binary_expression" => concat_path(node, src).unwrap_or_else(|| "{}".to_string()),
        _ => "{}".to_string(),
    }
}

/// The uppercased HTTP method from a `fetch` options object (`{ method: 'POST'
/// }`), or `None` when the node isn't an object literal with a string `method`.
///
/// The value has to *be* a method. `{ method: 'card' }` on a payments call is an
/// options object about something else entirely, and taking it at its word minted
/// the route `CARD /v1/payments` — which no `Serves` node can equal, so the real
/// dependency was dropped and a nonexistent endpoint published in its place.
fn options_method(node: Node, src: &[u8]) -> Option<String> {
    method_pair(node, src).map(|(_, verb)| verb)
}

/// The `method` pair of an object literal and the verb it spells, or `None`.
fn method_pair<'a>(node: Node<'a>, src: &[u8]) -> Option<(Node<'a>, String)> {
    if node.kind() != "object" {
        return None;
    }
    for pair in named(node).into_iter().filter(|n| n.kind() == "pair") {
        let Some(key) = field_text(pair, "key", src) else {
            continue;
        };
        if key.trim_matches(['"', '\'']) != "method" {
            continue;
        }
        if let Some(val) = pair.child_by_field_name("value")
            && val.kind() == "string"
            && let Some(m) = named(val).first().map(|n| node_text(*n, src).to_string())
        {
            let verb = m.to_uppercase();
            return HTTP_METHODS
                .contains(&verb.as_str())
                .then_some((pair, verb));
        }
    }
    None
}

// ── routes (Express registrations + NestJS decorators) ──────────────────────────

/// Walk the whole tree for served routes: Express `x.get('/path', handler)`
/// registrations and NestJS `@Get('sub')` controller-method decorators.
fn collect_routes(node: Node, src: &[u8], out: &mut Vec<RouteDef>) {
    if let Some(r) = express_route(node, src) {
        out.push(r);
    }
    if matches!(
        node.kind(),
        "class_declaration" | "abstract_class_declaration"
    ) {
        nest_routes(node, src, out);
    }
    for child in named(node) {
        collect_routes(child, src, out);
    }
}

/// An Express route registration as a `RouteDef`, or `None`.
fn express_route(node: Node, src: &[u8]) -> Option<RouteDef> {
    if node.kind() != "call_expression" {
        return None;
    }
    let func = node.child_by_field_name("function")?;
    if func.kind() != "member_expression" {
        return None;
    }
    let method = member_verb(func, src)?;
    let args = named(node.child_by_field_name("arguments")?);
    if !is_express_route(func, &args, src) {
        return None;
    }
    let path = string_value(*args.first()?, src).filter(|p| p.starts_with('/'))?;
    Some(RouteDef {
        method,
        path,
        // The named handler, when the registration passes one: `app.get('/x',
        // handleX)` or `app.get('/x', ctrl.handleX)`. An inline arrow has no
        // name to point at, and middleware before the handler is skipped by
        // taking the *last* named argument, which is where a handler sits.
        handler: args.iter().skip(1).rev().find_map(|a| match a.kind() {
            "identifier" => Some(node_text(*a, src).to_string()),
            "member_expression" => field_text(*a, "property", src),
            _ => None,
        }),
        span: span_of(node),
    })
}

/// Whether a member call `x.verb(...)` is an Express route registration rather
/// than an outbound client call. The first argument must be a path literal; then
/// either a later argument is a handler function, or the receiver is router-ish
/// (`app`, `router`, `apiRouter`, …) — the two shapes a registration takes.
fn is_express_route(func: Node, args: &[Node], src: &[u8]) -> bool {
    let first_is_path = args
        .first()
        .and_then(|a| string_value(*a, src))
        .is_some_and(|p| p.starts_with('/'));
    if !first_is_path {
        return false;
    }
    let has_handler = args.iter().skip(1).any(|a| {
        matches!(
            a.kind(),
            "arrow_function" | "function_expression" | "function"
        )
    });
    has_handler || router_ish(func, src)
}

/// Whether a member call's receiver is a conventional router value.
fn router_ish(func: Node, src: &[u8]) -> bool {
    func.child_by_field_name("object")
        .filter(|o| o.kind() == "identifier")
        .map(|o| node_text(o, src).to_ascii_lowercase())
        .is_some_and(|n| n == "app" || n == "router" || n.ends_with("router") || n.ends_with("app"))
}

/// NestJS routes: for each controller method decorated with an HTTP-verb
/// decorator, join the class-level `@Controller('prefix')` path with the
/// decorator's sub-path.
fn nest_routes(class: Node, src: &[u8], out: &mut Vec<RouteDef>) {
    let prefix = controller_prefix(class, src);
    let Some(body) = class.child_by_field_name("body") else {
        return;
    };
    let mut pending: Vec<Node> = Vec::new();
    for child in named(body) {
        match child.kind() {
            "decorator" => pending.push(child),
            "method_definition" => {
                for deco in &pending {
                    if let Some((method, sub)) = decorator_route(*deco, src) {
                        out.push(RouteDef {
                            method,
                            path: join_route(&prefix, &sub),
                            handler: field_text(child, "name", src),
                            span: span_of(child),
                        });
                    }
                }
                pending.clear();
            }
            _ => pending.clear(),
        }
    }
}

/// The `@Controller('prefix')` path of a class, or `""` when absent. The
/// decorator sits on the class itself, or — when the class is exported — on the
/// enclosing `export_statement`, so both are scanned.
fn controller_prefix(class: Node, src: &[u8]) -> String {
    let own = named(class);
    let parent = class.parent().map(named).unwrap_or_default();
    own.into_iter()
        .chain(parent)
        .filter(|n| n.kind() == "decorator")
        .find_map(|d| match decorator_call(d, src) {
            Some((name, arg)) if name == "Controller" => Some(arg.unwrap_or_default()),
            _ => None,
        })
        .unwrap_or_default()
}

/// An HTTP-verb method decorator as `(METHOD, sub_path)`, or `None`.
fn decorator_route(deco: Node, src: &[u8]) -> Option<(String, String)> {
    let (name, arg) = decorator_call(deco, src)?;
    let verb = name.to_uppercase();
    HTTP_METHODS
        .contains(&verb.as_str())
        .then(|| (verb, arg.unwrap_or_default()))
}

/// A decorator's callee name and its first string argument (`@Get('x')` →
/// `("Get", Some("x"))`), or `None` when it isn't a call decorator.
fn decorator_call(deco: Node, src: &[u8]) -> Option<(String, Option<String>)> {
    let call = named(deco)
        .into_iter()
        .find(|n| n.kind() == "call_expression")?;
    let func = call.child_by_field_name("function")?;
    if func.kind() != "identifier" {
        return None;
    }
    let arg = call
        .child_by_field_name("arguments")
        .and_then(|a| named(a).into_iter().find(|n| n.kind() == "string"))
        .and_then(|s| string_value(s, src));
    Some((node_text(func, src).to_string(), arg))
}

/// Join a controller prefix and a method sub-path into one normalized route path
/// (`"cats"`, `":id"` → `/cats/:id`).
fn join_route(prefix: &str, sub: &str) -> String {
    let segs: Vec<&str> = [prefix, sub]
        .iter()
        .flat_map(|p| p.split('/'))
        .filter(|s| !s.is_empty())
        .collect();
    format!("/{}", segs.join("/"))
}

/// Classify a call site. A bare `identifier` may be a named import; a
/// `member_expression` whose object is an imported name/namespace is a qualified
/// call into that module; any other member call is on a value (needs type info).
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
        "member_expression" => {
            let Some(callee) = field_text(func, "property", src) else {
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
                on_self: object.is_some_and(|o| o.kind() == "this"),
                callee,
            });
        }
        _ => {}
    }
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
            "import_statement" => import_statement(stmt, src, from_path, out, imports),
            "lexical_declaration" | "variable_declaration" => {
                scan_requires(stmt, src, from_path, out, imports)
            }
            // `export const x = require('..')`
            "export_statement" => {
                if let Some(decl) = stmt.child_by_field_name("declaration")
                    && matches!(decl.kind(), "lexical_declaration" | "variable_declaration")
                {
                    scan_requires(decl, src, from_path, out, imports);
                }
            }
            _ => {}
        }
    }
}

/// An ES `import ... from 'source'` statement.
fn import_statement(
    stmt: Node,
    src: &[u8],
    from_path: &str,
    out: &mut Vec<ImportRef>,
    imports: &mut Imports,
) {
    let Some(spec_node) = stmt.child_by_field_name("source") else {
        return;
    };
    let raw = named(spec_node)
        .first()
        .map(|n| node_text(*n, src).to_string())
        .unwrap_or_default();
    if raw.is_empty() {
        return;
    }
    let module = resolve_specifier(from_path, &raw);
    out.push(ImportRef {
        local: raw,
        module: module.clone(),
    });
    if let Some(clause) = stmt.child_by_field_name("import_clause").or_else(|| {
        named(stmt)
            .into_iter()
            .find(|n| n.kind() == "import_clause")
    }) {
        bind_clause(clause, src, &module, imports);
    }
}

/// CommonJS `require`: bind every `const .. = require('source')` declarator in a
/// declaration, resolving `source` like an ES specifier.
fn scan_requires(
    decl: Node,
    src: &[u8],
    from_path: &str,
    out: &mut Vec<ImportRef>,
    imports: &mut Imports,
) {
    for d in named(decl)
        .into_iter()
        .filter(|n| n.kind() == "variable_declarator")
    {
        let Some(value) = d.child_by_field_name("value") else {
            continue;
        };
        let Some(spec) = require_spec(value, src) else {
            continue;
        };
        let module = resolve_specifier(from_path, &spec);
        out.push(ImportRef {
            local: spec,
            module: module.clone(),
        });
        bind_require_target(d, src, &module, imports);
    }
}

/// The raw specifier of a `require('x')` call, or `None` if `value` isn't one.
fn require_spec(value: Node, src: &[u8]) -> Option<String> {
    if value.kind() != "call_expression" {
        return None;
    }
    let func = value.child_by_field_name("function")?;
    if func.kind() != "identifier" || node_text(func, src) != "require" {
        return None;
    }
    let args = value.child_by_field_name("arguments")?;
    let str_node = named(args).into_iter().find(|n| n.kind() == "string")?;
    named(str_node)
        .first()
        .map(|n| node_text(*n, src).to_string())
}

/// Bind a `require` declarator's left side: a plain name is a namespace binding
/// (`const pay = require(..)`), an object pattern binds each destructured name
/// (`const { a, b: c } = require(..)`) to `{module}.{imported}`.
fn bind_require_target(d: Node, src: &[u8], module: &str, imports: &mut Imports) {
    match d.child_by_field_name("name") {
        Some(n) if n.kind() == "identifier" => {
            imports
                .ns
                .insert(node_text(n, src).to_string(), module.to_string());
        }
        Some(n) if n.kind() == "object_pattern" => {
            for p in named(n) {
                match p.kind() {
                    "shorthand_property_identifier_pattern" => {
                        let name = node_text(p, src).to_string();
                        imports
                            .named
                            .insert(name.clone(), format!("{module}.{name}"));
                    }
                    "pair_pattern" => {
                        if let (Some(key), Some(local)) =
                            (field_text(p, "key", src), field_text(p, "value", src))
                        {
                            imports.named.insert(local, format!("{module}.{key}"));
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

/// Record what an `import_clause` binds: named specifiers map their local name to
/// `{module}.{imported}`; a `* as ns` maps its name to the module base.
fn bind_clause(clause: Node, src: &[u8], module: &str, imports: &mut Imports) {
    for part in named(clause) {
        match part.kind() {
            "named_imports" => {
                for spec in named(part)
                    .into_iter()
                    .filter(|n| n.kind() == "import_specifier")
                {
                    let Some(imported) = field_text(spec, "name", src) else {
                        continue;
                    };
                    let local = field_text(spec, "alias", src).unwrap_or_else(|| imported.clone());
                    imports.named.insert(local, format!("{module}.{imported}"));
                }
            }
            "namespace_import" => {
                if let Some(id) = named(part).first() {
                    imports
                        .ns
                        .insert(node_text(*id, src).to_string(), module.to_string());
                }
            }
            _ => {} // default import (bare identifier): recorded as an edge only
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[cfg(feature = "typescript")]
    fn facts(path: &str, source: &str) -> FileFacts {
        let tree = riftr_scan_sitter::parse(source, Lang::TypeScript).expect("parses");
        extract(&SourceFile { path, source }, Lang::TypeScript, &tree)
    }

    /// Every symbol this file produces, sorted.
    #[cfg(feature = "typescript")]
    fn names(f: &FileFacts) -> Vec<String> {
        let mut names: Vec<String> = f.symbols.iter().map(|s| s.qualified_name.clone()).collect();
        names.sort();
        names
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn an_arrow_valued_class_property_is_a_producer_and_a_call_scope() {
        // The dominant idiom in React components and common in NestJS: a class
        // member written as a field holding an arrow. Only `method_definition`
        // was read, so every one of these was missing from the graph — and so
        // was every call inside it, `fetch` included, because `collect_calls`
        // only ever runs from a symbol that was emitted.
        let f = facts(
            "src/Checkout.tsx",
            "export class Checkout {\n\
                 handleClick = () => { void fetch('/v1/charges'); };\n\
                 regular() {}\n\
                 label = 'pay';\n\
             }",
        );
        assert_eq!(
            names(&f),
            vec![
                "src/Checkout.Checkout.handleClick",
                "src/Checkout.Checkout.regular",
                "src/Checkout.Checkout",
            ]
            .into_iter()
            .map(String::from)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>(),
            "a field holding data is not a producer; one holding a function is"
        );
        let call = f
            .http_calls
            .iter()
            .find(|c| c.path == "/v1/charges")
            .expect("the fetch inside the arrow property is seen");
        assert_eq!(
            call.caller.as_deref(),
            Some("src/Checkout.Checkout.handleClick")
        );
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn declarations_nested_in_blocks_and_namespaces_are_emitted() {
        let f = facts(
            "src/svc.ts",
            "if (flag) {\n\
                 function nestedInIf() { void fetch('/v1/a'); }\n\
             }\n\
             try {\n\
                 const nestedInTry = () => { void fetch('/v1/b'); };\n\
             } catch (e) {\n\
                 function nestedInCatch() {}\n\
             }\n\
             export namespace NS {\n\
                 export function inNs() { void fetch('/v1/c'); }\n\
             }",
        );
        assert_eq!(
            names(&f),
            vec![
                "src/svc.NS.inNs",
                "src/svc.nestedInCatch",
                "src/svc.nestedInIf",
                "src/svc.nestedInTry",
            ],
            "a namespace qualifies what it holds; a plain block does not"
        );
        let mut paths: Vec<&str> = f.http_calls.iter().map(|c| c.path.as_str()).collect();
        paths.sort();
        assert_eq!(
            paths,
            vec!["/v1/a", "/v1/b", "/v1/c"],
            "the calls in those bodies were lost with them"
        );
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn a_class_expression_bound_to_a_name_is_a_class_with_methods() {
        // The grammar spells this `class`, not `class_declaration`, so it was
        // emitted as a plain `Const` and its methods not at all.
        let f = facts(
            "src/svc.ts",
            "export const Svc = class { run() { void fetch('/v1/run'); } };",
        );
        assert_eq!(names(&f), vec!["src/svc.Svc", "src/svc.Svc.run"]);
        assert_eq!(
            f.symbols.iter().find(|s| s.name == "Svc").map(|s| s.kind),
            Some(SymbolKind::Class)
        );
        assert_eq!(
            f.http_calls.first().and_then(|c| c.caller.as_deref()),
            Some("src/svc.Svc.run")
        );
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn export_default_declarations_are_emitted_under_their_own_name() {
        // The audit left this open, pending what field name the grammar exposes.
        // It is `declaration`, the same as a named export, so both forms already
        // arrive at `emit_decl` — pinned here so it stays that way.
        let f = facts(
            "src/svc.ts",
            "export default function handler() {}\n\
             export default class Svc { run() {} }",
        );
        assert_eq!(
            names(&f),
            vec!["src/svc.Svc", "src/svc.Svc.run", "src/svc.handler"]
        );
        assert!(
            f.symbols.iter().all(|s| s.visibility == Visibility::Public),
            "a default export is exported"
        );
    }

    #[test]
    fn resolves_relative_specifier() {
        assert_eq!(resolve_specifier("src/svc/api.ts", "./pay"), "src/svc/pay");
        assert_eq!(
            resolve_specifier("src/svc/api.ts", "../lib/pay"),
            "src/lib/pay"
        );
        assert_eq!(resolve_specifier("src/svc/api.ts", "react"), "react");
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn extracts_fn_class_and_type_producers() {
        let f = facts(
            "src/svc/pay.ts",
            "export function processRefund() {}\nexport class Service { charge() {} }\ninterface Doer { do(): void; }\ntype Alias = number;\nenum Color { Red }\nexport const helper = () => {};\nconst total = 0;",
        );
        let q: Vec<&str> = f
            .symbols
            .iter()
            .map(|s| s.qualified_name.as_str())
            .collect();
        assert!(q.contains(&"src/svc/pay.processRefund"));
        assert!(q.contains(&"src/svc/pay.Service"));
        assert!(q.contains(&"src/svc/pay.Service.charge"));
        assert!(q.contains(&"src/svc/pay.Doer"));
        assert!(q.contains(&"src/svc/pay.Alias"));
        assert!(q.contains(&"src/svc/pay.Color"));
        assert!(q.contains(&"src/svc/pay.helper"));
        assert!(q.contains(&"src/svc/pay.total"));

        let charge = f.symbols.iter().find(|s| s.name == "charge").unwrap();
        assert_eq!(charge.kind, SymbolKind::Method);
        let helper = f.symbols.iter().find(|s| s.name == "helper").unwrap();
        assert_eq!(helper.kind, SymbolKind::Fn);
        let refund = f
            .symbols
            .iter()
            .find(|s| s.name == "processRefund")
            .unwrap();
        assert_eq!(refund.visibility, Visibility::Public);
        let doer = f.symbols.iter().find(|s| s.name == "Doer").unwrap();
        assert_eq!(doer.visibility, Visibility::Private);
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn named_import_call_resolves_to_module_path() {
        let f = facts(
            "src/svc/api.ts",
            "import { processRefund } from './pay';\nexport function handle() { processRefund(); }",
        );
        let call = f
            .calls
            .iter()
            .find(|c| c.callee == "processRefund")
            .unwrap();
        assert_eq!(call.module.as_deref(), Some("src/svc/pay.processRefund"));
        assert!(!call.is_method);
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn aliased_named_import_binds_alias() {
        let f = facts(
            "src/svc/api.ts",
            "import { Ledger as L } from './pay';\nexport function handle() { L.charge(); }",
        );
        let call = f.calls.iter().find(|c| c.callee == "charge").unwrap();
        assert_eq!(call.module.as_deref(), Some("src/svc/pay.Ledger.charge"));
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn namespace_import_call_keys_on_module() {
        let f = facts(
            "src/svc/api.ts",
            "import * as pay from './pay';\nexport function handle() { pay.compute(); }",
        );
        let call = f.calls.iter().find(|c| c.callee == "compute").unwrap();
        assert_eq!(call.module.as_deref(), Some("src/svc/pay.compute"));
        assert!(!call.is_method);
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn value_method_call_is_marked_method() {
        let f = facts(
            "src/svc/api.ts",
            "export function handle(obj: Thing) { obj.method(); }",
        );
        let call = f.calls.iter().find(|c| c.callee == "method").unwrap();
        assert!(call.is_method);
        assert_eq!(call.module, None);
    }

    // ── JavaScript (shared walk, plus CommonJS `require`) ──

    #[cfg(feature = "javascript")]
    fn js_facts(path: &str, source: &str) -> FileFacts {
        let tree = riftr_scan_sitter::parse(source, Lang::JavaScript).expect("parses");
        extract(&SourceFile { path, source }, Lang::JavaScript, &tree)
    }

    #[cfg(feature = "javascript")]
    #[test]
    fn js_shares_the_walk_and_es_imports() {
        let f = js_facts(
            "src/svc/api.js",
            "import { processRefund } from './pay';\nexport function handle() { processRefund(); }\nconst helper = () => {};",
        );
        let q: Vec<&str> = f
            .symbols
            .iter()
            .map(|s| s.qualified_name.as_str())
            .collect();
        assert!(q.contains(&"src/svc/api.handle"));
        assert!(q.contains(&"src/svc/api.helper"));
        let call = f
            .calls
            .iter()
            .find(|c| c.callee == "processRefund")
            .unwrap();
        assert_eq!(call.module.as_deref(), Some("src/svc/pay.processRefund"));
    }

    #[cfg(feature = "javascript")]
    #[test]
    fn require_namespace_binding_keys_on_module() {
        let f = js_facts(
            "src/svc/api.js",
            "const pay = require('../lib/pay');\nfunction handle() { pay.compute(); }",
        );
        let call = f.calls.iter().find(|c| c.callee == "compute").unwrap();
        assert_eq!(call.module.as_deref(), Some("src/lib/pay.compute"));
        assert!(!call.is_method);
        // the require binding is not itself emitted as a producer
        assert!(!f.symbols.iter().any(|s| s.name == "pay"));
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn extracts_fetch_and_axios_client_calls() {
        let f = facts(
            "src/svc/api.ts",
            "export async function load(id: string) {\n\
               await fetch('/orgs/list');\n\
               await fetch(`/orgs/${id}/members`, { method: 'DELETE' });\n\
               await axios.post('https://api.example.com/pay/charge', {});\n\
               await axios('/health');\n\
             }",
        );
        let by_path = |p: &str| f.http_calls.iter().find(|c| c.path == p);

        let list = by_path("/orgs/list").unwrap();
        assert_eq!(list.method, "GET");
        assert_eq!(list.caller.as_deref(), Some("src/svc/api.load"));

        let members = by_path("/orgs/{}/members").unwrap();
        assert_eq!(members.method, "DELETE");

        let charge = by_path("/pay/charge").unwrap();
        assert_eq!(charge.method, "POST");

        let health = by_path("/health").unwrap();
        assert_eq!(health.method, "GET");
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn extracts_client_wrapper_calls_in_an_object_literal() {
        // radar-web's shape: a `request(method, path)` helper, and an object of
        // API methods whose arrows call it with literal method+path. The generic
        // `fetch(`${base}${path}`)` inside the helper carries no literal route and
        // is dropped; the wrapper call sites are what we keep.
        let f = facts(
            "src/lib/api.ts",
            "async function request(method: string, path: string) {\n\
               return fetch(`${API_BASE}${path}`, { method });\n\
             }\n\
             export const api = {\n\
               me: () => request('GET', '/auth/me'),\n\
               createOrg: (name: string) => request('POST', '/orgs'),\n\
             };",
        );
        let paths: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert!(paths.contains(&("GET", "/auth/me")), "{paths:?}");
        assert!(paths.contains(&("POST", "/orgs")), "{paths:?}");
        // the generic wrapper fetch (`{}{}`) is filtered out
        assert!(
            !f.http_calls
                .iter()
                .any(|c| c.path.chars().all(|ch| "{}/".contains(ch)))
        );
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn extracts_path_first_wrapper_calls_through_an_opaque_url_helper() {
        // riftr-frontend's shape: `request(path, init)` — the path leads, the
        // method rides in a `fetch`-style options object, and the URL is built by
        // a helper (`apiUrl(path)`) the extractor cannot reduce. The wrapper is
        // recognized by that helper carrying its `path` parameter, so each call
        // site's literal route is kept with the method its options name.
        let f = facts(
            "src/lib/api.ts",
            "function apiUrl(path: string) { return `${API_URL}${path}`; }\n\
             async function request<T>(path: string, init?: RequestInit): Promise<T> {\n\
               const res = await fetch(apiUrl(path), { credentials: 'include', ...init });\n\
               return res.json() as T;\n\
             }\n\
             export function fetchMe() { return request<Me>('/me') }\n\
             export function logout() { return request<void>('/auth/logout', { method: 'POST' }) }\n\
             export function ping() { return request('not-a-route') }",
        );
        let calls: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert!(calls.contains(&("GET", "/me")), "{calls:?}");
        assert!(calls.contains(&("POST", "/auth/logout")), "{calls:?}");
        // An argument that is not a route is not a request, wrapper or not.
        assert_eq!(calls.len(), 2, "{calls:?}");
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn a_wrapper_that_fixes_its_own_verb_keeps_it_at_every_call_site() {
        // The most common helper shape there is: one function per verb, the
        // method hardcoded in the helper's body, and nothing at the call site
        // naming it. Reading only the call site records `GET`, which equals no
        // `POST /v1/sessions` any server declares — so the dependency is lost and
        // a route nobody serves is published in its place.
        let f = facts(
            "src/lib/api.ts",
            "const post = (path: string, body: unknown) =>\n\
               fetch(apiUrl(path), { method: 'POST', body: JSON.stringify(body) });\n\
             const del = (path: string) => fetch(apiUrl(path), { method: 'DELETE' });\n\
             export const create = (x: Session) => post('/v1/sessions', x);\n\
             export const remove = (id: string) => del(`/v1/sessions/${id}`);",
        );
        let calls: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert!(calls.contains(&("POST", "/v1/sessions")), "{calls:?}");
        assert!(calls.contains(&("DELETE", "/v1/sessions/{}")), "{calls:?}");
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn a_method_that_is_not_a_verb_does_not_become_one() {
        // `{ method: 'card' }` is an options object about payment, not about
        // HTTP. Taking it at its word minted `CARD /v1/payments`; the call is a
        // `POST` the wrapper fixes, and that is what has to survive.
        //
        // This tests the *value* only, and `card` is not a verb — so it holds
        // whether or not the argument is read as options at all. A payload whose
        // `method` really does spell a verb is the case that needs the position
        // guard, and it is
        // `a_payload_field_named_method_is_not_the_requests_method` below.
        let f = facts(
            "src/lib/pay.ts",
            "const post = (p: string, o?: object) => fetch(apiUrl(p), { method: 'POST', ...o });\n\
             export const charge = () => post('/v1/payments', { method: 'card', amount: 10 });",
        );
        let calls: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert_eq!(calls, vec![("POST", "/v1/payments")], "{calls:?}");
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn a_call_sites_options_override_the_wrappers_verb_but_a_bare_string_does_not() {
        // The other half of the verb-specialized helper: a generic `request` that
        // *defaults* its method and spreads the caller's `init` over it. The node
        // is the same as a helper that fixes its verb, so the wrapper's method
        // cannot win unconditionally — `{ method: 'POST' }` written at the call
        // site is an override by construction, and the server declares `POST`.
        let f = facts(
            "src/lib/api.ts",
            "const request = (path: string, init?: RequestInit) =>\n\
               fetch(apiUrl(path), { method: 'GET', credentials: 'include', ...init });\n\
             export const create = (x: unknown) =>\n\
               request('/v1/sessions', { method: 'POST', body: x });",
        );
        let calls: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert_eq!(calls, vec![("POST", "/v1/sessions")], "{calls:?}");

        // A bare string is not an override: a helper that hardcodes its verb
        // takes no method, so `'HEAD'` there is a ref name, a mode, a key.
        let f = facts(
            "src/lib/git.ts",
            "const post = (path: string, ref: string) =>\n\
               fetch(apiUrl(path), { method: 'POST', body: ref });\n\
             export const tag = () => post('/v1/refs', 'HEAD');",
        );
        let calls: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert_eq!(calls, vec![("POST", "/v1/refs")], "{calls:?}");
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn a_bare_verb_is_read_at_the_verb_position_and_nowhere_else() {
        // A path-first wrapper whose second parameter is a git ref. Reading any
        // argument for a verb made `'HEAD'` the method and published
        // `HEAD /v1/repos/tree`, which no server declares — so the id
        // intersection missed and the real `GET` dependency was dropped.
        let f = facts(
            "src/lib/repos.ts",
            "const request = (path: string, ref: string) => fetch(apiUrl(path) + '?ref=' + ref);\n\
             export const tree = () => request('/v1/repos/tree', 'HEAD');",
        );
        let calls: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert_eq!(calls, vec![("GET", "/v1/repos/tree")], "{calls:?}");

        // The convention that does take a bare verb — first, path second — is
        // unaffected: that position is what makes the string a method.
        let f = facts(
            "src/lib/api.ts",
            "async function request(method: string, path: string) {\n\
               return fetch(`${API_BASE}${path}`, { method });\n\
             }\n\
             export const head = () => request('HEAD', '/v1/repos/tree');",
        );
        let calls: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert_eq!(calls, vec![("HEAD", "/v1/repos/tree")], "{calls:?}");
    }

    /// Every case's verb, sorted by path, as `(method, path)`.
    #[cfg(feature = "typescript")]
    fn methods(f: &FileFacts) -> Vec<(&str, &str)> {
        let mut calls: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        calls.sort_by_key(|(_, p)| *p);
        calls
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn a_verb_the_wrapper_fixes_structurally_is_not_overridden_at_the_call_site() {
        // Whether a call site *can* change the verb is decidable from the
        // source, and it is the only question worth asking. `axios.delete` puts
        // the verb in the callee, where no config reaches it; `{ ...init, method:
        // 'POST' }` puts the literal after the spread, which is how an SDK helper
        // makes its verb non-overridable on purpose. A flat "the call site wins"
        // reads both as the caller's, publishes `POST /v1/orgs/{}` and
        // `PUT /v1/orgs`, and loses the two edges the servers' DELETE and POST
        // would have matched.
        let f = facts(
            "src/lib/sdk.ts",
            "const del = (path: string, cfg?: object) => axios.delete(apiUrl(path), cfg);\n\
             const post = (path: string, init?: RequestInit) =>\n\
               fetch(apiUrl(path), { ...init, method: 'POST' });\n\
             export const drop = (id: string) => del(`/v1/orgs/${id}`, { method: 'GET' });\n\
             export const rename = () => post('/v1/orgs', { method: 'PUT' });",
        );
        assert_eq!(
            methods(&f),
            vec![("POST", "/v1/orgs"), ("DELETE", "/v1/orgs/{}")],
            "a fixed verb is the wrapper's, whatever the call site passes"
        );

        // The mirror stays open, because in JavaScript it is open: a spread
        // *after* the literal lets the caller's `method` through, and that is the
        // shape a generic `request` uses to default rather than fix.
        let f = facts(
            "src/lib/api.ts",
            "const request = (path: string, init?: RequestInit) =>\n\
               fetch(apiUrl(path), { method: 'GET', ...init });\n\
             const put = (path: string, body: unknown, opts?: RequestInit) =>\n\
               fetch(apiUrl(path), { method: 'PUT', body, ...opts });\n\
             export const create = () => request('/v1/sessions', { method: 'POST' });\n\
             export const touch = () => put('/v1/orgs', {}, { method: 'PATCH' });",
        );
        assert_eq!(
            methods(&f),
            vec![("PATCH", "/v1/orgs"), ("POST", "/v1/sessions")],
            "a defaulted verb still yields to the call site"
        );
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn options_a_wrapper_forwards_through_a_local_binding_still_reach_the_call_site() {
        // Reading only the parameter's own name is too literal a test of "does
        // this wrapper forward its options". A client that takes one option out
        // and passes the rest on binds a local first, and that is what this
        // org's frontend does — `const { timeoutMs, ...rest } = init ?? {}`, then
        // `{ credentials, ...rest }`. Missing it collapsed all five of its auth
        // calls to `GET`, which is the failure this whole change is about: a
        // dropped edge, invisible in the graph.
        let f = facts(
            "src/lib/api.ts",
            "async function request<T>(path: string, init?: RequestInit & { timeoutMs?: number }) {\n\
               const { timeoutMs, ...rest } = init ?? {};\n\
               return fetch(apiUrl(path), { credentials: 'include', ...rest });\n\
             }\n\
             export const logout = () => request('/auth/logout', { method: 'POST' });\n\
             export const me = () => request('/auth/me');",
        );
        assert_eq!(
            methods(&f),
            vec![("POST", "/auth/logout"), ("GET", "/auth/me")],
            "{f:?}"
        );

        // Unless the pattern took `method` out of it. Then the rest binding does
        // not carry one, and what the wrapper writes is what is sent.
        let f = facts(
            "src/lib/api.ts",
            "const request = (path: string, init?: RequestInit) => {\n\
               const { method, ...rest } = init ?? {};\n\
               return fetch(apiUrl(path), { ...rest, method: 'POST' });\n\
             };\n\
             export const create = () => request('/v1/orgs', { method: 'PUT' });",
        );
        assert_eq!(methods(&f), vec![("POST", "/v1/orgs")], "{f:?}");
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn options_a_wrapper_guards_on_the_way_through_still_reach_the_call_site() {
        // `init?: RequestInit` is optional by convention, so a wrapper that
        // forwards it guards it first — and `?? {}`, `|| {}`, `as`, `!` and
        // `Object.assign` are *the* ways to write that, not edge cases. Matching
        // only "the argument is an identifier, or a spread of one" recognizes
        // none of them: the wrapper is found, its path parameter is found, and
        // its options parameter is not — so `{ method: 'POST' }` at the call
        // site reaches nothing and every one of these collapses to `GET`. That
        // is a dropped edge per call site, silently, in the shape this whole
        // detection exists for. No test covered a guarded spread before this
        // one, which is how three rounds of fixes went past it.
        for options in [
            "{ credentials: 'include', ...(init ?? {}) }",
            "{ ...(init || {}) }",
            "{ ...(init as RequestInit) }",
            "{ ...init! }",
            "init ?? {}",
            "Object.assign({}, init)",
        ] {
            let f = facts(
                "src/lib/api.ts",
                &format!(
                    "const request = (path: string, init?: RequestInit) =>\n\
                       fetch(apiUrl(path), {options});\n\
                     export const create = () => request('/v1/orgs', {{ method: 'POST' }});"
                ),
            );
            assert_eq!(methods(&f), vec![("POST", "/v1/orgs")], "{options}");
        }

        // And the mirror, which is the reason this looks through guards rather
        // than for a mention. Descending far enough to see `init ?? {}` must not
        // also read a parameter that is only *named* inside the options object
        // as the options object: a serialized copy, one field, an argument to
        // some other helper. Admitting those puts a payload's own `method` back
        // in charge of the request's method — the defect
        // `a_payload_field_named_method_is_not_the_requests_method` covers, from
        // the other side.
        for options in [
            "{ body: JSON.stringify(init) }",
            "{ signal: init.signal }",
            "{ headers: buildHeaders(init) }",
            "{ body: { ...init } }",
        ] {
            let f = facts(
                "src/lib/hooks.ts",
                &format!(
                    "const send = (path: string, init?: RequestInit) =>\n\
                       fetch(apiUrl(path), {options});\n\
                     export const hook = (url: string) =>\n\
                       send('/v1/webhooks', {{ url, method: 'PUT' }});"
                ),
            );
            assert_eq!(
                methods(&f),
                vec![("GET", "/v1/webhooks")],
                "the wrapper writes no method and forwards none, so the request \
                 is a GET and the payload's `method: 'PUT'` is a webhook's \
                 delivery method: {options}"
            );
        }
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn a_payload_field_named_method_is_not_the_requests_method() {
        // `post(path, body)` forwards its second parameter as a *body*: nothing
        // in it is ever read by `fetch` as options. So a webhook's delivery
        // method, a job's dispatch method, an auth config's method — all of which
        // routinely spell a verb — must not become the request's. Scanning every
        // non-path argument for an object with a `method` key published
        // `PUT /v1/webhooks` and `GET /v1/jobs`; both are `POST`, and both edges
        // were lost. The `{ method: 'card' }` guard above cannot catch this: it
        // holds only because `card` is not in `HTTP_METHODS`.
        let f = facts(
            "src/lib/hooks.ts",
            "const post = (path: string, body: unknown) =>\n\
               fetch(apiUrl(path), { method: 'POST', body: JSON.stringify(body) });\n\
             export const createWebhook = (url: string) =>\n\
               post('/v1/webhooks', { url, method: 'PUT' });\n\
             export const enqueue = (target: string) =>\n\
               post('/v1/jobs', { method: 'get', target });",
        );
        assert_eq!(
            methods(&f),
            vec![("POST", "/v1/jobs"), ("POST", "/v1/webhooks")],
            "a wrapper with no options parameter admits no call-site override"
        );
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn a_bare_verb_is_read_only_where_the_wrapper_binds_it_into_method() {
        // The position rule read argument 0 whenever the path was at 1, which is
        // the same coin flip one argument to the left: a git ref and a display
        // mode sit exactly there. Neither wrapper binds its first parameter into
        // `method` — one appends it to a query string, the other too — so neither
        // call names a verb, and both are the `GET` a client defaults to.
        let f = facts(
            "src/lib/repos.ts",
            "const atRef = (ref: string, path: string) => fetch(apiUrl(path) + '?ref=' + ref);\n\
             const render = (mode: string, path: string) => fetch(apiUrl(path) + '?mode=' + mode);\n\
             export const tree = () => atRef('HEAD', '/v1/repos/tree');\n\
             export const view = () => render('options', '/v1/diff/view');",
        );
        assert_eq!(
            methods(&f),
            vec![("GET", "/v1/diff/view"), ("GET", "/v1/repos/tree")],
            "a string is a verb because the wrapper binds it, not because of where it sits"
        );

        // And the binding is what makes it one wherever it sits — including the
        // second argument of a path-first wrapper, which the position rule
        // refused outright and read as `GET`.
        let f = facts(
            "src/lib/api.ts",
            "const request = (path: string, method: string) => fetch(apiUrl(path), { method });\n\
             export const drop = (id: string) => request(`/v1/orgs/${id}`, 'DELETE');",
        );
        assert_eq!(methods(&f), vec![("DELETE", "/v1/orgs/{}")], "{f:?}");
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn a_verb_named_method_on_an_unknown_receiver_is_not_a_client() {
        // A local helper forwarding its parameter into `something.get(…)`. The
        // property is spelled like a verb, but the receiver is a cache, a map, a
        // signal — the wrapper detector cannot require a path-shaped argument
        // (that is the whole point of a wrapper), so a named client is the only
        // evidence left. Live shape: riftr-frontend's
        // `const radius = (key) => byKey().get(key)?.inDiff ? R_IN : R_OUT`.
        let f = facts(
            "src/components/Graph.tsx",
            "const icon = (key: string) => iconCache.get(key);\n\
             export function logo() { return icon('/assets/logo.svg') }",
        );
        assert!(f.http_calls.is_empty(), "{:?}", f.http_calls);
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn a_helper_that_never_reaches_a_client_is_not_a_wrapper() {
        // Same call shape, no `fetch`/`axios` anywhere in the helper: a router
        // navigation or a translation lookup must not become a network
        // dependency on whichever repo happens to serve that path.
        let f = facts(
            "src/app/nav.ts",
            "function navigate(path: string) { history.pushState({}, '', path) }\n\
             export function goHome() { navigate('/repos') }",
        );
        assert!(f.http_calls.is_empty(), "{:?}", f.http_calls);
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn extracts_concatenated_client_urls() {
        // A literal-rooted `+` concatenation keeps its path; the interpolated
        // segment collapses to `{}`, matching a served `/orgs/:id` route.
        let f = facts(
            "src/svc/api.ts",
            "export async function load(id: string) {\n\
               await fetch('/orgs/' + id + '/members');\n\
               await axios.get('/repos/' + id);\n\
             }",
        );
        let paths: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert!(paths.contains(&("GET", "/orgs/{}/members")), "{paths:?}");
        assert!(paths.contains(&("GET", "/repos/{}")), "{paths:?}");
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn extracts_instance_client_calls_and_ignores_non_http_getters() {
        let f = facts(
            "src/svc/api.ts",
            "export async function load(id: string) {\n\
               await this.api.get('/orgs');\n\
               await client.post('/pay/charge', { amount: 1 });\n\
               const v = cache.get('some-key');\n\
               const m = items.map(x => x);\n\
             }",
        );
        let paths: Vec<(&str, &str)> = f
            .http_calls
            .iter()
            .map(|c| (c.method.as_str(), c.path.as_str()))
            .collect();
        assert!(paths.contains(&("GET", "/orgs")), "{paths:?}");
        assert!(paths.contains(&("POST", "/pay/charge")), "{paths:?}");
        // `cache.get('some-key')` (no leading slash) and `items.map(...)` are not HTTP.
        assert_eq!(f.http_calls.len(), 2, "{paths:?}");
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn extracts_express_routes_served() {
        // `app`/`router` receivers with a path literal register routes; the inline
        // handler and the named-callback form are both registrations, not calls.
        let f = facts(
            "src/server.ts",
            "const app = express();\n\
             const router = express.Router();\n\
             app.get('/users', (req, res) => res.send('ok'));\n\
             router.post('/orgs/:id', createOrg);\n\
             app.delete('/users/:id/sessions', (req, res) => {});",
        );
        let routes: Vec<(&str, &str)> = f
            .routes
            .iter()
            .map(|r| (r.method.as_str(), r.path.as_str()))
            .collect();
        assert!(routes.contains(&("GET", "/users")), "{routes:?}");
        assert!(routes.contains(&("POST", "/orgs/:id")), "{routes:?}");
        assert!(
            routes.contains(&("DELETE", "/users/:id/sessions")),
            "{routes:?}"
        );
        // Registrations are producers, not outbound calls.
        assert!(f.http_calls.is_empty(), "{:?}", f.http_calls);
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn extracts_nestjs_controller_routes() {
        // The class `@Controller('cats')` prefix joins each method's verb decorator
        // sub-path; a bare `@Post()` inherits the prefix alone.
        let f = facts(
            "src/cats.controller.ts",
            "@Controller('cats')\n\
             export class CatsController {\n\
               @Get(':id')\n\
               findOne() {}\n\
               @Post()\n\
               create() {}\n\
             }",
        );
        let routes: Vec<(&str, &str)> = f
            .routes
            .iter()
            .map(|r| (r.method.as_str(), r.path.as_str()))
            .collect();
        assert!(routes.contains(&("GET", "/cats/:id")), "{routes:?}");
        assert!(routes.contains(&("POST", "/cats")), "{routes:?}");
        let find = f.routes.iter().find(|r| r.method == "GET").unwrap();
        assert_eq!(find.handler.as_deref(), Some("findOne"));
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn client_get_is_not_misclassified_as_a_route() {
        // `client.get('/orgs')` has the same shape as `app.get('/orgs', h)` but no
        // handler and a non-router receiver, so it stays an outbound call.
        let f = facts(
            "src/svc/api.ts",
            "export async function load() {\n\
               await client.get('/orgs');\n\
               await this.api.post('/pay', { amount: 1 });\n\
             }",
        );
        assert!(f.routes.is_empty(), "{:?}", f.routes);
        assert_eq!(f.http_calls.len(), 2, "{:?}", f.http_calls);
    }

    #[cfg(feature = "javascript")]
    #[test]
    fn require_destructured_binding_resolves_names() {
        let f = js_facts(
            "src/svc/api.js",
            "const { refund, charge: c } = require('./ops');\nfunction handle() { refund(); c(); }",
        );
        let refund = f.calls.iter().find(|c| c.callee == "refund").unwrap();
        assert_eq!(refund.module.as_deref(), Some("src/svc/ops.refund"));
        let charge = f.calls.iter().find(|c| c.callee == "c").unwrap();
        assert_eq!(charge.module.as_deref(), Some("src/svc/ops.charge"));
    }
}
