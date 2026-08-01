//! The producer/consumer dependency graph.
//!
//! A [`RepoGraph`] is a set of [`Node`]s (files, symbols, modules — later
//! packages, routes, services) joined by directed [`Edge`]s. The producer side
//! of an edge is `from` for `Defines` (a file produces a symbol) and `to` for
//! `Calls`/`Imports` (the callee/module is produced, the caller consumes it).
//!
//! Every node has a content-addressed [`NodeId`] = `sha256("{kind}:{identity}")`.
//! Two files that reference the same qualified name therefore mint the *same*
//! id — that is how cross-file (and later cross-repo) identity holds without a
//! full name resolver, and what makes an incremental, blob-keyed cache possible.
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::collections::HashMap;

use riftr_scan_sha2::{Digest, Sha256};
use serde::{Deserialize, Serialize};

/// Bumped whenever the on-disk graph shape **or node identity** changes.
///
/// `v3`: an outbound HTTP call that spelled a literal host carries it in the
/// route node's identity, so such a call no longer shares a node with an
/// internal route of the same path (see [`Node::route_at`]). `content_hash` now
/// covers the serialized nodes and edges rather than their identities alone, so
/// every graph's hash moves once. A `Handles` edge relation joins a route to the
/// function answering it, and `RepoGraph::unresolved` reports the call sites the
/// resolver declined — both additive.
///
/// `v2`: Rust qualified names are anchored on the owning crate
/// (`crate::pay::refund` → `alpha::pay::refund`), which changes the identity key,
/// hence the `NodeId` and the `content_hash` of every Rust symbol and module
/// node. Added fields are backward compatible; identity is not — a consumer that
/// stores graphs and joins them across revisions by `NodeId` sees every Rust node
/// deleted and recreated, and any stored reference to a `v1` id dangles. `v1`
/// graphs must be rescanned, not migrated: there is no way to recover the crate a
/// `crate::`-prefixed name belonged to.
pub const SCHEMA_VERSION: &str = "riftr-scan.graph.v3";

// ── identity ─────────────────────────────────────────────────────────────────

/// Content-addressed node identity: `sha256("{kind}:{identity_key}")`, hex.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Serialize, Deserialize)]
pub struct NodeId(pub String);

/// Mint a node id from its kind and a kind-specific identity key.
pub fn node_id(kind: NodeKind, identity_key: &str) -> NodeId {
    let mut h = Sha256::new();
    h.update(kind.tag().as_bytes());
    h.update(b":");
    h.update(identity_key.as_bytes());
    NodeId(hex(&h.finalize()))
}

/// A symbol's identity key: its qualified name plus kind, so `foo` the function
/// and `foo` the struct never collide.
pub fn symbol_key(qualified_name: &str, kind: SymbolKind) -> String {
    format!("{qualified_name}:{}", kind.tag())
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

// ── enums ────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    File,
    Symbol,
    Module,
    Package,
    Route,
    Service,
}

impl NodeKind {
    pub fn tag(self) -> &'static str {
        match self {
            NodeKind::File => "file",
            NodeKind::Symbol => "symbol",
            NodeKind::Module => "module",
            NodeKind::Package => "package",
            NodeKind::Route => "route",
            NodeKind::Service => "service",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Fn,
    Method,
    Struct,
    Enum,
    Trait,
    TypeAlias,
    Union,
    Const,
    Static,
    Class,
    Interface,
    Other,
}

impl SymbolKind {
    pub fn tag(self) -> &'static str {
        match self {
            SymbolKind::Fn => "fn",
            SymbolKind::Method => "method",
            SymbolKind::Struct => "struct",
            SymbolKind::Enum => "enum",
            SymbolKind::Trait => "trait",
            SymbolKind::TypeAlias => "type_alias",
            SymbolKind::Union => "union",
            SymbolKind::Const => "const",
            SymbolKind::Static => "static",
            SymbolKind::Class => "class",
            SymbolKind::Interface => "interface",
            SymbolKind::Other => "other",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    Public,
    Crate,
    Private,
    Unknown,
}

/// How sure we are an edge is real. `Resolved` = the target was pinned by import
/// path; `Inferred` = matched on a unique bare name.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Resolved,
    Inferred,
}

impl Confidence {
    /// Higher is surer. Used when the same edge is proposed twice: the graph
    /// keeps the best evidence offered for it, not the first offered.
    fn rank(self) -> u8 {
        match self {
            Confidence::Resolved => 1,
            Confidence::Inferred => 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeRel {
    /// File → Symbol: the file produces this symbol.
    Defines,
    /// Symbol → Symbol: the caller consumes the callee.
    Calls,
    /// File → Module: the file consumes this module.
    Imports,
    /// File → Route: the file produces (serves) this HTTP endpoint.
    Serves,
    /// Symbol/File → Route: the caller consumes this endpoint over HTTP.
    CallsHttp,
    /// Symbol → Route: this function is the route's handler — the code that
    /// answers a request to it.
    ///
    /// `Serves` says which *file* declares a route; this says which *function*
    /// runs. Both point at the route, as `CallsHttp` does, so an inbound call
    /// chains through the route node to the code that handles it: `caller
    /// --CallsHttp--> route <--Handles-- handler`. That chain is what the
    /// extracted `RouteDef::handler` was for, and until now nothing read it.
    Handles,
}

impl EdgeRel {
    pub fn tag(self) -> &'static str {
        match self {
            EdgeRel::Defines => "defines",
            EdgeRel::Calls => "calls",
            EdgeRel::Imports => "imports",
            EdgeRel::Serves => "serves",
            EdgeRel::CallsHttp => "calls_http",
            EdgeRel::Handles => "handles",
        }
    }
}

/// Canonicalize an HTTP route path so a server's declaration and a client's call
/// mint the same identity: every path parameter — `:id`, `{id}`, `<id>`, `*rest`
/// — collapses to a single `{}` placeholder.
pub fn normalize_route_path(path: &str) -> String {
    let is_param = |s: &str| {
        s.starts_with(':')
            || s.starts_with('*')
            || (s.starts_with('{') && s.ends_with('}'))
            || (s.starts_with('<') && s.ends_with('>'))
    };
    path.split('/')
        .map(|s| if is_param(s) { "{}" } else { s })
        .collect::<Vec<_>>()
        .join("/")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Span {
    pub start_line: u32,
    pub end_line: u32,
}

// ── cross-repo namespaces ──────────────────────────────────────────────────────

/// A namespace prefix a repository publishes under — its go.mod module path, its
/// package.json name, its crate name, or a top-level Python package. Another
/// repo's import of that prefix is what attributes a cross-repo dependency back
/// to this repo. `family` groups languages that share an import namespace, so a
/// package.json root matches both TypeScript and JavaScript consumers.
///
/// `dir` is the repo-relative directory of the manifest that declared the prefix
/// (empty at the repo root). A monorepo publishes several prefixes from several
/// directories, and an import under one of them is relative to *its* directory —
/// `github.com/x/pay/internal/db`, declared by `services/pay/go.mod`, is
/// `services/pay/internal/db`, not `internal/db`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleRoot {
    pub prefix: String,
    pub family: String,
    #[serde(default)]
    pub dir: String,
}

/// The import-namespace family of a language tag. All ECMAScript dialects resolve
/// specifiers identically, so they collapse to one family; every other language
/// is its own.
pub fn lang_family(lang: &str) -> &str {
    match lang {
        "typescript" | "tsx" | "javascript" => "ecma",
        other => other,
    }
}

/// The path separator a family's import strings use: Rust joins on `::`, every
/// other family on `/`.
pub fn family_separator(family: &str) -> &'static str {
    if family == "rust" { "::" } else { "/" }
}

/// Whether import string `module` falls under namespace `prefix` for `family`:
/// an exact match, or `prefix` followed by the family separator.
pub fn module_under(module: &str, prefix: &str, family: &str) -> bool {
    module == prefix || module.starts_with(&format!("{prefix}{}", family_separator(family)))
}

// ── what the scan could not do ─────────────────────────────────────────────────

/// A file the scan listed but did not analyse, and why.
///
/// A graph is only as complete as the files behind it, and a file dropped in
/// silence is indistinguishable from a file with nothing to say. Every guard that
/// refuses a file records one of these instead of shrinking the graph quietly.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SkippedFile {
    pub path: String,
    pub reason: String,
}

/// What the scanner actually detects for one language.
///
/// Every fact category is counted per graph, so a category an extractor does not
/// implement reports `0` — the same number a repository that genuinely has none
/// reports. That is a claim of coverage the scanner cannot back, so each scanned
/// language states its own gaps here and the CLI prints them next to the counts.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LangCoverage {
    pub lang: String,
    /// Fact categories this language's extractor implements, sorted.
    pub detects: Vec<String>,
    /// Categories it does not — where a `0` means "not looked for", not "none".
    pub missing: Vec<String>,
    /// The routing and HTTP-client libraries the `routes`/`http_calls` detectors
    /// recognize. A service built on anything else contributes no network edges,
    /// which is the difference between "no runtime coupling" and "not detected".
    pub libraries: Vec<String>,
    /// Whether this repository's qualified symbol names for this language are
    /// rooted in a namespace it publishes. When false they are derived from the
    /// file path or the package directory, so the same name in two repos is a
    /// shared layout rather than a shared symbol, and cross-repo symbol
    /// collisions are not reported.
    ///
    /// A fact about the scanned repository, not about the language: Rust names
    /// are crate-rooted only where a `Cargo.toml` was found, so a Rust repository
    /// without one reports `false` — which is what the linker will actually do.
    pub namespaced_symbols: bool,
}

/// Call sites the scan saw and could not turn into a `Calls` edge.
///
/// The resolver is deliberately unwilling to guess: a method call on a receiver
/// whose type it cannot know (`x.foo()`) produces nothing rather than linking
/// every `.map()` in the repository to one homonym. That is the right trade, but
/// it is invisible in the output — and in object-oriented TypeScript, Python or
/// Go the *majority* of calls are method calls, so `calls: 12` on a 50 000-line
/// repository reads as a fact about the code when it is a fact about the tool.
///
/// Counting what was dropped is what separates the two. A reader comparing
/// `unresolved.method_calls` against the edges can see how much of the call
/// graph is missing, and why.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnresolvedCalls {
    /// Calls on a receiver whose type the scan cannot determine (`x.foo()`).
    /// Resolving them needs per-language type inference the extractors do not
    /// do; a bare-name match would link the wrong symbol at full confidence.
    pub method_calls: usize,
    /// Calls whose callee was bound by an import that resolves outside this
    /// repository, or ambiguously within it. The cross-repo pass may still
    /// account for them; a same-named local symbol never will.
    pub external_or_ambiguous: usize,
    /// Calls naming a symbol this repository defines more than once, where
    /// picking one would be a coin toss.
    pub ambiguous_name: usize,
    /// Calls whose enclosing symbol is not in the graph, so there is nothing to
    /// draw the edge *from* — a call inside a declaration the extractor does not
    /// emit.
    pub unknown_caller: usize,
}

impl UnresolvedCalls {
    /// Every call site that produced no edge.
    pub fn total(&self) -> usize {
        self.method_calls + self.external_or_ambiguous + self.ambiguous_name + self.unknown_caller
    }
}

// ── nodes & edges ────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Node {
    pub id: NodeId,
    pub kind: NodeKind,
    pub name: String,
    pub qualified_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span: Option<Span>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol_kind: Option<SymbolKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visibility: Option<Visibility>,
    /// For a route node minted from a call that spelled a literal host: that
    /// host, lower-cased and without its port. `None` on a served route (a
    /// server declares a path, never its own address) and on a call whose base
    /// URL lives in a variable. It is part of the node's identity, so a call to
    /// a third party never lands on the node an internal route occupies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

impl Node {
    /// A source file node, keyed on its repo-relative path.
    pub fn file(path: &str, lang: &str) -> Node {
        Node {
            id: node_id(NodeKind::File, path),
            kind: NodeKind::File,
            name: path.rsplit('/').next().unwrap_or(path).to_string(),
            qualified_name: path.to_string(),
            path: Some(path.to_string()),
            span: None,
            lang: Some(lang.to_string()),
            symbol_kind: None,
            visibility: None,
            host: None,
        }
    }

    /// An HTTP route node, keyed on `{METHOD} {normalized_path}` so a served
    /// route and a client call to it converge on one id. Deliberately carries no
    /// file path — that link is the `Serves` edge — so the identity is the same
    /// wherever the route is seen (server side or caller side).
    pub fn route(method: &str, path: &str) -> Node {
        Node::route_at(None, method, path)
    }

    /// A route node for a call that named a literal host.
    ///
    /// The host is part of the identity: without it, a call to
    /// `https://api.stripe.com/v1/charges` minted the *same* node as an internal
    /// `POST /v1/charges`, and every consumer of that node — the cross-repo
    /// linker most of all — read the two as the same endpoint. Generic paths
    /// (`POST /login`, `GET /users/{}`) paired up services with no relationship
    /// whatever, and the result was reported as a dependency with a weight.
    ///
    /// A call whose base URL lives in a variable passes `None` and keeps the
    /// hostless identity, which is the case where matching on method and path is
    /// what was meant — and the common one, since services configure their peers
    /// rather than hard-coding them.
    pub fn route_at(host: Option<&str>, method: &str, path: &str) -> Node {
        let path = normalize_route_path(path);
        let key = match host {
            Some(h) => format!("{} {}{path}", method.to_uppercase(), h.to_ascii_lowercase()),
            None => format!("{} {path}", method.to_uppercase()),
        };
        Node {
            id: node_id(NodeKind::Route, &key),
            kind: NodeKind::Route,
            name: key.clone(),
            qualified_name: key,
            path: None,
            span: None,
            lang: None,
            symbol_kind: None,
            visibility: None,
            host: host.map(|h| h.to_ascii_lowercase()),
        }
    }

    /// A module node, keyed on its qualified path (`crate::foo::bar`). Modules
    /// external to the repo still get a node so consumers point somewhere.
    pub fn module(qualified: &str) -> Node {
        Node {
            id: node_id(NodeKind::Module, qualified),
            kind: NodeKind::Module,
            name: qualified
                .rsplit("::")
                .next()
                .unwrap_or(qualified)
                .to_string(),
            qualified_name: qualified.to_string(),
            path: None,
            span: None,
            lang: None,
            symbol_kind: None,
            visibility: None,
            host: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Edge {
    pub from: NodeId,
    pub to: NodeId,
    pub rel: EdgeRel,
    pub confidence: Confidence,
}

// ── graph ────────────────────────────────────────────────────────────────────

/// One repository's dependency graph at a revision.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RepoGraph {
    pub schema_version: String,
    pub repo: String,
    pub rev: String,
    pub default_branch: String,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    /// Namespaces this repo publishes under, for cross-repo linking. Empty until
    /// the scan detects them; `default` so older graphs still deserialize.
    #[serde(default)]
    pub module_roots: Vec<ModuleRoot>,
    /// Source files the scan listed but refused to analyse — too large to hold in
    /// memory, or nested past the depth the extractors can walk. Their symbols,
    /// imports and calls are missing from `nodes` and `edges`.
    #[serde(default)]
    pub skipped: Vec<SkippedFile>,
    /// What the scanner detects for each language present in this repo, so a zero
    /// count can be read as "none found" only where it was actually looked for.
    #[serde(default)]
    pub coverage: Vec<LangCoverage>,
    /// Call sites the scan saw and declined to resolve. The `Calls` edge count
    /// alone cannot be read without it: most calls in object-oriented code are
    /// method calls, which the resolver drops rather than guess at.
    #[serde(default)]
    pub unresolved: UnresolvedCalls,
}

impl RepoGraph {
    /// A content hash over the (already sorted) nodes and edges — stable across
    /// runs, so a scheduler can skip re-emitting an unchanged graph.
    ///
    /// It hashes each node and each edge as it will be *serialized*, not just
    /// its identity. Hashing only `NodeId`s and `(from, to, rel)` made the hash
    /// blind to almost everything a consumer reads: a symbol that moved to
    /// another file, a span that shifted, a `lang`, `symbol_kind` or
    /// `visibility` correction, an edge promoted from `Inferred` to `Resolved`
    /// — none of them moved the hash, because none of them are part of an
    /// identity. A scheduler told the hash was unchanged then skipped
    /// re-emitting a graph whose JSON had genuinely changed, which is the one
    /// promise this function exists to keep.
    ///
    /// Serde emits a struct's fields in declaration order and the node and edge
    /// lists are sorted by [`GraphBuilder::finish`], so the bytes fed here are
    /// canonical. Repository-level metadata (`repo`, `rev`, `default_branch`,
    /// `skipped`, `coverage`, `module_roots`) is deliberately still excluded:
    /// this is a hash of the *graph*, and two revisions that produce the same
    /// graph should compare equal.
    ///
    /// A node or edge that fails to serialize is folded in as a fixed marker
    /// rather than skipped, so an unhashable value can never make two different
    /// graphs agree.
    pub fn content_hash(&self) -> String {
        let mut h = Sha256::new();
        for n in &self.nodes {
            match serde_json::to_vec(n) {
                Ok(bytes) => h.update(&bytes),
                Err(_) => h.update(b"<unserializable node>"),
            }
            h.update(b"\n");
        }
        for e in &self.edges {
            match serde_json::to_vec(e) {
                Ok(bytes) => h.update(&bytes),
                Err(_) => h.update(b"<unserializable edge>"),
            }
            h.update(b"\n");
        }
        hex(&h.finalize())
    }
}

/// Accumulates nodes and edges, deduplicating both by identity, then emits a
/// deterministically ordered [`RepoGraph`].
#[derive(Default)]
pub struct GraphBuilder {
    nodes: HashMap<NodeId, Node>,
    edges: HashMap<(NodeId, NodeId, EdgeRel), Edge>,
}

impl GraphBuilder {
    /// Insert a node (first writer wins) and return its id.
    pub fn add_node(&mut self, node: Node) -> NodeId {
        let id = node.id.clone();
        self.nodes.entry(id.clone()).or_insert(node);
        id
    }

    /// Insert a directed edge, deduplicated on `(from, to, rel)`, keeping the
    /// **highest** confidence offered for it.
    ///
    /// The same edge is reached by more than one route: a call resolved through
    /// an import path and again by a unique bare name, an import matched exactly
    /// in one file and by suffix in another. First-writer-wins made the label
    /// depend on the order the assembler happened to visit files in — the same
    /// edge could read `Inferred` on one run and `Resolved` on the next, and a
    /// consumer filtering on `Resolved` would see it appear and disappear. The
    /// best evidence anyone offered for an edge is the truth about that edge.
    pub fn add_edge(&mut self, from: NodeId, to: NodeId, rel: EdgeRel, confidence: Confidence) {
        self.edges
            .entry((from.clone(), to.clone(), rel))
            .and_modify(|e| {
                if confidence.rank() > e.confidence.rank() {
                    e.confidence = confidence;
                }
            })
            .or_insert(Edge {
                from,
                to,
                rel,
                confidence,
            });
    }

    pub fn finish(self, repo: &str, rev: &str, default_branch: &str) -> RepoGraph {
        let mut nodes: Vec<Node> = self.nodes.into_values().collect();
        nodes.sort_by(|a, b| a.id.0.cmp(&b.id.0));
        let mut edges: Vec<Edge> = self.edges.into_values().collect();
        edges.sort_by(|a, b| {
            (&a.from.0, &a.to.0, a.rel.tag()).cmp(&(&b.from.0, &b.to.0, b.rel.tag()))
        });
        RepoGraph {
            schema_version: SCHEMA_VERSION.to_string(),
            repo: repo.to_string(),
            rev: rev.to_string(),
            default_branch: default_branch.to_string(),
            nodes,
            edges,
            module_roots: Vec::new(),
            skipped: Vec::new(),
            coverage: Vec::new(),
            unresolved: UnresolvedCalls::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_qualified_name_mints_same_id() {
        let a = node_id(NodeKind::Module, "crate::foo");
        let b = node_id(NodeKind::Module, "crate::foo");
        assert_eq!(a, b);
        assert_ne!(a, node_id(NodeKind::Module, "crate::bar"));
        // kind is part of the key
        assert_ne!(
            node_id(NodeKind::Module, "crate::foo"),
            node_id(NodeKind::File, "crate::foo")
        );
    }

    #[test]
    fn route_identity_is_method_and_normalized_path() {
        // param syntax collapses, so different spellings of the same route converge
        let axum = Node::route("get", "/orgs/{org_id}/members");
        let colon = Node::route("GET", "/orgs/:id/members");
        assert_eq!(axum.id, colon.id);
        assert_eq!(axum.qualified_name, "GET /orgs/{}/members");
        // method and path each matter
        assert_ne!(Node::route("get", "/x").id, Node::route("post", "/x").id);
        assert_ne!(Node::route("get", "/x").id, Node::route("get", "/y").id);
    }

    #[test]
    fn a_spelled_host_is_part_of_a_route_identity() {
        // A call to a third party must not land on the node an internal route
        // occupies. It used to: the host was discarded, so these were one node.
        let stripe = Node::route_at(Some("api.stripe.com"), "POST", "/v1/charges");
        let ours = Node::route("POST", "/v1/charges");
        assert_ne!(stripe.id, ours.id);
        assert_eq!(stripe.qualified_name, "POST api.stripe.com/v1/charges");
        assert_eq!(stripe.host.as_deref(), Some("api.stripe.com"));

        // A served route never carries a host — a server declares a path, not
        // its own address — so `route` and a hostless call still converge.
        assert!(ours.host.is_none());
        assert_eq!(ours.id, Node::route_at(None, "post", "/v1/charges").id);

        // Two hosts are two identities; case is not one of them.
        assert_ne!(
            Node::route_at(Some("a.example.com"), "GET", "/x").id,
            Node::route_at(Some("b.example.com"), "GET", "/x").id
        );
        assert_eq!(
            Node::route_at(Some("Billing"), "GET", "/x").id,
            Node::route_at(Some("billing"), "GET", "/x").id
        );
    }

    #[test]
    fn builder_dedupes_and_orders() {
        let mut b = GraphBuilder::default();
        let f = b.add_node(Node::file("src/a.rs", "rust"));
        let m = b.add_node(Node::module("crate::x"));
        let _ = b.add_node(Node::module("crate::x")); // duplicate
        b.add_edge(f.clone(), m.clone(), EdgeRel::Imports, Confidence::Resolved);
        b.add_edge(f, m, EdgeRel::Imports, Confidence::Resolved); // duplicate
        let g = b.finish("repo", "main", "main");
        assert_eq!(g.nodes.len(), 2);
        assert_eq!(g.edges.len(), 1);
        // deterministic hash
        assert_eq!(g.content_hash(), g.content_hash());
    }

    /// A one-edge graph, so a test can vary exactly one thing about it.
    fn one_edge(confidence: Confidence) -> RepoGraph {
        let mut b = GraphBuilder::default();
        let f = b.add_node(Node::file("src/a.rs", "rust"));
        let m = b.add_node(Node::module("crate::x"));
        b.add_edge(f, m, EdgeRel::Imports, confidence);
        b.finish("repo", "main", "main")
    }

    #[test]
    fn an_edge_offered_twice_keeps_the_best_confidence_not_the_first() {
        // The same edge is reachable by more than one route — an import matched
        // exactly here and by suffix there. `or_insert` kept whichever the
        // assembler happened to reach first, so the label depended on file
        // visit order rather than on the evidence.
        let inferred_then_resolved = {
            let mut b = GraphBuilder::default();
            let f = b.add_node(Node::file("src/a.rs", "rust"));
            let m = b.add_node(Node::module("crate::x"));
            b.add_edge(f.clone(), m.clone(), EdgeRel::Imports, Confidence::Inferred);
            b.add_edge(f, m, EdgeRel::Imports, Confidence::Resolved);
            b.finish("repo", "main", "main")
        };
        assert_eq!(
            inferred_then_resolved.edges[0].confidence,
            Confidence::Resolved,
            "a pinned resolution must not be shadowed by an earlier guess"
        );

        // …and the reverse order gives the same answer, which is the point: the
        // label is a fact about the edge, not about the walk.
        let resolved_then_inferred = {
            let mut b = GraphBuilder::default();
            let f = b.add_node(Node::file("src/a.rs", "rust"));
            let m = b.add_node(Node::module("crate::x"));
            b.add_edge(f.clone(), m.clone(), EdgeRel::Imports, Confidence::Resolved);
            b.add_edge(f, m, EdgeRel::Imports, Confidence::Inferred);
            b.finish("repo", "main", "main")
        };
        assert_eq!(
            resolved_then_inferred.edges[0].confidence,
            Confidence::Resolved
        );
        assert_eq!(
            inferred_then_resolved.content_hash(),
            resolved_then_inferred.content_hash()
        );
    }

    #[test]
    fn the_content_hash_moves_when_the_graph_a_consumer_reads_moves() {
        // Every field below is one a consumer reads and none is part of a node
        // or edge identity, so hashing identities alone left the hash unchanged
        // while the emitted JSON changed — and a scheduler skipped re-emitting
        // a graph that had genuinely moved.
        let base = one_edge(Confidence::Resolved);

        // (a) the confidence of an edge
        assert_ne!(
            base.content_hash(),
            one_edge(Confidence::Inferred).content_hash(),
            "an edge promoted from Inferred to Resolved is a change"
        );

        // (b) the file a symbol lives in
        let symbol = |path: &str, start_line: u32| {
            let mut b = GraphBuilder::default();
            b.add_node(Node {
                id: node_id(
                    NodeKind::Symbol,
                    &symbol_key("crate::pay::refund", SymbolKind::Fn),
                ),
                kind: NodeKind::Symbol,
                name: "refund".to_string(),
                qualified_name: "crate::pay::refund".to_string(),
                path: Some(path.to_string()),
                span: Some(Span {
                    start_line,
                    end_line: start_line,
                }),
                lang: Some("rust".to_string()),
                symbol_kind: Some(SymbolKind::Fn),
                visibility: Some(Visibility::Public),
                host: None,
            });
            b.finish("repo", "main", "main")
        };
        assert_ne!(
            symbol("crates/a/src/pay.rs", 1).content_hash(),
            symbol("crates/b/src/pay.rs", 1).content_hash(),
            "the same symbol reported in a different file is a change"
        );
        // (c) where in the file it is
        assert_ne!(
            symbol("crates/a/src/pay.rs", 1).content_hash(),
            symbol("crates/a/src/pay.rs", 40).content_hash(),
            "a symbol that moved within its file is a change"
        );
        // and identical input still hashes identically
        assert_eq!(
            symbol("crates/a/src/pay.rs", 1).content_hash(),
            symbol("crates/a/src/pay.rs", 1).content_hash()
        );
    }
}
