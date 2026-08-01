//! Link per-repo graphs into an org-level cross-repo dependency graph.
//!
//! Each [`RepoGraph`] carries the namespaces its repo publishes under
//! ([`ModuleRoot`]s) and the modules its files import. A cross-repo dependency
//! exists when repo A imports a namespace repo B publishes: the import string
//! falls under one of B's roots. Edges are rolled up to the repo level — the
//! coarse granularity an org map wants — and weighted by how many import sites
//! back them.
//!
//! Matching is by language family and longest prefix: an import is attributed to
//! the most specific root that covers it, and never to the importing repo itself
//! (repos routinely import their own module path).
//!
//! A second, network kind of edge comes from HTTP: a route node is
//! content-addressed on method+path, so the caller's `CallsHttp` and the
//! server's `Serves` reference the same node id. A repo that calls a route
//! another repo serves depends on it over the network — an id intersection, no
//! namespace matching needed. When the two sides disagree only by a mount
//! prefix — which neither a nested router nor a configured base URL spells in
//! the source — a guarded suffix match stands in for that intersection; see
//! [`under_a_mount`].
//!
//! Beyond edges, linking surfaces one class of producer/producer conflict:
//! a namespace collision, where two or more repos publish the same import
//! namespace. An import of it can't be attributed to a single owner, so the
//! dependency edge the linker draws is arbitrary — the collision is the warning.
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet, HashMap};

use riftr_scan_model::{
    EdgeRel, LangCoverage, ModuleRoot, NodeId, NodeKind, RepoGraph, Visibility, lang_family,
    module_under,
};
use serde::Serialize;

/// What kind of coupling a cross-repo dependency represents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DepKind {
    /// A imports a namespace B publishes (a compile-time / source dependency).
    Code,
    /// A calls an HTTP route B serves (a runtime / network dependency).
    Network,
}

/// One repo's dependency on another, with the sites backing it — import strings
/// for [`DepKind::Code`], route identities for [`DepKind::Network`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RepoDep {
    pub from: String,
    pub to: String,
    pub kind: DepKind,
    pub weight: usize,
    /// A few of the sites that matched, for explainability.
    pub via: Vec<String>,
}

/// Two or more repos publishing the same import namespace — a producer/producer
/// conflict. Any cross-repo import of `prefix` is attributed arbitrarily among
/// `owners`, so the resolution can't be trusted until the collision is resolved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NamespaceCollision {
    pub prefix: String,
    pub family: String,
    /// The repos that publish `prefix`, sorted.
    pub owners: Vec<String>,
}

/// Two or more repos serving the same HTTP route identity — a producer/producer
/// conflict at runtime. A client calling `route` can't tell which repo answers;
/// behind a shared gateway the routes shadow each other.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RouteCollision {
    /// The route identity, `METHOD /normalized/path`.
    pub route: String,
    /// The repos that serve it, sorted.
    pub servers: Vec<String>,
}

/// Two or more repos defining the same public symbol under a namespace they both
/// publish — a producer/producer conflict at the symbol level. Sharing a
/// published namespace *and* a symbol within it means the repos share package
/// structure: a fork, a vendored copy, or a split that drifted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SymbolCollision {
    /// The fully-qualified symbol name that clashes.
    pub symbol: String,
    /// Its kind (`fn`, `struct`, …), for disambiguation.
    pub kind: String,
    /// The repos that define it, sorted.
    pub owners: Vec<String>,
}

/// A repository that could not be scanned at all, and why.
///
/// It has no entry in `repos`, no dependencies, and no collisions — which is
/// indistinguishable from a repository that genuinely has none, unless it is said
/// here. A consumer that ignores this list is reading a partial graph as a
/// complete one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RepoFailure {
    pub repo: String,
    pub error: String,
}

/// A file one repository's scan listed but refused to analyse.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct SkippedInRepo {
    pub repo: String,
    pub path: String,
    pub reason: String,
}

/// The cross-repo dependency graph over a set of scanned repositories.
#[derive(Clone, Debug, Default, Serialize)]
pub struct OrgGraph {
    pub repos: Vec<String>,
    pub deps: Vec<RepoDep>,
    /// Namespaces claimed by more than one repo (empty when none clash).
    pub namespace_collisions: Vec<NamespaceCollision>,
    /// Routes served by more than one repo (empty when none clash). Trivial
    /// operational endpoints (`/health`, `/metrics`, …) are excluded as noise.
    pub route_collisions: Vec<RouteCollision>,
    /// Public symbols defined by more than one repo (empty when none clash).
    pub symbol_collisions: Vec<SymbolCollision>,
    /// Repositories whose scan failed, so they contribute nothing above. Filled
    /// in by the caller that ran the scans — [`link`] only sees what succeeded.
    pub failures: Vec<RepoFailure>,
    /// Files individual scans refused, across all repositories.
    pub skipped: Vec<SkippedInRepo>,
    /// What the scanner detects, per language present across these repositories.
    pub coverage: Vec<LangCoverage>,
}

/// A published namespace and the repo that owns it.
struct Root<'a> {
    prefix: &'a str,
    family: &'a str,
    owner: &'a str,
}

const VIA_SAMPLE: usize = 5;

/// Link `graphs` into an org graph, attributing each cross-repo import to the
/// repo that publishes the matching namespace.
pub fn link(graphs: &[RepoGraph]) -> OrgGraph {
    let roots = collect_roots(graphs);

    // (from, to) → import strings that matched, in encounter order.
    let mut matched: HashMap<(&str, &str), Vec<String>> = HashMap::new();
    for g in graphs {
        for (import, family) in imports_of(g) {
            if let Some(owner) = best_owner(&roots, import, family, &g.repo) {
                matched
                    .entry((g.repo.as_str(), owner))
                    .or_default()
                    .push(import.to_string());
            }
        }
    }

    let mut repos: Vec<String> = graphs.iter().map(|g| g.repo.clone()).collect();
    repos.sort();
    repos.dedup();

    let mut deps: Vec<RepoDep> = matched
        .into_iter()
        .map(|((from, to), imports)| build_dep(from, to, imports, DepKind::Code))
        .collect();
    deps.extend(network_deps(graphs));
    deps.sort_by(|a, b| (&a.from, &a.to, a.kind).cmp(&(&b.from, &b.to, b.kind)));

    let mut skipped: Vec<SkippedInRepo> = graphs
        .iter()
        .flat_map(|g| {
            g.skipped.iter().map(move |s| SkippedInRepo {
                repo: g.repo.clone(),
                path: s.path.clone(),
                reason: s.reason.clone(),
            })
        })
        .collect();
    skipped.sort();
    let coverage: BTreeSet<LangCoverage> = graphs
        .iter()
        .flat_map(|g| g.coverage.iter().cloned())
        .collect();

    OrgGraph {
        repos,
        deps,
        namespace_collisions: detect_namespace_collisions(&roots),
        route_collisions: detect_route_collisions(graphs),
        symbol_collisions: detect_symbol_collisions(graphs),
        failures: Vec::new(),
        skipped,
        coverage: coverage.into_iter().collect(),
    }
}

/// Public symbols defined in more than one repo. A symbol node is
/// content-addressed on its qualified name and kind, so two repos defining the
/// same public symbol land on one node id; grouping those ids by defining repo
/// and keeping the ids with two or more distinct repos gives the collisions.
/// Only `Public` symbols count — anything narrower can't be consumed cross-repo.
///
/// A symbol also has to be **rooted in a namespace its own repo publishes**, and
/// that condition is what makes the result mean anything. A qualified name is
/// only a shared identity when it is a shared *module path*; for ECMAScript and
/// Python it is the file path, and for Go the package directory. Two unrelated
/// repositories that both hold `src/index.ts` exporting `main`, or both hold an
/// `internal/db` package with a `New`, would otherwise be reported as defining
/// the same public symbol — hundreds of times over, for no reason beyond a shared
/// naming convention. Requiring the name to fall under a published `ModuleRoot`
/// keeps only the case the finding is about: both repos publish that namespace,
/// so a clash inside it is a fork, a vendored copy, or a drifted split.
///
/// The families whose names satisfy this are reported per repo in
/// `RepoGraph::coverage` (`namespaced_symbols`), so the narrowing is visible in
/// the output rather than being a silent change of meaning.
fn detect_symbol_collisions(graphs: &[RepoGraph]) -> Vec<SymbolCollision> {
    let mut owners: HashMap<&NodeId, BTreeSet<&str>> = HashMap::new();
    let mut meta: HashMap<&NodeId, (&str, &str)> = HashMap::new();
    for g in graphs {
        for n in &g.nodes {
            if n.kind == NodeKind::Symbol
                && n.visibility == Some(Visibility::Public)
                && is_namespace_rooted(&n.qualified_name, n.lang.as_deref(), &g.module_roots)
            {
                owners.entry(&n.id).or_default().insert(&g.repo);
                meta.entry(&n.id).or_insert_with(|| {
                    (
                        n.qualified_name.as_str(),
                        n.symbol_kind.map_or("", |k| k.tag()),
                    )
                });
            }
        }
    }
    let mut collisions: Vec<SymbolCollision> = owners
        .into_iter()
        .filter(|(_, repos)| repos.len() > 1)
        .filter_map(|(id, repos)| {
            let (symbol, kind) = meta.get(id)?;
            Some(SymbolCollision {
                symbol: symbol.to_string(),
                kind: kind.to_string(),
                owners: repos.into_iter().map(String::from).collect(),
            })
        })
        .collect();
    collisions.sort_by(|a, b| a.symbol.cmp(&b.symbol));
    collisions
}

/// Whether `qualified` sits under a namespace `roots` publish — the condition
/// that makes one symbol identity mean the same symbol in two repositories.
///
/// The engine answers the same question per repo to fill in
/// `LangCoverage::namespaced_symbols`, so what a graph reports about itself and
/// what this function then does to it are the same test.
fn is_namespace_rooted(qualified: &str, lang: Option<&str>, roots: &[ModuleRoot]) -> bool {
    let Some(lang) = lang else {
        return false;
    };
    let family = lang_family(lang);
    roots
        .iter()
        .any(|r| r.family == family && module_under(qualified, &r.prefix, family))
}

/// Operational endpoints every service tends to expose. Two repos both serving
/// `GET /health` is not a meaningful conflict, so these paths are never flagged.
const TRIVIAL_ROUTES: &[&str] = &[
    "/",
    "/health",
    "/healthz",
    "/livez",
    "/readyz",
    "/ready",
    "/live",
    "/ping",
    "/metrics",
    "/status",
    "/version",
    "/favicon.ico",
];

/// Routes served by more than one repo. A route node is content-addressed on
/// method+path, so two repos serving the same identity land on the same node id;
/// grouping `Serves` edges by that id and keeping the ids with two or more
/// distinct servers gives the collisions. Trivial operational paths are dropped.
fn detect_route_collisions(graphs: &[RepoGraph]) -> Vec<RouteCollision> {
    let mut label: HashMap<&NodeId, &str> = HashMap::new();
    let mut servers: HashMap<&NodeId, BTreeSet<&str>> = HashMap::new();
    for g in graphs {
        for n in &g.nodes {
            if n.kind == NodeKind::Route {
                label.entry(&n.id).or_insert(&n.qualified_name);
            }
        }
        for e in &g.edges {
            if e.rel == EdgeRel::Serves {
                servers.entry(&e.to).or_default().insert(&g.repo);
            }
        }
    }

    let mut collisions: Vec<RouteCollision> = servers
        .into_iter()
        .filter(|(_, repos)| repos.len() > 1)
        .filter_map(|(id, repos)| {
            let route = label.get(id).copied()?;
            (!is_trivial_route(route)).then(|| RouteCollision {
                route: route.to_string(),
                servers: repos.into_iter().map(String::from).collect(),
            })
        })
        .collect();
    collisions.sort_by(|a, b| a.route.cmp(&b.route));
    collisions
}

/// Whether a route label (`METHOD /path`) targets a trivial operational path.
fn is_trivial_route(label: &str) -> bool {
    let path = label.split_once(' ').map_or(label, |(_, p)| p);
    TRIVIAL_ROUTES.contains(&path)
}

/// Namespaces published by more than one repo. Roots are grouped by their
/// `(prefix, family)` identity; any group with two or more distinct owners is a
/// collision. Ordered by prefix for a stable report.
fn detect_namespace_collisions(roots: &[Root<'_>]) -> Vec<NamespaceCollision> {
    let mut by_ns: BTreeMap<(&str, &str), BTreeSet<&str>> = BTreeMap::new();
    for r in roots {
        by_ns
            .entry((r.prefix, r.family))
            .or_default()
            .insert(r.owner);
    }
    by_ns
        .into_iter()
        .filter(|(_, owners)| owners.len() > 1)
        .map(|((prefix, family), owners)| NamespaceCollision {
            prefix: prefix.to_string(),
            family: family.to_string(),
            owners: owners.into_iter().map(String::from).collect(),
        })
        .collect()
}

/// Cross-repo network dependencies: repo A calls an HTTP route repo B serves.
/// Routes are content-addressed on method+path, so the caller's `CallsHttp` and
/// the server's `Serves` reference the same node id — matching is an id
/// intersection, and a route served and called within one repo never crosses.
fn network_deps(graphs: &[RepoGraph]) -> Vec<RepoDep> {
    let mut label: HashMap<&NodeId, &str> = HashMap::new();
    // The literal host a called route node named, when it named one.
    let mut host_of: HashMap<&NodeId, &str> = HashMap::new();
    let mut servers: HashMap<&NodeId, Vec<&str>> = HashMap::new();
    let mut callers: Vec<(&str, &NodeId)> = Vec::new();
    for g in graphs {
        for n in &g.nodes {
            if n.kind == NodeKind::Route {
                label.entry(&n.id).or_insert(&n.qualified_name);
                if let Some(h) = n.host.as_deref() {
                    host_of.entry(&n.id).or_insert(h);
                }
            }
        }
        for e in &g.edges {
            match e.rel {
                EdgeRel::Serves => servers.entry(&e.to).or_default().push(&g.repo),
                EdgeRel::CallsHttp => callers.push((&g.repo, &e.to)),
                _ => {}
            }
        }
    }

    // Served routes by label, for the mount-prefix fallback below.
    let mut served: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (id, repos) in &servers {
        if let Some(l) = label.get(id) {
            served.entry(l).or_default().extend(repos.iter().copied());
        }
    }

    // (from, to) → route labels backing the network dependency.
    let mut matched: HashMap<(&str, &str), Vec<String>> = HashMap::new();
    for (consumer, route) in callers {
        let via = label.get(route).copied().unwrap_or_default();
        // A call to a health/readiness/metrics probe is not a meaningful
        // cross-repo dependency: nearly every service serves these paths, so
        // matching on method+path alone would fan one probe out to all of them.
        if is_trivial_route(via) {
            continue;
        }
        let (owners, via): (Vec<&str>, &str) = match host_of.get(route) {
            // The URL spelled a host. It is only matched against a repository
            // the host actually names — see `host_names_repo` — and never
            // against one that merely serves the same path. Neither the exact
            // intersection nor the mount-prefix fallback applies: both compare
            // paths, and a path is exactly what two unrelated services share.
            Some(host) => match hosted_owners(&served, host, via) {
                Some(owners) => (owners, via),
                None => continue,
            },
            None => match servers.get(route) {
                Some(exact) => (exact.clone(), via),
                None => match under_a_mount(&served, via) {
                    Some((route, owner)) => (vec![owner], route),
                    None => continue,
                },
            },
        };
        for owner in owners.into_iter().filter(|o| *o != consumer) {
            matched
                .entry((consumer, owner))
                .or_default()
                .push(via.to_string());
        }
    }

    matched
        .into_iter()
        .map(|((from, to), routes)| build_dep(from, to, routes, DepKind::Network))
        .collect()
}

/// The repositories a call to `host` may be attributed to: those serving the
/// same `METHOD /path` **and** named by the host itself. `None` when no repo
/// qualifies.
///
/// A route's identity used to be `METHOD /normalized/path` with the host thrown
/// away, so a call to `https://api.stripe.com/v1/charges` and an internal
/// `POST /v1/charges` landed on the same node and the linker reported a
/// cross-repo network dependency on Stripe's behalf. Generic paths — `POST
/// /login`, `GET /users/{}`, `GET /api/v1/items` — matched up services with no
/// relationship at all, and each one was published with a weight beside
/// dependencies derived from published namespaces, which are an order of
/// magnitude more reliable.
///
/// So a spelled host has to be *satisfied*, not ignored. The rule is equality,
/// not resemblance: nothing here guesses that `api.stripe.com` might be one of
/// ours because a repo happens to serve `/v1/charges`.
fn hosted_owners<'a>(
    served: &BTreeMap<&'a str, BTreeSet<&'a str>>,
    host: &str,
    called: &str,
) -> Option<Vec<&'a str>> {
    let hostless = without_host(called, host)?;
    let owners: Vec<&str> = served
        .get(hostless.as_str())?
        .iter()
        .copied()
        .filter(|repo| host_names_repo(host, repo))
        .collect();
    (!owners.is_empty()).then_some(owners)
}

/// A hosted route label (`GET pay/v1/charges`) with its host removed
/// (`GET /v1/charges`), so it can be looked up among the served routes — which
/// carry no host, a server declaring a path and never its own address.
fn without_host(label: &str, host: &str) -> Option<String> {
    let (method, rest) = label.split_once(' ')?;
    let path = rest.strip_prefix(host)?;
    Some(format!("{method} {path}"))
}

/// Whether `host` names `repo`: the host is a bare name — no dots — equal to the
/// repository's own name.
///
/// This is the shape a service address takes inside a cluster or a compose file,
/// where `http://pay/v1/charges` really does mean the `pay` service. A dotted
/// host is refused outright, and deliberately: `api.stripe.com` starts with the
/// label `api`, and matching on the first label would hand every repository
/// named `api` a dependency on Stripe's customers. There is no mapping from
/// public FQDNs to repositories to consult, so an FQDN yields no edge rather
/// than a plausible one — the same trade the import resolver makes when a
/// specifier could name a third-party package.
fn host_names_repo(host: &str, repo: &str) -> bool {
    if host.contains('.') {
        return false;
    }
    let name = repo
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(repo);
    name.eq_ignore_ascii_case(host)
}

/// The one route, and the one repo serving it, that `called` names under a
/// different mount prefix — or `None` when nothing or more than one repo does.
///
/// Exact equality cannot be the only matcher, because neither side of a
/// cross-service call spells the whole path. A server mounts its routes
/// (`Router::new().nest("/api", rest::router())`) from a file that is not the
/// one declaring them — often not even the same crate — so what a scan reads at
/// a `.route(…)` is the path minus its mount. A client builds its URL from a
/// configured base (`https://api.riftr.sh/api`) whose own path segments live in
/// an environment variable, not in the source. Both sides are therefore missing
/// a prefix that no amount of static resolution can recover, and the prefix each
/// one is missing is different. Composing mounts would not fix this; it would
/// only move which side is short.
///
/// So the matcher tolerates the prefix instead of trying to reconstruct it: one
/// path being the other's suffix, on a segment boundary, is the evidence. Three
/// guards keep that from linking repos that merely share a word:
/// - the shared suffix must be at least two *literal* segments, so `/repos` or
///   `/status` never links on its own (trivial probe paths are already
///   excluded), and neither does a client's `/repos/{}` — a wildcard matches
///   whatever the other side put there, so it is not evidence that the two name
///   one endpoint. One literal plus a wildcard is enough only when the suffix is
///   the served route *in full*: see [`the_served_route_in_full`];
/// - an exactly-served route always wins, so this never overrides a call that
///   resolved on its own — including one a repo serves itself;
/// - the match must name exactly one repo *among the matches of equal strength*.
///   Two repos serving `/v1/sessions` under different mounts is a genuine
///   ambiguity, and an arbitrary edge would be a worse answer than none. But two
///   repos that agreed on *different amounts* are not ambiguous at all — see
///   [`Agreement`]. Ranking before disambiguating is what keeps a relaxation
///   from deleting an edge: admitting a weaker match for one repo must not turn
///   another repo's stronger, already-resolved match into a tie.
fn under_a_mount<'a>(
    served: &BTreeMap<&'a str, BTreeSet<&'a str>>,
    called: &str,
) -> Option<(&'a str, &'a str)> {
    let matches: Vec<(Agreement, &str, &str)> = served
        .iter()
        .filter(|(_, repos)| repos.len() == 1)
        .filter_map(|(route, repos)| {
            let strength = mounted_suffix(route, called)?;
            Some((strength, *route, *repos.iter().next()?))
        })
        .collect();
    let best = matches.iter().map(|(s, ..)| *s).max()?;

    let mut found: Option<(&str, &str)> = None;
    for (_, route, owner) in matches.into_iter().filter(|(s, ..)| *s == best) {
        match found {
            // A second repo answers to the same name: ambiguous, so neither.
            Some((_, previous)) if previous != owner => return None,
            // Same repo, two routes that are both suffixes of the call: the
            // longer one is the more specific, and `via` is meant to name the
            // route the server declares. Keeping whichever `BTreeMap` order
            // reached first would name `/v1/sessions` as the evidence for a call
            // to `/gw/z/v1/sessions` that `/z/v1/sessions` explains exactly.
            Some((previous, _)) if route.len() > previous.len() => found = Some((route, owner)),
            Some(_) => {}
            None => found = Some((route, owner)),
        }
    }
    found
}

/// The fewest literal segments a shared suffix must have to identify an
/// endpoint. One segment is a word two services can both use (`/repos`,
/// `/sessions`) without naming the same thing.
const MIN_SHARED_SEGMENTS: usize = 2;

/// The most segments a client's base URL may add on top of a route matched by
/// the one-literal [`the_served_route_in_full`] fallback.
///
/// A mount a base URL holds is `/api`, `/v1`, `/api/v1` — short by construction,
/// because it is the part of the URL an environment variable spells rather than
/// the source. Three or more unrelated segments are not a mount: a client's
/// `/some/other/thing/users/{}` reaching a served `/users/{}` is one generic
/// word and a hole agreeing across an arbitrary depth, which is the coincidence
/// [`MIN_SHARED_SEGMENTS`] exists to refuse. The bound applies only to the
/// fallback; a two-literal agreement is evidence at any depth.
const MAX_MOUNT_SEGMENTS: usize = 2;

/// How much two paths agreed, so that matches can be ranked before they are
/// disambiguated.
///
/// The two rules below are not equally strong and treating them as one set is
/// how a relaxation *deletes* an edge: a client calling `/api/v1/orgs/{}` that
/// resolved to the repo serving `/v1/orgs/{}` becomes ambiguous — and therefore
/// nothing — the moment a second repo serving `/orgs/{}` is admitted by the
/// fallback. A missing edge is invisible in the graph, so the weaker match must
/// lose rather than poison the stronger one.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Agreement {
    /// The suffix is the whole of the served route, but carries one literal —
    /// admitted because `/{resource}/{id}` is most of a REST surface, not
    /// because one word is evidence.
    ServedInFull,
    /// Both sides spelled at least [`MIN_SHARED_SEGMENTS`] literal segments.
    Named,
}

/// The segments of a path that carry a name — everything but the parameters.
///
/// A path reaches here already normalized, so a parameter is the literal `{}`
/// (`/sessions/{id}` and `` `/sessions/${id}` `` both reduce to `/sessions/{}`).
/// Counting those toward [`MIN_SHARED_SEGMENTS`] would let one shared word plus
/// a wildcard clear the guard: `DELETE /sessions/{}` and another repo's
/// `DELETE /internal/v1/sessions/{}` share `["sessions", "{}"]`, which is the
/// same evidence as `/sessions` alone — and that is refused on its own.
fn literal_segments(path: &str) -> usize {
    path.split('/')
        .filter(|s| !s.is_empty() && !s.contains("{}"))
        .count()
}

/// Every segment of a path, parameters included.
fn segments(path: &str) -> usize {
    path.split('/').filter(|s| !s.is_empty()).count()
}

/// Whether a shared suffix carrying only one literal segment is still evidence,
/// because it is the whole of what the server declares.
///
/// The wildcard guard above is right about the shape it was written for and
/// wrong about the mirror of it, and the difference is which side the suffix
/// exhausts. In the false positive the suffix is the whole of the *client's*
/// path: `DELETE /sessions/{}` against some other repo's
/// `/internal/v1/sessions/{}`, where the extra prefix is on the server and the
/// client has agreed to nothing but a word. In `GET /orgs/{}` against a client's
/// `/api/v1/orgs/{}` the suffix is the whole of the *server's* path, and the
/// extra prefix is the mount the client's base URL holds — which is exactly the
/// asymmetry this fallback exists for. The client has matched the served route
/// end to end: its name, its one parameter, and the fact that nothing follows.
///
/// `/{one-word}/{id}` is most of a REST surface, and a dropped edge leaves
/// nothing in the graph to read, so it is worth the one literal. Three guards
/// keep it narrow: the suffix must carry a literal (`/{}` is not a route name);
/// it must carry a parameter too — a bare `/repos` served in full is still just
/// a word two services can both use, and still refused; and what the client adds
/// on top has to look like a mount, [`MAX_MOUNT_SEGMENTS`] at most, so one word
/// and a hole cannot reach across `/some/other/thing/`.
///
/// What this does *not* discriminate is the direction it was written to
/// discriminate. `GET /orgs/{}` under a client's `/api/v1/orgs/{}` and `DELETE
/// /sessions/{}` under a client's `/internal/v1/sessions/{}` are the same
/// evidence — a served route matched end to end, under two segments of prefix —
/// and nothing in the source tells a real mount from a coincidence. Both link.
/// The mirror, where the *server* holds the extra prefix, is refused: not
/// because it is weaker evidence, but because a client that spelled one word and
/// a hole agreed to a name, not to an endpoint, and admitting it would fan every
/// `/{resource}/{id}` call out to every repo serving that resource under any
/// mount at all. That asymmetry is a choice about which failure to take, not a
/// fact the paths carry.
fn the_served_route_in_full(shared: &str, served_path: &str, called_path: &str) -> bool {
    shared == served_path
        && literal_segments(shared) >= 1
        && segments(shared) >= MIN_SHARED_SEGMENTS
        && segments(called_path).saturating_sub(segments(shared)) <= MAX_MOUNT_SEGMENTS
}

/// How two route labels (`METHOD /path`) agree that they name the same endpoint
/// under different mount prefixes: same method, and one path a segment-suffix of
/// the other, long enough to mean something. `None` when they do not.
fn mounted_suffix(served: &str, called: &str) -> Option<Agreement> {
    let (Some((served_method, served_path)), Some((called_method, called_path))) =
        (served.split_once(' '), called.split_once(' '))
    else {
        return None;
    };
    if served_method != called_method || served_path == called_path {
        return None;
    }
    let (long, short) = if served_path.len() > called_path.len() {
        (served_path, called_path)
    } else {
        (called_path, served_path)
    };
    // `short` starts with `/`, so any suffix match lands on a segment boundary.
    if !short.starts_with('/') || !long.ends_with(short) {
        return None;
    }
    if literal_segments(short) >= MIN_SHARED_SEGMENTS {
        return Some(Agreement::Named);
    }
    the_served_route_in_full(short, served_path, called_path).then_some(Agreement::ServedInFull)
}

/// Flatten every repo's published namespaces into one index.
fn collect_roots(graphs: &[RepoGraph]) -> Vec<Root<'_>> {
    graphs
        .iter()
        .flat_map(|g| {
            g.module_roots.iter().map(move |r| Root {
                prefix: &r.prefix,
                family: &r.family,
                owner: &g.repo,
            })
        })
        .collect()
}

/// The `(import string, family)` of every module a repo's files import, via its
/// `File --Imports--> Module` edges.
fn imports_of(g: &RepoGraph) -> Vec<(&str, &str)> {
    let mut file_family: HashMap<&NodeId, &str> = HashMap::new();
    let mut module_name: HashMap<&NodeId, &str> = HashMap::new();
    for n in &g.nodes {
        match n.kind {
            NodeKind::File => {
                if let Some(lang) = &n.lang {
                    file_family.insert(&n.id, lang_family(lang));
                }
            }
            NodeKind::Module => {
                module_name.insert(&n.id, &n.qualified_name);
            }
            _ => {}
        }
    }
    g.edges
        .iter()
        .filter(|e| e.rel == EdgeRel::Imports)
        .filter_map(|e| Some((*module_name.get(&e.to)?, *file_family.get(&e.from)?)))
        .collect()
}

/// The repo that owns the most specific namespace covering `import`, or `None`.
/// An import that falls under the consumer's own published namespace is internal
/// — even if a sibling repo happens to publish the same name — so it yields no
/// cross-repo edge.
fn best_owner<'a>(
    roots: &[Root<'a>],
    import: &str,
    family: &str,
    consumer: &str,
) -> Option<&'a str> {
    let covers = |r: &Root| r.family == family && module_under(import, r.prefix, family);
    if roots.iter().any(|r| r.owner == consumer && covers(r)) {
        return None;
    }
    roots
        .iter()
        .filter(|r| r.owner != consumer && covers(r))
        .max_by(|a, b| {
            a.prefix
                .len()
                .cmp(&b.prefix.len())
                .then(b.owner.cmp(a.owner))
        })
        .map(|r| r.owner)
}

fn build_dep(from: &str, to: &str, sites: Vec<String>, kind: DepKind) -> RepoDep {
    let weight = sites.len();
    let mut via = sites;
    via.sort();
    via.dedup();
    via.truncate(VIA_SAMPLE);
    RepoDep {
        from: from.to_string(),
        to: to.to_string(),
        kind,
        weight,
        via,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use riftr_scan_model::{Confidence, GraphBuilder, ModuleRoot, Node};

    /// Build a repo graph whose files import `imports` (module strings) and that
    /// publishes `roots`.
    fn graph(repo: &str, lang: &str, imports: &[&str], roots: &[(&str, &str)]) -> RepoGraph {
        let mut b = GraphBuilder::default();
        let file = b.add_node(Node::file(&format!("{repo}/src/main.{lang}"), lang));
        for m in imports {
            let mid = b.add_node(Node::module(m));
            b.add_edge(file.clone(), mid, EdgeRel::Imports, Confidence::Resolved);
        }
        let mut g = b.finish(repo, "main", "main");
        g.module_roots = roots
            .iter()
            .map(|(prefix, family)| ModuleRoot {
                prefix: prefix.to_string(),
                family: family.to_string(),
                // The linker matches on prefix and family only; where the
                // manifest sat in the producing repo is the scanner's business.
                dir: String::new(),
            })
            .collect();
        g
    }

    #[test]
    fn links_go_import_to_publishing_repo() {
        // Two distinct import sites under pay's namespace → weight 2. (Two
        // identical imports would collapse to one edge in the repo graph.)
        let api = graph(
            "api",
            "go",
            &["github.com/org/pay/refund", "github.com/org/pay/charge"],
            &[("github.com/org/api", "go")],
        );
        let pay = graph("pay", "go", &[], &[("github.com/org/pay", "go")]);
        let org = link(&[api, pay]);

        assert_eq!(org.repos, vec!["api".to_string(), "pay".to_string()]);
        assert_eq!(org.deps.len(), 1);
        let dep = &org.deps[0];
        assert_eq!(dep.from, "api");
        assert_eq!(dep.to, "pay");
        assert_eq!(dep.weight, 2);
        assert_eq!(
            dep.via,
            vec![
                "github.com/org/pay/charge".to_string(),
                "github.com/org/pay/refund".to_string(),
            ]
        );
    }

    #[test]
    fn ecma_root_matches_both_ts_and_js_and_self_imports_are_ignored() {
        // `web` (TS) and `worker` (JS) both import the `@org/sdk` package `sdk`
        // publishes; `sdk` importing its own name must not self-link.
        let web = graph("web", "typescript", &["@org/sdk/client"], &[]);
        let worker = graph("worker", "javascript", &["@org/sdk"], &[]);
        let sdk = graph(
            "sdk",
            "typescript",
            &["@org/sdk/internal"],
            &[("@org/sdk", "ecma")],
        );
        let org = link(&[web, worker, sdk]);

        let mut pairs: Vec<(&str, &str)> = org
            .deps
            .iter()
            .map(|d| (d.from.as_str(), d.to.as_str()))
            .collect();
        pairs.sort();
        assert_eq!(pairs, vec![("web", "sdk"), ("worker", "sdk")]);
    }

    #[test]
    fn own_namespace_import_is_internal_despite_a_sibling_publishing_the_same_name() {
        // Both repos publish a `radar_core` crate. `a` importing `radar_core::x`
        // means its own crate — not a dependency on `b`.
        let a = graph(
            "a",
            "rs",
            &["radar_core::engine"],
            &[("radar_core", "rust")],
        );
        let b = graph("b", "rs", &[], &[("radar_core", "rust")]);
        let org = link(&[a, b]);
        assert!(
            org.deps.is_empty(),
            "self-namespace import must not cross-link"
        );
    }

    #[test]
    fn flags_namespace_published_by_two_repos() {
        // Both `a` and `b` publish `radar_core`; only that clash is flagged, not
        // the uniquely-owned `radar_web`.
        let a = graph(
            "a",
            "rs",
            &[],
            &[("radar_core", "rust"), ("radar_web", "rust")],
        );
        let b = graph("b", "rs", &[], &[("radar_core", "rust")]);
        let org = link(&[a, b]);

        assert_eq!(org.namespace_collisions.len(), 1);
        let c = &org.namespace_collisions[0];
        assert_eq!(c.prefix, "radar_core");
        assert_eq!(c.family, "rust");
        assert_eq!(c.owners, vec!["a".to_string(), "b".to_string()]);
    }

    #[test]
    fn same_prefix_in_different_families_is_not_a_collision() {
        // A Go module and an ECMA package can share a spelling without clashing —
        // they live in different resolution namespaces.
        let go = graph("svc", "go", &[], &[("shared", "go")]);
        let web = graph("web", "typescript", &[], &[("shared", "ecma")]);
        let org = link(&[go, web]);
        assert!(org.namespace_collisions.is_empty());
    }

    /// A public symbol node, qualified as `q`, in `lang`.
    fn public_symbol(q: &str, lang: &str, vis: Visibility) -> Node {
        use riftr_scan_model::SymbolKind;
        Node {
            id: riftr_scan_model::node_id(NodeKind::Symbol, &format!("struct:{q}")),
            kind: NodeKind::Symbol,
            name: q.rsplit(['.', ':']).next().unwrap_or(q).to_string(),
            qualified_name: q.to_string(),
            path: None,
            span: None,
            lang: Some(lang.to_string()),
            symbol_kind: Some(SymbolKind::Struct),
            visibility: Some(vis),
            host: None,
        }
    }

    /// A graph of `symbols`, publishing `roots`.
    fn symbol_graph(repo: &str, symbols: Vec<Node>, roots: &[(&str, &str)]) -> RepoGraph {
        let mut b = GraphBuilder::default();
        for s in symbols {
            b.add_node(s);
        }
        let mut g = b.finish(repo, "main", "main");
        g.module_roots = roots
            .iter()
            .map(|(prefix, family)| ModuleRoot {
                prefix: prefix.to_string(),
                family: family.to_string(),
                dir: String::new(),
            })
            .collect();
        g
    }

    #[test]
    fn flags_a_public_symbol_two_repos_define_under_a_namespace_they_both_publish() {
        // Both repos publish the `radar_core` crate and both define its public
        // `Engine` — a fork or a vendored copy. A private symbol and a
        // uniquely-owned one are not flagged.
        let a = symbol_graph(
            "a",
            vec![
                public_symbol("radar_core::Engine", "rust", Visibility::Public),
                public_symbol("radar_core::Secret", "rust", Visibility::Private),
            ],
            &[("radar_core", "rust")],
        );
        let b = symbol_graph(
            "b",
            vec![
                public_symbol("radar_core::Engine", "rust", Visibility::Public),
                public_symbol("radar_core::BOnly", "rust", Visibility::Public),
            ],
            &[("radar_core", "rust")],
        );

        let org = link(&[a, b]);
        assert_eq!(org.symbol_collisions.len(), 1);
        let c = &org.symbol_collisions[0];
        assert_eq!(c.symbol, "radar_core::Engine");
        assert_eq!(c.kind, "struct");
        assert_eq!(c.owners, vec!["a".to_string(), "b".to_string()]);
    }

    #[test]
    fn a_shared_file_layout_is_not_a_symbol_collision() {
        // Two unrelated TypeScript apps, each with the utterly ordinary
        // `src/index.ts` exporting `main` and `src/utils.ts` exporting
        // `formatDate`. ECMAScript qualified names are *file paths*, so these
        // land on identical node ids — but the repos publish `@org/web` and
        // `@org/worker`, share no namespace, and are not forks of each other.
        // Reporting them would be the structural noise the cap on printed
        // collisions was papering over.
        let layout = |lang: &str| {
            vec![
                public_symbol("src/index.main", lang, Visibility::Public),
                public_symbol("src/utils.formatDate", lang, Visibility::Public),
            ]
        };
        let web = symbol_graph("web", layout("typescript"), &[("@org/web", "ecma")]);
        let worker = symbol_graph("worker", layout("typescript"), &[("@org/worker", "ecma")]);

        let org = link(&[web, worker]);
        assert!(
            org.symbol_collisions.is_empty(),
            "a shared file layout is not a shared symbol: {:?}",
            org.symbol_collisions
        );
    }

    #[test]
    fn a_shared_go_package_directory_is_not_a_symbol_collision() {
        // Go qualifies on the package directory, so two services that each keep
        // an `internal/db` package with a `New` collide on every symbol in it.
        // Neither publishes `internal/db` — they publish their go.mod paths.
        let pkg = || vec![public_symbol("internal/db.New", "go", Visibility::Public)];
        let api = symbol_graph("api", pkg(), &[("github.com/org/api", "go")]);
        let pay = symbol_graph("pay", pkg(), &[("github.com/org/pay", "go")]);

        let org = link(&[api, pay]);
        assert!(
            org.symbol_collisions.is_empty(),
            "a shared directory name is not a shared symbol: {:?}",
            org.symbol_collisions
        );
    }

    #[test]
    fn a_repo_that_failed_to_scan_is_carried_in_the_graph_not_dropped() {
        // `link` sees only what scanned; the caller records what did not, and the
        // field exists so a JSON consumer can tell "no dependencies" from
        // "never read".
        let mut org = link(&[graph("api", "go", &[], &[("github.com/org/api", "go")])]);
        assert!(org.failures.is_empty());
        org.failures.push(RepoFailure {
            repo: "pay".to_string(),
            error: "no default branch".to_string(),
        });
        let json = serde_json::to_string(&org).expect("serializes");
        assert!(json.contains("\"failures\""));
        assert!(json.contains("no default branch"));
    }

    #[test]
    fn files_a_scan_refused_are_carried_up_to_the_org_graph() {
        use riftr_scan_model::SkippedFile;
        let mut g = graph("api", "go", &[], &[]);
        g.skipped = vec![SkippedFile {
            path: "internal/generated.go".to_string(),
            reason: "syntax nested deeper than 500 levels".to_string(),
        }];
        let org = link(&[g]);
        assert_eq!(org.skipped.len(), 1);
        assert_eq!(org.skipped[0].repo, "api");
        assert_eq!(org.skipped[0].path, "internal/generated.go");
    }

    #[test]
    fn network_dep_when_one_repo_calls_a_route_another_serves() {
        // server serves `GET /orgs/{}/members`; a TS client calls it with a
        // differently-spelled param → same route id → one network dependency.
        let mut sb = GraphBuilder::default();
        let sf = sb.add_node(Node::file("server/src/api.rs", "rust"));
        let sr = sb.add_node(Node::route("GET", "/orgs/:id/members"));
        sb.add_edge(sf, sr, EdgeRel::Serves, Confidence::Resolved);
        let server = sb.finish("server", "main", "main");

        let mut cb = GraphBuilder::default();
        let cf = cb.add_node(Node::file("client/src/app.ts", "typescript"));
        let cr = cb.add_node(Node::route("get", "/orgs/{id}/members"));
        cb.add_edge(cf, cr, EdgeRel::CallsHttp, Confidence::Inferred);
        let client = cb.finish("client", "main", "main");

        let org = link(&[server, client]);
        let net: Vec<&RepoDep> = org
            .deps
            .iter()
            .filter(|d| d.kind == DepKind::Network)
            .collect();
        assert_eq!(net.len(), 1);
        assert_eq!(net[0].from, "client");
        assert_eq!(net[0].to, "server");
        assert_eq!(net[0].weight, 1);
        assert_eq!(net[0].via, vec!["GET /orgs/{}/members".to_string()]);
    }

    #[test]
    fn a_spelled_host_must_name_the_repository_or_there_is_no_dependency() {
        // Two repos serving the same generic path, and a client calling it at
        // several hosts. Without the host, every one of these calls fanned out
        // to both servers and each fan-out was published as a dependency with a
        // weight, beside dependencies derived from published namespaces.
        let server = |repo: &str| {
            let mut b = GraphBuilder::default();
            let f = b.add_node(Node::file(&format!("{repo}/src/api.rs"), "rust"));
            let r = b.add_node(Node::route("POST", "/v1/charges"));
            b.add_edge(f, r, EdgeRel::Serves, Confidence::Resolved);
            b.finish(repo, "main", "main")
        };
        let client = |host: Option<&str>| {
            let mut b = GraphBuilder::default();
            let f = b.add_node(Node::file("shop/src/pay.ts", "typescript"));
            let r = b.add_node(Node::route_at(host, "POST", "/v1/charges"));
            b.add_edge(f, r, EdgeRel::CallsHttp, Confidence::Inferred);
            b.finish("shop", "main", "main")
        };
        let targets = |host: Option<&str>| {
            let org = link(&[server("billing"), server("ledger"), client(host)]);
            let mut to: Vec<String> = org
                .deps
                .iter()
                .filter(|d| d.kind == DepKind::Network)
                .map(|d| d.to.clone())
                .collect();
            to.sort();
            to
        };

        // A third-party FQDN names no repository here, and its leading label is
        // not treated as one: `api.stripe.com` must not reach a repo called
        // `api`, let alone one that merely serves `/v1/charges`.
        assert!(targets(Some("api.stripe.com")).is_empty());
        assert!(targets(Some("charges.internal.example.com")).is_empty());
        // A bare name that matches neither repository is equally no answer.
        assert!(targets(Some("payments")).is_empty());

        // A bare host equal to a repository's name reaches that one, and only
        // that one — the other server is serving the same path.
        assert_eq!(targets(Some("billing")), vec!["billing".to_string()]);
        assert_eq!(targets(Some("Ledger")), vec!["ledger".to_string()]);

        // And a call that spelled no host is unchanged: it still matches on
        // method and path, which is what the two servers both answer to.
        assert_eq!(
            targets(None),
            vec!["billing".to_string(), "ledger".to_string()]
        );
    }

    /// A repo serving `routes`, and one calling `calls`, as `(method, path)`.
    fn net_pair(server: (&str, &[(&str, &str)]), client: (&str, &[(&str, &str)])) -> OrgGraph {
        let build = |repo: &str, routes: &[(&str, &str)], rel: EdgeRel| {
            let mut b = GraphBuilder::default();
            let f = b.add_node(Node::file(&format!("{repo}/src/api.rs"), "rust"));
            for (m, p) in routes {
                let r = b.add_node(Node::route(m, p));
                b.add_edge(f.clone(), r, rel, Confidence::Resolved);
            }
            b.finish(repo, "main", "main")
        };
        link(&[
            build(server.0, server.1, EdgeRel::Serves),
            build(client.0, client.1, EdgeRel::CallsHttp),
        ])
    }

    fn network_pairs(org: &OrgGraph) -> Vec<(&str, &str)> {
        org.deps
            .iter()
            .filter(|d| d.kind == DepKind::Network)
            .map(|d| (d.from.as_str(), d.to.as_str()))
            .collect()
    }

    #[test]
    fn a_route_matches_across_the_mount_prefix_neither_side_spells() {
        // The server declares `/v1/sessions` in a crate the mounting file nests
        // under `/api`; the client's base URL (`https://api.riftr.sh/api`) holds
        // that same segment. Each side is missing a different prefix, and the
        // suffix they share is the endpoint.
        let org = net_pair(
            ("backend", &[("POST", "/v1/sessions")]),
            ("cli", &[("POST", "/api/v1/sessions")]),
        );
        assert_eq!(network_pairs(&org), vec![("cli", "backend")]);
        let dep = &org.deps[0];
        // The via names the route as the server declares it — what exists.
        assert_eq!(dep.via, vec!["POST /v1/sessions".to_string()]);
    }

    #[test]
    fn a_single_shared_segment_is_a_coincidence_not_an_endpoint() {
        // `/repos` is a word two services can both use. Only a longer agreement
        // is evidence they mean the same endpoint.
        let org = net_pair(
            ("backend", &[("GET", "/repos")]),
            ("web", &[("GET", "/internal/repos")]),
        );
        assert!(network_pairs(&org).is_empty(), "{:?}", org.deps);
    }

    #[test]
    fn a_wildcard_does_not_count_toward_the_shared_suffix() {
        // `/sessions/{}` is one word and a hole. The hole matches whatever the
        // other side put there, so it is no more evidence than `/sessions`
        // alone — which the test above refuses. This shape is the norm, not a
        // corner: every `` fetch(`${API}/sessions/${id}`) `` reduces to it.
        let org = net_pair(
            ("other", &[("DELETE", "/internal/v1/sessions/{}")]),
            ("web", &[("DELETE", "/sessions/{}")]),
        );
        assert!(network_pairs(&org).is_empty(), "{:?}", org.deps);
        // Two literal segments around the wildcard are evidence again.
        let org = net_pair(
            ("backend", &[("DELETE", "/v1/sessions/{}")]),
            ("web", &[("DELETE", "/api/v1/sessions/{}")]),
        );
        assert_eq!(network_pairs(&org), vec![("web", "backend")]);
    }

    #[test]
    fn an_item_route_the_client_matches_in_full_links_across_the_mount() {
        // `/{resource}/{id}` is most of a REST surface, and the wildcard guard
        // must not take all of it. Here the suffix is the whole of what the
        // server declares and the client carries the mount its base URL holds —
        // the asymmetry this fallback exists for. The test above is the mirror:
        // there the suffix is the whole of the *client's* path, the server holds
        // the extra prefix, and one word plus a hole is not an agreement.
        let org = net_pair(
            ("backend", &[("GET", "/orgs/{}")]),
            ("web", &[("GET", "/api/v1/orgs/{}")]),
        );
        assert_eq!(network_pairs(&org), vec![("web", "backend")]);
        assert_eq!(org.deps[0].via, vec!["GET /orgs/{}".to_string()]);

        // A served route matched in full is not enough on its own. It has to
        // name something: `/{}` is a hole, and `/repos` is a word two services
        // can both use — the case `a_single_shared_segment_is_a_coincidence`
        // refuses, and matching it in full does not make it evidence.
        let org = net_pair(
            ("backend", &[("GET", "/{}")]),
            ("web", &[("GET", "/api/{}")]),
        );
        assert!(network_pairs(&org).is_empty(), "{:?}", org.deps);
        let org = net_pair(
            ("backend", &[("GET", "/repos")]),
            ("web", &[("GET", "/api/v1/repos")]),
        );
        assert!(network_pairs(&org).is_empty(), "{:?}", org.deps);
    }

    #[test]
    fn among_one_repos_matching_routes_the_via_names_the_most_specific() {
        // Both declarations are suffixes of the call and both belong to the same
        // repo, so the edge is not in doubt — but `via` is the evidence the edge
        // is shown with, and it has to name the route that explains the call.
        let org = net_pair(
            (
                "backend",
                &[("POST", "/v1/sessions"), ("POST", "/z/v1/sessions")],
            ),
            ("cli", &[("POST", "/gw/z/v1/sessions")]),
        );
        assert_eq!(network_pairs(&org), vec![("cli", "backend")]);
        assert_eq!(org.deps[0].via, vec!["POST /z/v1/sessions".to_string()]);
    }

    #[test]
    fn a_prefixed_match_across_two_repos_is_ambiguous_and_links_neither() {
        // Which repo a client reaches cannot be read from source when two of
        // them answer to the same name, so an arbitrary edge would be a worse
        // answer than none. Two ways that happens: the same declared route in
        // two repos, and two nested declarations of it that are both suffixes of
        // what the client calls.
        let serve = |repo: &str, path: &str| {
            let mut b = GraphBuilder::default();
            let f = b.add_node(Node::file(&format!("{repo}/src/api.rs"), "rust"));
            let r = b.add_node(Node::route("POST", path));
            b.add_edge(f, r, EdgeRel::Serves, Confidence::Resolved);
            b.finish(repo, "main", "main")
        };
        let call = |path: &str| {
            let mut b = GraphBuilder::default();
            let f = b.add_node(Node::file("cli/src/main.rs", "rust"));
            let r = b.add_node(Node::route("POST", path));
            b.add_edge(f, r, EdgeRel::CallsHttp, Confidence::Resolved);
            b.finish("cli", "main", "main")
        };

        let same_route = link(&[
            serve("backend", "/v1/sessions"),
            serve("legacy", "/v1/sessions"),
            call("/api/v1/sessions"),
        ]);
        assert!(
            network_pairs(&same_route).is_empty(),
            "{:?}",
            same_route.deps
        );

        let nested = link(&[
            serve("backend", "/v1/sessions"),
            serve("legacy", "/api/v1/sessions"),
            call("/proxy/api/v1/sessions"),
        ]);
        assert!(network_pairs(&nested).is_empty(), "{:?}", nested.deps);
    }

    #[test]
    fn a_weaker_match_does_not_make_a_stronger_one_ambiguous() {
        // `alpha` serves `/v1/orgs/{}` — two literals the client also spells, and
        // on its own that resolved the call. Admitting `bravo`'s `/orgs/{}` as a
        // served-in-full match made the call answerable by two repos, so the
        // ambiguity rule fired and **deleted** the alpha edge. A relaxation that
        // removes an edge is worse than the tightening it undoes, and a missing
        // edge is invisible in the graph: nothing shows that a call was dropped.
        // The two matches are not equally strong, so they were never a tie.
        let serve = |repo: &str, path: &str| {
            let mut b = GraphBuilder::default();
            let f = b.add_node(Node::file(&format!("{repo}/src/api.rs"), "rust"));
            let r = b.add_node(Node::route("GET", path));
            b.add_edge(f, r, EdgeRel::Serves, Confidence::Resolved);
            b.finish(repo, "main", "main")
        };
        let mut c = GraphBuilder::default();
        let cf = c.add_node(Node::file("web/src/api.ts", "typescript"));
        let cr = c.add_node(Node::route("GET", "/api/v1/orgs/{}"));
        c.add_edge(cf, cr, EdgeRel::CallsHttp, Confidence::Inferred);

        let org = link(&[
            serve("alpha", "/v1/orgs/{}"),
            serve("bravo", "/orgs/{}"),
            c.finish("web", "main", "main"),
        ]);
        assert_eq!(
            network_pairs(&org),
            vec![("web", "alpha")],
            "{:?}",
            org.deps
        );
        assert_eq!(org.deps[0].via, vec!["GET /v1/orgs/{}".to_string()]);
    }

    #[test]
    fn a_served_route_matched_in_full_does_not_reach_across_an_arbitrary_prefix() {
        // The fallback exists for the prefix a client's base URL holds, and that
        // prefix is short by construction — `/api`, `/v1`, `/api/v1` — because it
        // is the part of the URL an environment variable spells. Without a bound
        // on it, one generic word and a hole agreed across any depth at all, and
        // `/users/{}` linked from `/some/other/thing/users/{}`.
        for client in ["/some/other/thing/users/{}", "/api/v1/internal/users/{}"] {
            let org = net_pair(
                ("backend", &[("GET", "/users/{}")]),
                ("web", &[("GET", client)]),
            );
            assert!(network_pairs(&org).is_empty(), "{client}: {:?}", org.deps);
        }
        // A mount-shaped prefix still links — that is the case the fallback is
        // for, and dropping it loses most of a REST surface.
        let org = net_pair(
            ("backend", &[("GET", "/users/{}")]),
            ("web", &[("GET", "/api/v1/users/{}")]),
        );
        assert_eq!(
            network_pairs(&org),
            vec![("web", "backend")],
            "{:?}",
            org.deps
        );
        // The bound is on the fallback only: two literals are evidence at any
        // depth, because both sides spelled the same two names.
        let org = net_pair(
            ("backend", &[("GET", "/v1/users/{}")]),
            ("web", &[("GET", "/some/other/thing/v1/users/{}")]),
        );
        assert_eq!(
            network_pairs(&org),
            vec![("web", "backend")],
            "{:?}",
            org.deps
        );
    }

    #[test]
    fn an_exactly_served_route_is_never_reattributed_by_prefix() {
        // The caller's own repo serves the route it calls. That is an internal
        // call, and a sibling serving the same name under a mount must not
        // capture it.
        let mut app = GraphBuilder::default();
        let af = app.add_node(Node::file("app/src/api.rs", "rust"));
        let ar = app.add_node(Node::route("POST", "/api/v1/runtime/deployments"));
        app.add_edge(
            af.clone(),
            ar.clone(),
            EdgeRel::Serves,
            Confidence::Resolved,
        );
        app.add_edge(af, ar, EdgeRel::CallsHttp, Confidence::Resolved);

        let mut other = GraphBuilder::default();
        let of = other.add_node(Node::file("other/src/api.rs", "rust"));
        let or = other.add_node(Node::route("POST", "/v1/runtime/deployments"));
        other.add_edge(of, or, EdgeRel::Serves, Confidence::Resolved);

        let org = link(&[
            app.finish("app", "main", "main"),
            other.finish("other", "main", "main"),
        ]);
        assert!(network_pairs(&org).is_empty(), "{:?}", org.deps);
    }

    #[test]
    fn a_prefixed_match_still_requires_the_same_method() {
        let org = net_pair(
            ("backend", &[("GET", "/v1/sessions")]),
            ("cli", &[("POST", "/api/v1/sessions")]),
        );
        assert!(network_pairs(&org).is_empty(), "{:?}", org.deps);
    }

    #[test]
    fn calling_a_health_probe_is_not_a_network_dependency() {
        // The server serves a trivial `GET /health` and a real `GET /widgets`.
        // A client hitting both must only depend via the real route — probing a
        // health endpoint every service exposes is not a meaningful dependency.
        let mut sb = GraphBuilder::default();
        let sf = sb.add_node(Node::file("server/src/api.rs", "rust"));
        for (m, p) in [("GET", "/health"), ("GET", "/widgets")] {
            let r = sb.add_node(Node::route(m, p));
            sb.add_edge(sf.clone(), r, EdgeRel::Serves, Confidence::Resolved);
        }
        let server = sb.finish("server", "main", "main");

        let mut cb = GraphBuilder::default();
        let cf = cb.add_node(Node::file("client/src/app.ts", "typescript"));
        for (m, p) in [("get", "/health"), ("get", "/widgets")] {
            let r = cb.add_node(Node::route(m, p));
            cb.add_edge(cf.clone(), r, EdgeRel::CallsHttp, Confidence::Inferred);
        }
        let client = cb.finish("client", "main", "main");

        let org = link(&[server, client]);
        let net: Vec<&RepoDep> = org
            .deps
            .iter()
            .filter(|d| d.kind == DepKind::Network)
            .collect();
        assert_eq!(net.len(), 1);
        assert_eq!(net[0].from, "client");
        assert_eq!(net[0].to, "server");
        assert_eq!(net[0].via, vec!["GET /widgets".to_string()]);
    }

    #[test]
    fn flags_a_route_served_by_two_repos() {
        // Two repos both serve `GET /orgs/{}` (one spells the param `:id`, the
        // other `{id}`) → same route id → one collision. Each also serves a
        // unique route and a trivial `/health`, neither of which is flagged.
        let mut a = GraphBuilder::default();
        let af = a.add_node(Node::file("a/src/api.rs", "rust"));
        for (m, p) in [("GET", "/orgs/:id"), ("GET", "/a-only"), ("GET", "/health")] {
            let r = a.add_node(Node::route(m, p));
            a.add_edge(af.clone(), r, EdgeRel::Serves, Confidence::Resolved);
        }
        let ga = a.finish("a", "main", "main");

        let mut b = GraphBuilder::default();
        let bf = b.add_node(Node::file("b/src/api.go", "go"));
        for (m, p) in [
            ("GET", "/orgs/{id}"),
            ("GET", "/b-only"),
            ("GET", "/health"),
        ] {
            let r = b.add_node(Node::route(m, p));
            b.add_edge(bf.clone(), r, EdgeRel::Serves, Confidence::Resolved);
        }
        let gb = b.finish("b", "main", "main");

        let org = link(&[ga, gb]);
        assert_eq!(org.route_collisions.len(), 1);
        let c = &org.route_collisions[0];
        assert_eq!(c.route, "GET /orgs/{}");
        assert_eq!(c.servers, vec!["a".to_string(), "b".to_string()]);
    }

    #[test]
    fn a_route_served_within_one_repo_is_not_a_collision() {
        // Two files in the same repo serving the same route is a duplicate the
        // repo owns, not a cross-repo conflict.
        let mut b = GraphBuilder::default();
        let f1 = b.add_node(Node::file("app/src/a.rs", "rust"));
        let f2 = b.add_node(Node::file("app/src/b.rs", "rust"));
        let r1 = b.add_node(Node::route("POST", "/charge"));
        let r2 = b.add_node(Node::route("POST", "/charge"));
        b.add_edge(f1, r1, EdgeRel::Serves, Confidence::Resolved);
        b.add_edge(f2, r2, EdgeRel::Serves, Confidence::Resolved);
        let org = link(&[b.finish("app", "main", "main")]);
        assert!(org.route_collisions.is_empty());
    }

    #[test]
    fn intra_repo_route_call_is_not_a_network_dep() {
        // one repo both serves and calls the same route — no cross-repo edge.
        let mut b = GraphBuilder::default();
        let f = b.add_node(Node::file("app/src/api.rs", "rust"));
        let r = b.add_node(Node::route("GET", "/health"));
        b.add_edge(f.clone(), r.clone(), EdgeRel::Serves, Confidence::Resolved);
        b.add_edge(f, r, EdgeRel::CallsHttp, Confidence::Inferred);
        let g = b.finish("app", "main", "main");
        let org = link(&[g]);
        assert!(org.deps.iter().all(|d| d.kind != DepKind::Network));
    }

    #[test]
    fn longest_prefix_wins_when_roots_nest() {
        // Two repos publish nested namespaces; the more specific one owns the import.
        let consumer = graph("app", "go", &["github.com/org/pay/api/v2"], &[]);
        let broad = graph("mono", "go", &[], &[("github.com/org", "go")]);
        let specific = graph("pay", "go", &[], &[("github.com/org/pay", "go")]);
        let org = link(&[consumer, broad, specific]);

        assert_eq!(org.deps.len(), 1);
        assert_eq!(org.deps[0].to, "pay");
    }
}
