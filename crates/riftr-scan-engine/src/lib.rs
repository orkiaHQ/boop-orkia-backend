//! Scan one repository's default branch into a [`RepoGraph`].
//!
//! Pipeline: resolve the default branch → list its blobs with their sizes →
//! reuse any cached facts, read the missing blobs in size-bounded `git cat-file
//! --batch` rounds, parse + extract them in parallel (rayon) → assemble nodes and
//! edges, resolving calls import-first.
//!
//! The scan is read-only and whole-tree: it does not diff, and it never mutates
//! the repo. A [`FactStore`] makes re-scans incremental — an unchanged blob at an
//! unchanged path is never re-read nor re-parsed. Collisions are out of scope
//! here — this is dependencies only.
//!
//! A repository is untrusted input, so the scan is bounded ([`ScanLimits`]) and
//! says what the bounds cost it: a file refused for size or nesting is listed in
//! [`RepoGraph::skipped`], and [`RepoGraph::coverage`] states what the extractors
//! detect per language, so a zero count can be read as "none found" only where
//! something actually looked.
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

mod resolve_imports;
mod roots;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

use rayon::prelude::*;
use riftr_scan_extract::{CallRef, FileFacts, Limits, Skipped, SourceFile, extract, is_supported};
use riftr_scan_git::{Blob, GitError, GitRepo};
use riftr_scan_model::{
    Confidence, EdgeRel, GraphBuilder, LangCoverage, ModuleRoot, Node, NodeId, NodeKind, RepoGraph,
    SkippedFile, UnresolvedCalls, node_id, symbol_key,
};
use riftr_scan_store::{FactStore, NullStore, fact_key};

use resolve_imports::{Match, Resolver, Target};

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error(transparent)]
    Git(#[from] GitError),
    /// This build has no language extractor compiled in, so it cannot scan
    /// anything. Returned before a repository is touched.
    #[error(
        "this build has no language support compiled in, so every repository \
         would scan to an empty graph; enable at least one of the crate's \
         language features (rust, go, typescript, javascript, python)"
    )]
    NoLanguages,
    /// The repository used up its whole time budget. A failure, deliberately:
    /// half a repository read as a whole one is the silence this crate exists to
    /// prevent, so an overrun is reported rather than truncated into a graph.
    #[error("scanning {repo} gave up during {phase} after {}s", .after.as_secs())]
    BudgetSpent {
        repo: String,
        phase: String,
        after: Duration,
    },
}

/// How much of a repository a single scan is willing to hold at once.
///
/// A repository is untrusted input. Without a ceiling, `files_at` reads the whole
/// source tree into one buffer and then a second copy into a map, before
/// tree-sitter adds its own multiple of that — so one monorepo, or one generated
/// 500 MiB bundle, is an out-of-memory kill that takes every repository in a
/// parallel scan down with it. Every bound here is overridable, and every file a
/// bound refuses is reported in [`RepoGraph::skipped`] rather than dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanLimits {
    /// Per-file and per-parse bounds, applied by the extractor.
    pub file: Limits,
    /// Cumulative blob bytes requested per `git cat-file --batch` round. The
    /// resident cost of a scan is one batch's sources, not the whole tree.
    pub batch_bytes: u64,
    /// How long one repository may take before the scan gives up on it.
    ///
    /// A per-invocation git timeout bounds each subprocess, but not their sum: a
    /// repository large enough, or slow enough, to keep answering just under
    /// every individual deadline still holds a rayon worker of `scan_many`
    /// indefinitely. The budget is checked at every round boundary — before each
    /// `git cat-file` batch and before assembly — which is where a scan spends
    /// its time; a single file cannot outrun it, because [`Limits`] already
    /// bounds what one file may cost.
    pub repo_budget: Duration,
}

/// 64 MiB of source per read round — enough that a normal repository is one
/// batch, small enough that a huge one is many.
pub const DEFAULT_BATCH_BYTES: u64 = 64 * 1024 * 1024;

/// 30 minutes for one repository. Far above what any healthy repository takes,
/// which is the point: this is a bound on pathology, not a performance target.
pub const DEFAULT_REPO_BUDGET: Duration = Duration::from_secs(30 * 60);

impl Default for ScanLimits {
    fn default() -> Self {
        ScanLimits {
            file: Limits::default(),
            batch_bytes: DEFAULT_BATCH_BYTES,
            repo_budget: DEFAULT_REPO_BUDGET,
        }
    }
}

impl ScanLimits {
    /// Defaults, with `RIFTR_SCAN_MAX_DEPTH`, `RIFTR_SCAN_MAX_FILE_BYTES`,
    /// `RIFTR_SCAN_BATCH_BYTES` and `RIFTR_SCAN_REPO_BUDGET_SECS` overriding
    /// them when set to a valid number. An unparsable value is ignored in favour
    /// of the default rather than failing a scan over an environment variable;
    /// a `RIFTR_SCAN_REPO_BUDGET_SECS` of `0` removes the bound.
    pub fn from_env() -> Self {
        fn read<T: std::str::FromStr>(key: &str) -> Option<T> {
            std::env::var(key).ok().and_then(|v| v.trim().parse().ok())
        }
        let d = ScanLimits::default();
        ScanLimits {
            file: Limits {
                max_depth: read("RIFTR_SCAN_MAX_DEPTH").unwrap_or(d.file.max_depth),
                max_file_bytes: read("RIFTR_SCAN_MAX_FILE_BYTES").unwrap_or(d.file.max_file_bytes),
            },
            batch_bytes: read("RIFTR_SCAN_BATCH_BYTES").unwrap_or(d.batch_bytes),
            repo_budget: match read::<u64>("RIFTR_SCAN_REPO_BUDGET_SECS") {
                Some(0) => Duration::MAX,
                Some(secs) => Duration::from_secs(secs),
                None => d.repo_budget,
            },
        }
    }
}

/// A repository's remaining time, checked where a scan can still stop cleanly.
struct Budget {
    started: Instant,
    limit: Duration,
}

impl Budget {
    fn new(limit: Duration) -> Budget {
        Budget {
            started: Instant::now(),
            limit,
        }
    }

    /// `Err` once the repository has had its time. Checked at round boundaries
    /// rather than mid-parse: a scan that has overrun should stop having *some*
    /// answer about where it got to, and the per-file limits already bound what
    /// any single file can cost.
    fn check(&self, repo: &str, phase: &str) -> Result<(), EngineError> {
        let spent = self.started.elapsed();
        if spent > self.limit {
            return Err(EngineError::BudgetSpent {
                repo: repo.to_string(),
                phase: phase.to_string(),
                after: spent,
            });
        }
        Ok(())
    }
}

/// Scan the default branch, reading and parsing every file fresh (no cache).
pub fn scan_default_branch(git: &dyn GitRepo, repo: &str) -> Result<RepoGraph, EngineError> {
    scan_with_store(git, repo, &NullStore)
}

/// Scan the default branch of the repository at `git`, labelling the graph with
/// `repo` (a caller-chosen identifier — a path or `owner/name`). `store` supplies
/// and receives cached per-file facts: on a warm cache only changed files are
/// read and parsed. The resulting graph is identical either way.
///
/// Limits come from the environment ([`ScanLimits::from_env`]); use
/// [`scan_with_limits`] to set them explicitly.
pub fn scan_with_store(
    git: &dyn GitRepo,
    repo: &str,
    store: &dyn FactStore,
) -> Result<RepoGraph, EngineError> {
    scan_with_limits(git, repo, store, ScanLimits::from_env())
}

/// [`scan_with_store`] with explicit resource bounds.
pub fn scan_with_limits(
    git: &dyn GitRepo,
    repo: &str,
    store: &dyn FactStore,
    limits: ScanLimits,
) -> Result<RepoGraph, EngineError> {
    // Before anything is read: a build with no extractor compiled in answers
    // `is_supported` false for every file and would hand back a perfectly
    // well-formed empty graph — no error, no failure, nothing skipped. That is
    // the scanner that reports a clean run without having looked at anything,
    // and it is reachable by ordinary means: `riftr-scan-orchestrate` shipped
    // with `default = []`, so a consumer adding the library the usual way got
    // exactly this. Say so instead.
    no_languages_is_an_error(riftr_scan_extract::enabled_languages())?;
    let budget = Budget::new(limits.repo_budget);
    let branch = git.default_branch()?;
    // Pin the branch to a commit once, and read everything at that commit. A
    // branch name moves — a `fetch` landing mid-scan is the ordinary case for a
    // nightly job refreshing clones in parallel — and this scan now reads in
    // several rounds, so two rounds could otherwise see two different trees:
    // a graph mixing commits, a size guard measured on one tree and applied to
    // another, and cache entries filed under one blob's oid holding another
    // blob's facts, which outlive the scan.
    let rev = git.resolve_commit(&branch)?;
    let all_blobs = git.list_blobs(&rev)?;
    let mut skipped: Vec<SkippedFile> = Vec::new();

    // Size is known from `ls-tree -l` before anything is read, so an oversized
    // file is refused without ever being materialized — which is the only place
    // the refusal is worth anything.
    let mut blobs: Vec<&Blob> = Vec::new();
    for blob in &all_blobs {
        if !is_supported(&blob.path) || is_excluded(&blob.path) {
            continue;
        }
        if blob.size > limits.file.max_file_bytes {
            skipped.push(SkippedFile {
                path: blob.path.clone(),
                reason: Skipped::TooLarge {
                    bytes: blob.size,
                    limit: limits.file.max_file_bytes,
                }
                .to_string(),
            });
            continue;
        }
        blobs.push(blob);
    }
    // Sort by path so the assembly order is a property of the repository rather
    // than of `ls-tree`'s output order or of a `GitRepo` implementation's
    // iteration order. Everything downstream that resolves a tie by "whoever
    // came first" — `GraphBuilder::add_node`, `SymbolIndex::by_qualified` —
    // then resolves it the same way on every run.
    blobs.sort_by(|a, b| a.path.cmp(&b.path));

    // Cache lookup (parallel), keeping each blob's slot.
    //
    // Facts used to be assembled as "every cache hit, then every miss", which is
    // not the order of the blobs: with a partially warm cache the sequence
    // differs from a cold scan's. Where two files carry the same qualified name
    // — two crates' `crate::pay::refund` under no `Cargo.toml`, say — the
    // first-writer-wins node insert and the last-writer-wins qualified-name
    // index then pick *different* files depending on which entries happened to
    // be cached, so the same repository at the same revision produced graphs
    // with different node metadata and, potentially, different `Calls` targets.
    // The engine's own doc promises "the resulting graph is identical either
    // way"; filling a slot per blob and flattening at the end is what makes that
    // true.
    let looked_up: Vec<(&Blob, Option<FileFacts>)> = blobs
        .par_iter()
        .map(|b| (*b, store.get(&fact_key(&b.path, &b.oid))))
        .collect();
    let mut slots: Vec<Option<FileFacts>> = Vec::with_capacity(looked_up.len());
    let mut missing: Vec<(usize, &Blob)> = Vec::new();
    for (slot, (blob, hit)) in looked_up.into_iter().enumerate() {
        if hit.is_none() {
            missing.push((slot, blob));
        }
        slots.push(hit);
    }

    // Read the missing blobs in size-bounded rounds, so peak memory tracks one
    // batch rather than the whole source tree.
    for batch in batches(&missing, limits.batch_bytes) {
        // Between rounds, not inside one: a repository slow enough to keep
        // answering just under every individual git timeout would otherwise hold
        // a rayon worker of `scan_many` for as long as it liked.
        budget.check(repo, "reading blobs")?;
        let paths: Vec<String> = batch.iter().map(|(_, b)| b.path.clone()).collect();
        let sources = git.files_at(&rev, &paths)?;
        // A blob that was listed but whose content did not come back is *not*
        // nothing to say. It is a file with no symbols, no imports and no calls in
        // a graph that looks complete — the failure mode this whole change is
        // about. It happens for real: a path whose bytes are not UTF-8 survives
        // `ls-tree -z` but is mangled by the lossy conversion, so `cat-file`
        // answers `missing`; a truncated batch leaves its tail unpaired. Whatever
        // the cause, the file is named here rather than dropped.
        let outcomes: Vec<(usize, &Blob, Result<FileFacts, Skipped>)> = batch
            .par_iter()
            .map(|(slot, blob)| match sources.get(&blob.path) {
                Some(source) => {
                    let file = SourceFile {
                        path: &blob.path,
                        source,
                    };
                    (*slot, *blob, extract(&file, limits.file))
                }
                None => (*slot, *blob, Err(Skipped::Unreadable)),
            })
            .collect();
        for (slot, blob, outcome) in outcomes {
            match outcome {
                Ok(f) => {
                    store.put(&fact_key(&blob.path, &blob.oid), &f);
                    slots[slot] = Some(f);
                }
                // Filtered out above; nothing to report for a language this build
                // simply does not speak.
                Err(Skipped::Unsupported) => {}
                Err(reason) => skipped.push(SkippedFile {
                    path: blob.path.clone(),
                    reason: reason.to_string(),
                }),
            }
        }
    }
    skipped.sort();
    // Blob order, whatever the cache held.
    let mut facts: Vec<FileFacts> = slots.into_iter().flatten().collect();

    // Manifests are filtered on the same rule as source: a `package.json` under
    // `node_modules/` names a namespace its own author publishes, not one this
    // repository does, and reading it as ours attributes every consumer of that
    // library to us (see `is_excluded`).
    let first_party: Vec<Blob> = all_blobs
        .iter()
        .filter(|b| !is_excluded(&b.path))
        .cloned()
        .collect();
    budget.check(repo, "detecting module roots")?;
    let module_roots = roots::detect(git, &rev, &first_party)?;
    qualify_rust_crates(&mut facts, &module_roots);

    budget.check(repo, "assembling the graph")?;
    let mut graph = assemble(repo, &rev, &branch, &facts, &module_roots);
    graph.coverage = coverage_of(&facts, &module_roots);
    graph.module_roots = module_roots;
    graph.skipped = skipped;
    Ok(graph)
}

/// An empty language set is a refusal, not a scan. Split out from
/// [`scan_with_limits`] so the rule can be exercised without building the crate
/// twice: the dangerous state is a *build* configuration, and a test of the
/// enabled build can only reach it through the rule itself.
fn no_languages_is_an_error(languages: &[&str]) -> Result<(), EngineError> {
    if languages.is_empty() {
        return Err(EngineError::NoLanguages);
    }
    Ok(())
}

/// Split `blobs` into consecutive runs whose sizes sum to at most `budget`.
/// A single blob larger than the budget still forms its own run — the per-file
/// limit is what bounds that case, not this one. Each entry carries the slot its
/// facts belong in, so a batch can be read and parsed out of order and still
/// land back in blob order.
fn batches<'a>(blobs: &[(usize, &'a Blob)], budget: u64) -> Vec<Vec<(usize, &'a Blob)>> {
    let mut out: Vec<Vec<(usize, &Blob)>> = Vec::new();
    let mut current: Vec<(usize, &Blob)> = Vec::new();
    let mut used: u64 = 0;
    for (slot, blob) in blobs {
        if !current.is_empty() && used.saturating_add(blob.size) > budget {
            out.push(std::mem::take(&mut current));
            used = 0;
        }
        used = used.saturating_add(blob.size);
        current.push((*slot, blob));
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// What the scanner detects for each language actually present in this repo, so
/// a reader can tell a category that found nothing from one never looked for.
///
/// `namespaced_symbols` is answered **about this repository**, not looked up in a
/// per-language table. Whether a symbol identity means the same thing in two
/// repos depends on what this one publishes: Rust names are crate-rooted only
/// where a `Cargo.toml` was found, and a repo without one keeps `crate::` — so a
/// table saying "rust: namespace-rooted" would announce cross-repo symbol
/// collision detection that `is_namespace_rooted` then declines to perform. The
/// question is asked here the same way the linker asks it: does any public symbol
/// of this language actually fall under a namespace this repo publishes?
fn coverage_of(facts: &[FileFacts], roots: &[ModuleRoot]) -> Vec<LangCoverage> {
    let langs: BTreeSet<&str> = facts.iter().map(|f| f.lang.as_str()).collect();
    langs
        .into_iter()
        .filter_map(|lang| {
            let mut c = riftr_scan_extract::coverage(lang)?;
            c.namespaced_symbols = facts
                .iter()
                .filter(|f| f.lang == lang)
                .flat_map(|f| f.symbols.iter())
                .any(|s| {
                    s.visibility == riftr_scan_model::Visibility::Public
                        && is_namespace_rooted(&s.qualified_name, lang, roots)
                });
            Some(c)
        })
        .collect()
}

/// Whether `qualified` sits under a namespace `roots` publish — the condition
/// that makes one symbol identity mean the same symbol in two repositories.
///
/// The linker applies exactly this test when deciding whether a symbol may take
/// part in a cross-repo collision, so reporting it per repo is reporting the real
/// behaviour rather than a claim about it.
pub fn is_namespace_rooted(qualified: &str, lang: &str, roots: &[ModuleRoot]) -> bool {
    let family = riftr_scan_model::lang_family(lang);
    roots
        .iter()
        .any(|r| r.family == family && riftr_scan_model::module_under(qualified, &r.prefix, family))
}

/// Anchor Rust qualified names on the crate that owns the file.
///
/// The extractor derives them from the path under the literal `crate::`, so
/// `crates/a/src/pay.rs` and `crates/b/src/pay.rs` both produce `crate::pay` —
/// and since a symbol node is content-addressed on its qualified name, two
/// distinct crates' `refund` collapse onto one node. Whichever file wins the
/// insert lends the node its path, so a `Calls` edge labelled `Resolved` can
/// point at the wrong crate's function: a wrong answer given at full confidence.
///
/// The crate name is the `[package] name` of the nearest `Cargo.toml`, which is
/// exactly the rust [`ModuleRoot`] whose directory is the longest prefix of the
/// path. Rewriting here rather than in the extractor keeps the cached facts a
/// pure function of (path, blob) — the crate name is applied after the cache, so
/// renaming a crate never leaves stale names behind.
///
/// A `.rs` file under no `Cargo.toml` keeps `crate::`: there is no crate name to
/// anchor it on, and inventing one would be a guess.
fn qualify_rust_crates(facts: &mut [FileFacts], roots: &[ModuleRoot]) {
    for file in facts.iter_mut().filter(|f| f.lang == "rust") {
        let Some(krate) = crate_of(&file.path, roots) else {
            continue;
        };
        let anchor = |name: &mut String| {
            if let Some(rest) = name.strip_prefix("crate::") {
                *name = format!("{krate}::{rest}");
            } else if name == "crate" {
                *name = krate.to_string();
            }
        };
        for sym in &mut file.symbols {
            anchor(&mut sym.qualified_name);
        }
        for call in &mut file.calls {
            anchor(&mut call.caller);
            if let Some(module) = &mut call.module {
                anchor(module);
            }
        }
        for import in &mut file.imports {
            anchor(&mut import.module);
        }
    }
}

/// The crate owning `path`: the rust [`ModuleRoot`] whose manifest directory is
/// the longest directory prefix of it, so a workspace member's own `Cargo.toml`
/// beats the workspace root's.
fn crate_of<'a>(path: &str, roots: &'a [ModuleRoot]) -> Option<&'a str> {
    roots
        .iter()
        .filter(|r| r.family == "rust" && dir_holds(&r.dir, path))
        .max_by_key(|r| r.dir.len())
        .map(|r| r.prefix.as_str())
}

/// Whether repo-relative directory `dir` (empty = repo root) contains `path`.
fn dir_holds(dir: &str, path: &str) -> bool {
    dir.is_empty() || path.starts_with(&format!("{dir}/"))
}

/// Directories and artefacts that never hold first-party source.
///
/// The directory test is on whole path *segments*, not on substrings. A
/// `contains("target/")` test excludes `src/retarget/engine.rs`, `my_vendor/`,
/// `prebuild/` and `webpack_target/` — real first-party files, dropped from the
/// graph with nothing in the output to say so, which is precisely the "scanner
/// that sees nothing" symptom this whole crate is written against. The substring
/// form was also asymmetric: `dist` and `build` were only ever spelled with a
/// leading `/`, so a `dist/` at the repository root was *not* excluded while a
/// nested one was. Comparing segments fixes both directions at once.
///
/// Only directory segments are tested, never the file name: a source file called
/// `build.rs` or `dist.ts` is first-party source and stays.
fn is_excluded(path: &str) -> bool {
    const DIRS: &[&str] = &[
        "node_modules",
        "vendor",
        "dist",
        "build",
        "target",
        ".git",
        // Test doubles and fixtures are not first-party source: a mock route
        // table declares paths the service does not actually serve, which would
        // otherwise fan a single caller out to every repo whose mocks name the
        // same path (see the false `POST /notifications/email` edges).
        "__mocks__",
        "__tests__",
    ];
    const SUFFIXES: &[&str] = &[
        ".min.js",
        ".d.ts",
        ".test.ts",
        ".test.tsx",
        ".test.js",
        ".test.jsx",
        ".spec.ts",
        ".spec.tsx",
        ".spec.js",
        ".spec.jsx",
        "_test.go",
    ];
    let mut segments: Vec<&str> = path.split('/').collect();
    segments.pop(); // the file name is not a directory
    segments.iter().any(|s| DIRS.contains(s)) || SUFFIXES.iter().any(|s| path.ends_with(s))
}

/// A symbol defined in a given file, for import-path call resolution.
struct FileSymbol {
    name: String,
    qualified: String,
    id: NodeId,
}

/// A defined symbol and where its node lives, for call resolution.
struct SymbolIndex {
    by_qualified: HashMap<String, NodeId>,
    by_name: HashMap<String, Vec<NodeId>>,
    /// File path → the symbols that file defines. Import specifiers name *files*,
    /// not qualified names, so translating an import path into the index's
    /// namespace goes through the file the import resolves to.
    by_file: HashMap<String, Vec<FileSymbol>>,
    /// Qualified names of defined types (class/struct/enum/trait/…), so a
    /// `self`-receiver call resolves only when its enclosing scope is a real
    /// type — never a free function that merely mentions `this`.
    types: HashSet<String>,
}

fn assemble(
    repo: &str,
    rev: &str,
    branch: &str,
    facts: &[FileFacts],
    roots: &[ModuleRoot],
) -> RepoGraph {
    let mut builder = GraphBuilder::default();
    // One resolver for the whole assembly: every distinct specifier is resolved
    // once, however many imports and call sites name it.
    let resolver = Resolver::new(facts.iter().map(|f| f.path.as_str()), roots);
    let index = build_nodes(&mut builder, facts, &resolver);
    let unresolved = resolve_calls(&mut builder, facts, &index, &resolver);
    resolve_http_calls(&mut builder, facts, &index);
    let mut graph = builder.finish(repo, rev, branch);
    graph.unresolved = unresolved;
    graph
}

/// Create file, symbol and module nodes with their `Defines`/`Imports` edges,
/// and index the symbols so calls can be resolved afterwards. An import that
/// names a file in this repo becomes a `File --Imports--> File` edge; one that
/// names nothing here stays a `File --Imports--> Module` edge for the linker.
fn build_nodes(
    builder: &mut GraphBuilder,
    facts: &[FileFacts],
    resolver: &Resolver,
) -> SymbolIndex {
    let mut by_qualified: HashMap<String, NodeId> = HashMap::new();
    let mut by_name: HashMap<String, Vec<NodeId>> = HashMap::new();
    let mut by_file: HashMap<String, Vec<FileSymbol>> = HashMap::new();
    let mut types: HashSet<String> = HashSet::new();

    let lang_of: HashMap<&str, &str> = facts
        .iter()
        .map(|f| (f.path.as_str(), f.lang.as_str()))
        .collect();

    for file in facts {
        let file_id = builder.add_node(Node::file(&file.path, &file.lang));

        for sym in &file.symbols {
            let node = Node {
                id: node_id(NodeKind::Symbol, &symbol_key(&sym.qualified_name, sym.kind)),
                kind: NodeKind::Symbol,
                name: sym.name.clone(),
                qualified_name: sym.qualified_name.clone(),
                path: Some(file.path.clone()),
                span: Some(sym.span),
                lang: Some(file.lang.clone()),
                symbol_kind: Some(sym.kind),
                visibility: Some(sym.visibility),
                host: None,
            };
            let sid = builder.add_node(node);
            builder.add_edge(
                file_id.clone(),
                sid.clone(),
                EdgeRel::Defines,
                Confidence::Resolved,
            );
            by_qualified.insert(sym.qualified_name.clone(), sid.clone());
            by_name
                .entry(sym.name.clone())
                .or_default()
                .push(sid.clone());
            by_file
                .entry(file.path.clone())
                .or_default()
                .push(FileSymbol {
                    name: sym.name.clone(),
                    qualified: sym.qualified_name.clone(),
                    id: sid,
                });
            if is_type_kind(sym.kind) {
                types.insert(sym.qualified_name.clone());
            }
        }

        for imp in &file.imports {
            match resolver.resolve(&file.path, &imp.module, &file.lang) {
                Target::Internal {
                    files: targets,
                    how,
                } => {
                    // `how` is the whole point of the resolver reporting it. Only
                    // a specifier that named a path was pinned; an `@/…` alias
                    // matched by unique suffix, or a bare `a/b` that could just as
                    // well be an npm package or a PyPI distribution, was found by
                    // coincidence. The file edge is still worth drawing — a good
                    // guess about which file is meant is useful — but labelling it
                    // `Resolved` tells a consumer filtering on confidence that the
                    // guess is a certainty. `import requests` next to a local
                    // `src/api/requests.py` is the case: the repo imports PyPI's
                    // package, and the edge to its own file must not claim to be
                    // pinned.
                    let confidence = match how {
                        Match::Exact => Confidence::Resolved,
                        Match::RepoRelative | Match::Ambiguous => Confidence::Inferred,
                    };
                    for target in targets {
                        if target == file.path {
                            continue; // a barrel re-export can name its own file
                        }
                        let lang = lang_of.get(target.as_str()).copied().unwrap_or("");
                        let tid = builder.add_node(Node::file(&target, lang));
                        builder.add_edge(file_id.clone(), tid, EdgeRel::Imports, confidence);
                    }
                }
                Target::External => {
                    let mid = builder.add_node(Node::module(&imp.module));
                    builder.add_edge(file_id.clone(), mid, EdgeRel::Imports, Confidence::Resolved);
                }
            }
        }

        for route in &file.routes {
            let rid = builder.add_node(Node::route(&route.method, &route.path));
            builder.add_edge(
                file_id.clone(),
                rid.clone(),
                EdgeRel::Serves,
                Confidence::Resolved,
            );
            // The handler the registration named, resolved among the symbols of
            // the file that declared the route. Every extractor computed this
            // name and nothing read it: the `Serves` edge starts at the *file*,
            // so the graph looked as if it joined a route to its handling
            // function while it did not, and the field only grew the cache.
            //
            // The lookup is exact and local — a name declared in the same file —
            // never a repo-wide bare-name search, so a handler defined elsewhere
            // or named more than once here yields no edge rather than a guess.
            if let Some(handler) = &route.handler
                && let Some(id) = unique_symbol_in_file(&by_file, &file.path, handler)
            {
                builder.add_edge(id, rid, EdgeRel::Handles, Confidence::Resolved);
            }
        }
    }

    SymbolIndex {
        by_qualified,
        by_name,
        by_file,
        types,
    }
}

/// The one symbol named `name` that `path` defines, or `None` when the file
/// defines none or several. Exact and local by design: a route handler is named
/// in the file that registers it, and a repo-wide bare-name search would attach
/// routes to same-named functions in unrelated files.
fn unique_symbol_in_file(
    by_file: &HashMap<String, Vec<FileSymbol>>,
    path: &str,
    name: &str,
) -> Option<NodeId> {
    let mut found: Option<&NodeId> = None;
    for sym in by_file.get(path).into_iter().flatten() {
        if sym.name != name {
            continue;
        }
        if found.is_some_and(|id| id != &sym.id) {
            return None; // two symbols answer to the name — never guess
        }
        found = Some(&sym.id);
    }
    found.cloned()
}

/// Whether a symbol kind names a type that can own methods — the enclosing scope
/// a `self`-receiver call resolves within.
fn is_type_kind(kind: riftr_scan_model::SymbolKind) -> bool {
    use riftr_scan_model::SymbolKind::*;
    matches!(kind, Struct | Enum | Trait | Union | Class | Interface)
}

/// Resolve each call to the symbol it targets and add a `Calls` edge. Import
/// path first (high confidence), then a unique bare name (inferred); ambiguous
/// or external callees are left unlinked (a cross-repo pass resolves those).
fn resolve_calls(
    builder: &mut GraphBuilder,
    facts: &[FileFacts],
    index: &SymbolIndex,
    resolver: &Resolver,
) -> UnresolvedCalls {
    let mut unresolved = UnresolvedCalls::default();
    for file in facts {
        for call in &file.calls {
            let Some(caller_id) = index.by_qualified.get(&call.caller).cloned() else {
                unresolved.unknown_caller += 1;
                continue;
            };
            match resolve_target(call, file, index, resolver) {
                Ok((target, confidence)) => {
                    builder.add_edge(caller_id, target, EdgeRel::Calls, confidence)
                }
                Err(reason) => reason.count_in(&mut unresolved),
            }
        }
    }
    unresolved
}

/// Why a call site produced no edge. The resolver's refusals are the right
/// behaviour — a guessed `Calls` edge is worse than none — but they are silent,
/// and in object-oriented code they account for most call sites. Naming each one
/// is what lets the edge count be read for what it is.
enum Unresolved {
    /// `x.foo()` on a receiver whose type is unknown.
    Method,
    /// The callee's import resolves outside this repo, or ambiguously within it.
    ExternalOrAmbiguous,
    /// A bare name this repo defines more than once.
    AmbiguousName,
}

impl Unresolved {
    fn count_in(self, tally: &mut UnresolvedCalls) {
        match self {
            Unresolved::Method => tally.method_calls += 1,
            Unresolved::ExternalOrAmbiguous => tally.external_or_ambiguous += 1,
            Unresolved::AmbiguousName => tally.ambiguous_name += 1,
        }
    }
}

/// Resolve each outbound HTTP call to a route node and add a `CallsHttp` edge
/// from the calling symbol (or, when the caller is unknown, the file) to it. The
/// route node is content-addressed on method+path, so a client call and the
/// server's own route declaration converge on one node — within a repo, and,
/// after cross-repo linking, across repos.
fn resolve_http_calls(builder: &mut GraphBuilder, facts: &[FileFacts], index: &SymbolIndex) {
    for file in facts {
        if file.http_calls.is_empty() {
            continue;
        }
        let file_id = builder.add_node(Node::file(&file.path, &file.lang));
        for call in &file.http_calls {
            let rid = builder.add_node(Node::route_at(
                call.host.as_deref(),
                &call.method,
                &call.path,
            ));
            let from = call
                .caller
                .as_ref()
                .and_then(|c| index.by_qualified.get(c).cloned())
                .unwrap_or_else(|| file_id.clone());
            builder.add_edge(from, rid, EdgeRel::CallsHttp, Confidence::Inferred);
        }
    }
}

fn resolve_target(
    call: &CallRef,
    file: &FileFacts,
    index: &SymbolIndex,
    resolver: &Resolver,
) -> Result<(NodeId, Confidence), Unresolved> {
    // `this.foo()` / `self.foo()`: the receiver is the caller's own enclosing
    // type, so `foo` is that type's method — a lexical fact, no type analysis.
    // Resolve it only when the enclosing scope is a *defined type*, so a free
    // function that merely mentions `this` never mints an edge.
    if call.on_self {
        return self_method_target(&call.caller, &call.callee, index).ok_or(Unresolved::Method);
    }
    // Other method calls (`x.foo()`) can't be pinned without the receiver's type:
    // a bare-name match would link every `.map()` in the repo to one homonym.
    // Leave them unresolved until per-language type resolution can do it properly.
    if call.is_method {
        return Err(Unresolved::Method);
    }
    // The callee was bound by an explicit path (a Rust `use`, a Go package
    // import). Resolve it through that path, or not at all: a callee the import
    // pins outside this repo belongs to the cross-repo pass, never to a
    // same-named local symbol.
    if let Some(module) = &call.module {
        return import_path_target(module, file, index, resolver)
            .ok_or(Unresolved::ExternalOrAmbiguous);
    }
    // No binding info at all: accept a unique bare-name match; drop ambiguous ones.
    match index.by_name.get(&call.callee) {
        Some(ids) if ids.len() == 1 => Ok((ids[0].clone(), Confidence::Inferred)),
        _ => Err(Unresolved::AmbiguousName),
    }
}

/// Resolve a call whose callee was bound by an import.
///
/// `call.module` lives in the **import** namespace — `github.com/x/repo/pay.Refund`
/// for Go, `svc/core.compute` for an absolute Python import, `@/pay.processRefund`
/// for a TypeScript alias — while the index is keyed in the **path** namespace
/// (`internal/pay.Refund`, `src/svc/core.compute`, `src/pay.processRefund`).
/// Comparing the two directly only ever matched the languages where they happen
/// to coincide (Rust `use` paths, relative ECMAScript specifiers), so Go,
/// absolute Python and aliased TypeScript produced no `Calls` edge at all.
///
/// So translate instead: split the module path at its last separator into the
/// import specifier and the imported name, run the specifier through the same
/// resolver that draws the `Imports` edges, and look the imported name up among
/// the module-level symbols the resolved file(s) define.
///
/// What the resolver reports about *how* it matched decides the edge:
///
/// - [`Match::Exact`] — the specifier named a path. `Confidence::Resolved`.
/// - [`Match::RepoRelative`] — an `@/…` root alias, matched by unique suffix
///   because the alias table (a tsconfig `paths` entry) is not read. The file is
///   in this repo either way, but the base is a guess: `Confidence::Inferred`.
/// - [`Match::Ambiguous`] — the specifier could name a third-party package, and a
///   repo file merely happens to suffix-match it. **No edge.** `import requests`
///   in a repo holding `src/api/requests.py` must not link to it, and neither the
///   `Resolved` nor the `Inferred` label would make such an edge true.
///
/// A specifier that resolves outside the repo likewise yields nothing — never a
/// bare-name guess at a local homonym, which is how `fmt.Println` would otherwise
/// capture a local `Println`.
fn import_path_target(
    module: &str,
    file: &FileFacts,
    index: &SymbolIndex,
    resolver: &Resolver,
) -> Option<(NodeId, Confidence)> {
    // Fast path: languages whose import paths are already index keys.
    if let Some(id) = index.by_qualified.get(module) {
        return Some((id.clone(), Confidence::Resolved));
    }
    let (spec, imported) = split_module_path(module)?;
    let Target::Internal {
        files: targets,
        how,
    } = resolver.resolve(&file.path, spec, &file.lang)
    else {
        return None;
    };
    let confidence = match how {
        Match::Exact => Confidence::Resolved,
        Match::RepoRelative => Confidence::Inferred,
        Match::Ambiguous => return None,
    };
    let mut hit: Option<&NodeId> = None;
    for target in &targets {
        for sym in index.by_file.get(target).into_iter().flatten() {
            if sym.name != imported || !is_module_level(&sym.qualified, index) {
                continue;
            }
            if hit.is_some_and(|id| *id != sym.id) {
                return None; // several files of the package define it — never guess
            }
            hit = Some(&sym.id);
        }
    }
    hit.map(|id| (id.clone(), confidence))
}

/// Split a call's module path into its import specifier and the name imported
/// from it. The extractors build the path as `{specifier}{separator}{imported}`,
/// joining on `::` for Rust and `.` for every other language — and neither
/// separator ever appears in the other's specifiers, so the last one is the join.
///
/// The imported name is what the *target file* calls the symbol, which is not
/// always what the call site calls it: `import { processRefund as pr }` binds
/// `pr` locally while the module path still carries `processRefund`. Splitting
/// here — rather than subtracting the call's local callee — is what lets a
/// renamed import resolve at all.
fn split_module_path(module: &str) -> Option<(&str, &str)> {
    let separator = if module.contains("::") { "::" } else { "." };
    module
        .rsplit_once(separator)
        .filter(|(spec, imported)| !spec.is_empty() && !imported.is_empty())
}

/// Whether a symbol sits directly in its file's module scope rather than inside a
/// type. An import names a module-level symbol, so a class method that shares its
/// name (`src/svc.Svc.help` next to `src/svc.help`) must not capture the call.
fn is_module_level(qualified: &str, index: &SymbolIndex) -> bool {
    let separator = if qualified.contains("::") { "::" } else { "." };
    match qualified.rsplit_once(separator) {
        Some((enclosing, _)) => !index.types.contains(enclosing),
        None => true,
    }
}

/// Resolve a `self`-receiver call to a method of the caller's enclosing type.
/// The enclosing type is the caller's qualified name minus its last segment
/// (`pkg.Ledger.charge` → `pkg.Ledger`, `crate::a::T::m` → `crate::a::T`); the
/// call resolves only when that enclosing name is a *defined type* and the type
/// actually defines the callee — otherwise nothing, never a guess.
fn self_method_target(
    caller: &str,
    callee: &str,
    index: &SymbolIndex,
) -> Option<(NodeId, Confidence)> {
    let separator = if caller.contains("::") { "::" } else { "." };
    let (enclosing, _) = caller.rsplit_once(separator)?;
    if !index.types.contains(enclosing) {
        return None;
    }
    let target = format!("{enclosing}{separator}{callee}");
    index
        .by_qualified
        .get(&target)
        .map(|id| (id.clone(), Confidence::Inferred))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use riftr_scan_git::GitError;

    /// An in-memory GitRepo: a fixed default branch and a path→source map. A blob
    /// oid is a hash of the content, and every `files_at` request is recorded so a
    /// test can assert exactly which files were read.
    struct FakeGit {
        files: HashMap<String, String>,
        reads: Mutex<Vec<String>>,
        /// The number of paths in each `files_at` call, so a test can assert the
        /// tree was read in bounded rounds rather than all at once.
        batch_sizes: Mutex<Vec<usize>>,
        /// Paths `list_blobs` reports but `files_at` refuses to return — what git
        /// does for a path it cannot look up, and for the tail of a truncated
        /// batch.
        withheld: Mutex<HashSet<String>>,
        /// How long each `files_at` round takes, for exercising the repository
        /// time budget with a repository that really is too slow.
        read_delay: Duration,
    }

    fn oid(content: &str) -> String {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        content.hash(&mut h);
        format!("{:016x}", h.finish())
    }

    impl GitRepo for FakeGit {
        fn default_branch(&self) -> Result<String, GitError> {
            Ok("main".to_string())
        }
        fn list_blobs(&self, _rev: &str) -> Result<Vec<Blob>, GitError> {
            Ok(self
                .files
                .iter()
                .map(|(p, s)| Blob {
                    path: p.clone(),
                    oid: oid(s),
                    size: s.len() as u64,
                })
                .collect())
        }
        fn files_at(
            &self,
            _rev: &str,
            paths: &[String],
        ) -> Result<HashMap<String, String>, GitError> {
            std::thread::sleep(self.read_delay);
            self.reads.lock().unwrap().extend(paths.iter().cloned());
            if !paths.is_empty() {
                self.batch_sizes.lock().unwrap().push(paths.len());
            }
            let withheld = self.withheld.lock().unwrap();
            Ok(paths
                .iter()
                .filter(|p| !withheld.contains(*p))
                .filter_map(|p| self.files.get(p).map(|s| (p.clone(), s.clone())))
                .collect())
        }
    }

    impl FakeGit {
        /// Number of files read since the last check, then reset.
        fn take_read_count(&self) -> usize {
            let mut reads = self.reads.lock().unwrap();
            let n = reads.len();
            reads.clear();
            n
        }
    }

    fn repo(files: &[(&str, &str)]) -> FakeGit {
        FakeGit {
            files: files
                .iter()
                .map(|(p, s)| (p.to_string(), s.to_string()))
                .collect(),
            reads: Mutex::new(Vec::new()),
            batch_sizes: Mutex::new(Vec::new()),
            withheld: Mutex::new(HashSet::new()),
            read_delay: Duration::ZERO,
        }
    }

    /// A repo built from owned strings, for fixtures that generate their sources.
    fn repo_owned(files: Vec<(String, String)>) -> FakeGit {
        FakeGit {
            files: files.into_iter().collect(),
            reads: Mutex::new(Vec::new()),
            batch_sizes: Mutex::new(Vec::new()),
            withheld: Mutex::new(HashSet::new()),
            read_delay: Duration::ZERO,
        }
    }

    impl FakeGit {
        /// Make `files_at` decline to return `path`, as git does for a path it
        /// cannot look up.
        fn withhold(&self, path: &str) {
            self.withheld.lock().unwrap().insert(path.to_string());
        }
    }

    /// Every path handed to `files_at` so far.
    fn was_read(git: &FakeGit, path: &str) -> bool {
        git.reads.lock().unwrap().iter().any(|p| p == path)
    }

    /// An in-memory fact cache for exercising incremental scans.
    #[derive(Default)]
    struct MemStore {
        entries: Mutex<HashMap<String, FileFacts>>,
    }

    impl FactStore for MemStore {
        fn get(&self, key: &str) -> Option<FileFacts> {
            self.entries.lock().unwrap().get(key).cloned()
        }
        fn put(&self, key: &str, facts: &FileFacts) {
            self.entries
                .lock()
                .unwrap()
                .insert(key.to_string(), facts.clone());
        }
    }

    #[test]
    fn test_and_mock_files_are_excluded_from_scanning() {
        // First-party source is scanned.
        assert!(!is_excluded("source/src/services/NotificationService.ts"));
        // Mock route tables must not be read as real Serves declarations.
        assert!(is_excluded(
            "source/src/tests/__mocks__/api/apiNotification.ts"
        ));
        assert!(is_excluded("src/__tests__/order.ts"));
        // Test files by suffix, across ecmascript and go.
        assert!(is_excluded("src/order.spec.ts"));
        assert!(is_excluded("src/order.test.tsx"));
        assert!(is_excluded("internal/pay/refund_test.go"));
        // A production symbol whose name merely contains "test" is kept.
        assert!(!is_excluded("src/testimonials.ts"));
    }

    #[test]
    fn an_excluded_name_is_matched_on_segments_not_substrings() {
        // Every one of these holds an excluded name as the *tail* of a real
        // directory. Under a `contains` test they were dropped from the graph
        // silently — the file is simply not there, and nothing says why.
        for path in [
            "src/retarget/engine.rs",        // holds "target/"
            "crates/my_vendor/src/lib.rs",   // holds "vendor/"
            "src/prebuild/gen.ts",           // holds "build/"
            "webpack_target/src/app.ts",     // holds "target/"
            "src/node_modules_shim/impl.ts", // no segment equals node_modules
        ] {
            assert!(!is_excluded(path), "{path} is first-party source");
        }

        // The real directories are still excluded, wherever they sit.
        for path in [
            "node_modules/lodash/index.js",
            "src/vendor/dep.go",
            "web/dist/app.js",
            "target/debug/build.rs",
            "src/__mocks__/api.ts",
        ] {
            assert!(is_excluded(path), "{path} is not first-party source");
        }

        // `dist` and `build` used to be tested only with a leading slash, so a
        // build output directory at the repository *root* was scanned while a
        // nested one was not. Both are excluded now.
        assert!(is_excluded("dist/bundle.js"));
        assert!(is_excluded("build/generated.ts"));

        // The file name is not a directory segment: `build.rs` is source.
        assert!(!is_excluded("build.rs"));
        assert!(!is_excluded("src/dist.ts"));
    }

    #[test]
    fn a_directory_that_merely_ends_in_target_is_still_scanned() {
        // The end-to-end shape of the same bug: a repository whose code lives
        // under `src/retarget/` produced an empty graph and reported nothing
        // skipped, because `is_excluded` never even reached the skip list.
        let git = repo(&[
            ("src/retarget/engine.rs", "pub fn retarget() {}"),
            ("crates/vendor_sdk/src/lib.rs", "pub fn call_sdk() {}"),
            ("target/debug/generated.rs", "pub fn generated() {}"),
        ]);
        let g = scan_default_branch(&git, "demo").unwrap();
        assert_eq!(
            symbol_names(&g),
            vec!["crate::call_sdk", "crate::retarget::engine::retarget"],
            "first-party source under a `…target`/`vendor…` directory is scanned, \
             and the real build output is not"
        );
    }

    #[test]
    fn builds_producer_consumer_graph_across_files() {
        let git = repo(&[
            ("src/pay.rs", "pub fn process_refund() {}"),
            (
                "src/api.rs",
                "use crate::pay::process_refund;\nfn handle() { process_refund(); }",
            ),
            ("README.md", "ignored"),
        ]);
        let g = scan_default_branch(&git, "demo").unwrap();

        // `use crate::pay::process_refund` also mints a Module node with the same
        // qualified name, so disambiguate the producer by kind.
        let refund = g
            .nodes
            .iter()
            .find(|n| {
                n.kind == NodeKind::Symbol && n.qualified_name == "crate::pay::process_refund"
            })
            .expect("producer node exists");
        let handle = g
            .nodes
            .iter()
            .find(|n| n.kind == NodeKind::Symbol && n.qualified_name == "crate::api::handle")
            .expect("consumer node exists");

        // handle --Calls--> process_refund, resolved via the import path.
        let call = g
            .edges
            .iter()
            .find(|e| e.rel == EdgeRel::Calls && e.from == handle.id && e.to == refund.id)
            .expect("resolved call edge");
        assert_eq!(call.confidence, Confidence::Resolved);

        // the README was not read as source
        assert!(!g.nodes.iter().any(|n| n.qualified_name == "README.md"));
    }

    #[test]
    fn internal_import_links_file_to_file_external_stays_a_module() {
        // Uses Rust so it runs under the crate's default feature set.
        let git = repo(&[
            ("src/pay.rs", "pub fn refund() {}"),
            (
                "src/api.rs",
                "use crate::pay::refund;\nuse serde::Deserialize;\nfn h() { refund(); }",
            ),
        ]);
        let g = scan_default_branch(&git, "demo").unwrap();
        let file = |path: &str| {
            g.nodes
                .iter()
                .find(|n| n.kind == NodeKind::File && n.path.as_deref() == Some(path))
                .map(|n| n.id.clone())
                .expect("file node exists")
        };
        let (api, pay) = (file("src/api.rs"), file("src/pay.rs"));

        // `use crate::pay::refund` resolved to a File --Imports--> File edge, so
        // "who imports src/pay.rs" is now answerable from the graph.
        assert!(
            g.edges
                .iter()
                .any(|e| e.rel == EdgeRel::Imports && e.from == api && e.to == pay)
        );
        // The external crate stayed a File --Imports--> Module edge for the linker.
        assert!(g.edges.iter().any(|e| {
            e.rel == EdgeRel::Imports
                && e.from == api
                && g.nodes.iter().any(|n| {
                    n.id == e.to
                        && n.kind == NodeKind::Module
                        && n.qualified_name == "serde::Deserialize"
                })
        }));
        // The internal target is not also emitted as an opaque Module node.
        assert!(
            !g.nodes
                .iter()
                .any(|n| n.kind == NodeKind::Module && n.qualified_name == "crate::pay::refund")
        );
    }

    #[test]
    fn self_method_call_resolves_within_the_enclosing_type_only() {
        let git = repo(&[(
            "src/pay.rs",
            "pub struct Ledger;\n\
             impl Ledger {\n\
                 pub fn charge(&self) { self.audit(); }\n\
                 fn audit(&self) {}\n\
             }\n\
             pub fn free() { audit(); }",
        )]);
        let g = scan_default_branch(&git, "demo").unwrap();
        let sym = |qn: &str| {
            g.nodes
                .iter()
                .find(|n| n.kind == NodeKind::Symbol && n.qualified_name == qn)
                .map(|n| n.id.clone())
        };
        let charge = sym("crate::pay::Ledger::charge").expect("charge exists");
        let audit = sym("crate::pay::Ledger::audit").expect("audit exists");

        // self.audit() resolved to Ledger::audit — a real Calls edge that did not
        // exist before self-receiver resolution.
        let edge = g
            .edges
            .iter()
            .find(|e| e.rel == EdgeRel::Calls && e.from == charge && e.to == audit)
            .expect("self.audit() resolved to the enclosing type's method");
        assert_eq!(edge.confidence, Confidence::Inferred);

        // The free function `free()` calls a bare `audit()` — a unique name — so
        // it resolves by name, but never via the self path (it has no self).
        assert!(sym("crate::pay::free").is_some());
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn typescript_this_call_resolves_to_the_class_method_not_a_free_function() {
        let git = repo(&[(
            "src/svc.ts",
            "export class Svc {\n\
                 run() { this.help() }\n\
                 help() {}\n\
             }\n\
             export function help() {}",
        )]);
        let g = scan_default_branch(&git, "demo").unwrap();
        let sym = |qn: &str| {
            g.nodes
                .iter()
                .find(|n| n.kind == NodeKind::Symbol && n.qualified_name == qn)
                .map(|n| n.id.clone())
        };
        let run = sym("src/svc.Svc.run").expect("Svc.run exists");
        let method_help = sym("src/svc.Svc.help").expect("Svc.help exists");
        let free_help = sym("src/svc.help").expect("free help exists");

        // this.help() resolved to the class method — the `.`-separator path.
        assert!(
            g.edges
                .iter()
                .any(|e| e.rel == EdgeRel::Calls && e.from == run && e.to == method_help)
        );
        // and NOT to the same-named free function.
        assert!(
            !g.edges
                .iter()
                .any(|e| e.rel == EdgeRel::Calls && e.from == run && e.to == free_help)
        );
    }

    #[test]
    fn a_module_path_splits_into_its_specifier_and_the_imported_name() {
        // Go / Python / ECMAScript all join with `.`, Rust with `::`.
        assert_eq!(
            split_module_path("github.com/x/repo/internal/pay.Refund"),
            Some(("github.com/x/repo/internal/pay", "Refund"))
        );
        assert_eq!(
            split_module_path("svc/core.compute"),
            Some(("svc/core", "compute"))
        );
        assert_eq!(
            split_module_path("@/pay.processRefund"),
            Some(("@/pay", "processRefund"))
        );
        assert_eq!(
            split_module_path("crate::pay::refund"),
            Some(("crate::pay", "refund"))
        );
        // Dots inside a Go module path or a versioned import belong to the
        // specifier: only the *last* separator is the join.
        assert_eq!(
            split_module_path("gopkg.in/yaml.v3.Unmarshal"),
            Some(("gopkg.in/yaml.v3", "Unmarshal"))
        );
        // The imported name is the one the target file defines, not the local
        // alias — `import { processRefund as pr }` still carries `processRefund`.
        assert_eq!(
            split_module_path("@/pay.processRefund"),
            Some(("@/pay", "processRefund"))
        );
        // A path with nothing on one side of the separator names no specifier.
        assert_eq!(split_module_path("refund"), None);
        assert_eq!(split_module_path(".refund"), None);
        assert_eq!(split_module_path("svc/core."), None);
    }

    /// Every symbol node's qualified name in a graph, sorted.
    fn symbol_names(g: &RepoGraph) -> Vec<&str> {
        let mut names: Vec<&str> = g
            .nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Symbol)
            .map(|n| n.qualified_name.as_str())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_vendored_manifest_publishes_nothing_for_this_repo() {
        // `node_modules/lodash/package.json` says lodash publishes `lodash`. It
        // says nothing about what *this* repo publishes — yet reading it as ours
        // hands us every repo in the org that imports lodash as a dependent, and
        // makes two repos that both vendor it collide on a namespace neither owns.
        let git = repo(&[
            ("package.json", r#"{"name": "@org/app"}"#),
            ("node_modules/lodash/package.json", r#"{"name": "lodash"}"#),
            ("vendor/left-pad/package.json", r#"{"name": "left-pad"}"#),
            ("vendor/dep/go.mod", "module github.com/other/dep"),
            ("node_modules/pkg/src/__init__.py", ""),
            ("src/lib.rs", "pub fn run() {}"),
        ]);
        let g = scan_default_branch(&git, "demo").unwrap();

        let mut prefixes: Vec<&str> = g.module_roots.iter().map(|r| r.prefix.as_str()).collect();
        prefixes.sort();
        assert_eq!(
            prefixes,
            vec!["@org/app"],
            "only first-party manifests declare what this repo publishes"
        );
    }

    #[test]
    fn two_crates_of_one_workspace_never_share_a_symbol_node() {
        // The exact shape riftr-scan itself has: a workspace whose members each
        // hold `src/pay.rs`. Path-derived `crate::pay::refund` is the same string
        // in both, so both land on one content-addressed node — and the `Calls`
        // edge from `alpha` can be resolved, at full `Resolved` confidence, onto
        // `beta`'s function.
        let git = repo(&[
            ("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]"),
            ("crates/alpha/Cargo.toml", "[package]\nname = \"alpha\""),
            ("crates/beta/Cargo.toml", "[package]\nname = \"beta\""),
            ("crates/alpha/src/pay.rs", "pub fn refund() {}"),
            ("crates/beta/src/pay.rs", "pub fn refund() {}"),
            (
                "crates/alpha/src/api.rs",
                "use crate::pay::refund;\npub fn handle() { refund(); }",
            ),
        ]);
        let g = scan_default_branch(&git, "demo").unwrap();

        assert_eq!(
            symbol_names(&g),
            vec![
                "alpha::api::handle",
                "alpha::pay::refund",
                "beta::pay::refund",
            ],
            "each crate's `refund` is its own symbol"
        );

        // and the call resolves inside alpha, not across into beta
        let sym = |qn: &str| {
            g.nodes
                .iter()
                .find(|n| n.kind == NodeKind::Symbol && n.qualified_name == qn)
                .map(|n| n.id.clone())
                .expect("symbol exists")
        };
        let (handle, alpha_refund, beta_refund) = (
            sym("alpha::api::handle"),
            sym("alpha::pay::refund"),
            sym("beta::pay::refund"),
        );
        let edge = g
            .edges
            .iter()
            .find(|e| e.rel == EdgeRel::Calls && e.from == handle)
            .expect("the call resolved");
        assert_eq!(edge.to, alpha_refund);
        assert_eq!(edge.confidence, Confidence::Resolved);
        assert!(
            !g.edges
                .iter()
                .any(|e| e.rel == EdgeRel::Calls && e.to == beta_refund)
        );

        // the node carries alpha's file, so "where is this symbol" is answerable
        let node = g
            .nodes
            .iter()
            .find(|n| n.id == alpha_refund)
            .expect("node exists");
        assert_eq!(node.path.as_deref(), Some("crates/alpha/src/pay.rs"));
    }

    #[test]
    fn a_rust_file_under_no_cargo_toml_keeps_the_crate_anchor() {
        // No manifest, so no crate name to anchor on. Inventing one would be a
        // guess; the path-derived form stays, and the graph is as it was.
        let git = repo(&[("src/pay.rs", "pub fn refund() {}")]);
        let g = scan_default_branch(&git, "demo").unwrap();
        assert_eq!(symbol_names(&g), vec!["crate::pay::refund"]);
    }

    #[test]
    fn a_file_nested_past_the_limit_is_reported_and_the_scan_continues() {
        // ~10 000 nested parentheses. Walked recursively without a bound this
        // overflows the stack, and a blown stack in Rust aborts the *process* —
        // under `scan_many` that kills every other repository being scanned too.
        // Reaching the assertions at all is half of what this test proves.
        let deep = format!(
            "pub fn f() {{ let _ = {}1{}; }}",
            "(".repeat(10_000),
            ")".repeat(10_000)
        );
        let git = repo_owned(vec![
            ("src/deep.rs".to_string(), deep),
            ("src/pay.rs".to_string(), "pub fn refund() {}".to_string()),
        ]);
        let g = scan_with_limits(&git, "demo", &NullStore, ScanLimits::default()).unwrap();

        // the healthy file is still in the graph
        assert_eq!(symbol_names(&g), vec!["crate::pay::refund"]);
        // and the refused one is named, not silently absent
        assert_eq!(g.skipped.len(), 1, "{:?}", g.skipped);
        assert_eq!(g.skipped[0].path, "src/deep.rs");
        assert!(
            g.skipped[0].reason.contains("nested"),
            "reason should say why: {}",
            g.skipped[0].reason
        );
    }

    #[test]
    fn an_oversized_file_is_refused_without_ever_being_read() {
        // `ls-tree -l` gives the size up front, so the guard runs before the bytes
        // reach memory — refusing a 500 MiB bundle *after* reading it would be no
        // guard at all.
        let big = format!("// {}\npub fn f() {{}}", "x".repeat(200_000));
        let git = repo_owned(vec![
            ("src/bundle.rs".to_string(), big),
            ("src/pay.rs".to_string(), "pub fn refund() {}".to_string()),
        ]);
        let limits = ScanLimits {
            file: Limits {
                max_file_bytes: 4096,
                ..Limits::default()
            },
            ..ScanLimits::default()
        };
        let g = scan_with_limits(&git, "demo", &NullStore, limits).unwrap();

        assert_eq!(symbol_names(&g), vec!["crate::pay::refund"]);
        assert_eq!(g.skipped.len(), 1);
        assert_eq!(g.skipped[0].path, "src/bundle.rs");
        assert!(!was_read(&git, "src/bundle.rs"), "it must never be read");
        assert!(was_read(&git, "src/pay.rs"));
    }

    #[test]
    fn the_tree_is_read_in_size_bounded_rounds() {
        // The whole source tree used to arrive in one `cat-file --batch` buffer,
        // and then a second copy of it in a map. With a budget, peak memory tracks
        // one round instead of the repository.
        let files: Vec<(String, String)> = (0..8)
            .map(|i| {
                (
                    format!("src/f{i}.rs"),
                    format!("pub fn f{i}() {{ let _ = {}; }}", "0".repeat(900)),
                )
            })
            .collect();
        let git = repo_owned(files);
        let limits = ScanLimits {
            batch_bytes: 2048,
            ..ScanLimits::default()
        };
        let g = scan_with_limits(&git, "demo", &NullStore, limits).unwrap();

        assert_eq!(symbol_names(&g).len(), 8, "every file still scanned");
        let batches = git.batch_sizes.lock().unwrap().clone();
        assert!(
            batches.len() > 1,
            "8 files of ~950 bytes under a 2 KiB budget must take several rounds, got {batches:?}"
        );
        assert!(
            batches.iter().all(|n| *n <= 3),
            "no round may exceed the budget: {batches:?}"
        );
    }

    #[test]
    fn coverage_names_what_each_scanned_language_detects() {
        let git = repo(&[("src/pay.rs", "pub fn refund() {}")]);
        let g = scan_default_branch(&git, "demo").unwrap();
        let rust = g
            .coverage
            .iter()
            .find(|c| c.lang == "rust")
            .expect("rust coverage is reported");
        assert!(rust.detects.contains(&"http_calls".to_string()));
        assert!(rust.libraries.contains(&"reqwest".to_string()));
    }

    #[test]
    fn namespaced_symbols_is_answered_about_this_repo_not_about_rust() {
        // The claim the coverage block makes has to be the behaviour the linker
        // then has. Rust names are crate-rooted *only* where a `Cargo.toml` was
        // found; a repo without one keeps `crate::`, so no symbol falls under a
        // published namespace and no cross-repo collision will be reported for it.
        // Announcing "namespace-rooted" there would be the coverage block telling
        // the exact lie it exists to prevent.
        let namespaced = |g: &RepoGraph| {
            g.coverage
                .iter()
                .find(|c| c.lang == "rust")
                .map(|c| c.namespaced_symbols)
                .expect("rust coverage is reported")
        };

        let with_manifest = repo(&[
            ("Cargo.toml", "[package]\nname = \"alpha\""),
            ("src/pay.rs", "pub fn refund() {}"),
        ]);
        let g = scan_default_branch(&with_manifest, "demo").unwrap();
        assert!(namespaced(&g), "alpha::pay::refund is rooted in `alpha`");
        assert!(riftr_scan_link_agrees(&g));

        let without = repo(&[("src/pay.rs", "pub fn refund() {}")]);
        let g = scan_default_branch(&without, "demo").unwrap();
        assert!(
            !namespaced(&g),
            "no manifest, so `crate::pay::refund` is rooted in nothing"
        );
        assert!(!riftr_scan_link_agrees(&g));
    }

    /// Whether any public symbol of the graph passes the very test the linker
    /// applies before letting a symbol take part in a collision.
    fn riftr_scan_link_agrees(g: &RepoGraph) -> bool {
        g.nodes
            .iter()
            .filter(|n| {
                n.kind == NodeKind::Symbol
                    && n.visibility == Some(riftr_scan_model::Visibility::Public)
            })
            .any(|n| {
                is_namespace_rooted(
                    &n.qualified_name,
                    n.lang.as_deref().unwrap_or(""),
                    &g.module_roots,
                )
            })
    }

    #[test]
    fn a_listed_blob_whose_content_never_arrives_is_reported_not_dropped() {
        // A file git lists but will not hand back — a path whose bytes are not
        // UTF-8 and so cannot be requested verbatim, a batch truncated before this
        // record, an object that stopped being readable. It has no symbols, no
        // imports and no calls, which is indistinguishable in the graph from a
        // file that genuinely has none.
        let git = repo(&[
            ("src/pay.rs", "pub fn refund() {}"),
            ("src/lost.rs", "pub fn gone() {}"),
        ]);
        git.withhold("src/lost.rs");

        let g = scan_default_branch(&git, "demo").unwrap();
        assert_eq!(symbol_names(&g), vec!["crate::pay::refund"]);
        assert_eq!(g.skipped.len(), 1, "{:?}", g.skipped);
        assert_eq!(g.skipped[0].path, "src/lost.rs");
        assert!(
            g.skipped[0].reason.contains("could not be read"),
            "reason should say why: {}",
            g.skipped[0].reason
        );
    }

    #[test]
    fn facts_cached_by_an_earlier_extractor_are_a_miss_not_a_hit() {
        // `FileFacts` did not change shape when Rust gained HTTP detection, so an
        // entry written by the previous build deserializes perfectly and would be
        // reused — leaving `calls_http 0` next to a coverage block promising
        // reqwest detection. The cache key carries the extractor version so such
        // an entry can never be read back as this build's work.
        let source = "pub fn charge() { let _ = reqwest::get(\"https://pay/charge\"); }";
        let git = repo(&[("src/client.rs", source)]);
        let store = MemStore::default();

        // What the previous extractor would have written: the same symbols, and
        // no http_calls, because it never looked.
        let blobs = git.list_blobs("main").unwrap();
        let blob = blobs
            .iter()
            .find(|b| b.path == "src/client.rs")
            .expect("listed");
        let stale = FileFacts {
            path: "src/client.rs".to_string(),
            lang: "rust".to_string(),
            symbols: vec![riftr_scan_extract::SymbolDef {
                name: "charge".to_string(),
                qualified_name: "crate::client::charge".to_string(),
                kind: riftr_scan_model::SymbolKind::Fn,
                visibility: riftr_scan_model::Visibility::Public,
                span: riftr_scan_model::Span {
                    start_line: 1,
                    end_line: 1,
                },
            }],
            ..Default::default()
        };
        store.put(
            &riftr_scan_store::fact_key_for("1", &blob.path, &blob.oid),
            &stale,
        );

        let g = scan_with_store(&git, "demo", &store).unwrap();
        assert!(
            g.edges.iter().any(|e| e.rel == EdgeRel::CallsHttp),
            "the file was re-extracted, so the reqwest call is in the graph"
        );
    }

    /// The `(route, handler)` qualified names every `Handles` edge joins.
    fn handled_routes(g: &RepoGraph) -> Vec<(String, String)> {
        let named = |id: &NodeId| {
            g.nodes
                .iter()
                .find(|n| &n.id == id)
                .map(|n| n.qualified_name.clone())
                .unwrap_or_default()
        };
        let mut out: Vec<(String, String)> = g
            .edges
            .iter()
            .filter(|e| e.rel == EdgeRel::Handles)
            .map(|e| (named(&e.to), named(&e.from)))
            .collect();
        out.sort();
        out
    }

    #[test]
    fn a_route_is_joined_to_the_function_that_handles_it() {
        // `RouteDef::handler` was computed with care by Rust and NestJS, left
        // `None` by Go and Python, and read by nobody: the `Serves` edge starts
        // at the *file*, so the graph looked as though it joined a route to its
        // handling function while it did not. The field only grew the cache.
        let git = repo(&[(
            "src/api.rs",
            "use axum::{Router, routing::post};\n\
             pub fn router() -> Router {\n\
                 Router::new().route(\"/v1/charges\", post(create_charge))\n\
             }\n\
             pub async fn create_charge() {}\n",
        )]);
        let g = scan_default_branch(&git, "demo").unwrap();
        assert_eq!(
            handled_routes(&g),
            vec![(
                "POST /v1/charges".to_string(),
                "crate::api::create_charge".to_string()
            )],
            "an inbound request can now be chained to the code that answers it"
        );
    }

    #[cfg(feature = "go")]
    #[test]
    fn go_routes_name_their_handler_too() {
        // Go set `handler: None` unconditionally, so this edge did not exist for
        // it at all — the inconsistency between languages was half the finding.
        let git = repo(&[(
            "internal/api/routes.go",
            "package api\n\
             func Register(r *chi.Mux) {\n\
                 r.Get(\"/v1/charges\", listCharges)\n\
                 r.Handle(\"POST\", \"/v1/charges\", createCharge)\n\
                 r.Get(\"/v1/health\", func(w http.ResponseWriter, q *http.Request) {})\n\
             }\n\
             func listCharges() {}\n\
             func createCharge() {}\n",
        )]);
        let g = scan_default_branch(&git, "demo").unwrap();
        assert_eq!(
            handled_routes(&g),
            vec![
                (
                    "GET /v1/charges".to_string(),
                    "internal/api.listCharges".to_string()
                ),
                (
                    "POST /v1/charges".to_string(),
                    "internal/api.createCharge".to_string()
                ),
            ],
            "and an inline closure, having no name, yields no edge rather than a guess"
        );
    }

    #[cfg(feature = "python")]
    #[test]
    fn python_routes_name_the_function_they_decorate() {
        let git = repo(&[(
            "svc/api.py",
            "@app.get(\"/v1/charges\")\n\
             def list_charges():\n\
             \x20   pass\n",
        )]);
        let g = scan_default_branch(&git, "demo").unwrap();
        assert_eq!(
            handled_routes(&g),
            vec![(
                "GET /v1/charges".to_string(),
                "svc/api.list_charges".to_string()
            )]
        );
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn an_express_route_names_its_handler_and_an_inline_one_does_not() {
        let git = repo(&[(
            "src/api.ts",
            "export function register(app) {\n\
                 app.get('/v1/charges', listCharges);\n\
                 app.post('/v1/charges', (req, res) => {});\n\
             }\n\
             export function listCharges() {}\n",
        )]);
        let g = scan_default_branch(&git, "demo").unwrap();
        assert_eq!(
            handled_routes(&g),
            vec![(
                "GET /v1/charges".to_string(),
                "src/api.listCharges".to_string()
            )],
            "the anonymous POST handler has no symbol to point at"
        );
    }

    #[test]
    fn a_handler_named_outside_its_file_draws_no_edge() {
        // The lookup is exact and local. A repo-wide bare-name search would
        // attach the route to a same-named function in an unrelated file, at
        // full confidence — the kind of answer this scanner would rather not
        // give at all.
        let git = repo(&[
            (
                "src/api.rs",
                "use axum::{Router, routing::post};\n\
                 use crate::handlers::create_charge;\n\
                 pub fn router() -> Router {\n\
                     Router::new().route(\"/v1/charges\", post(create_charge))\n\
                 }\n",
            ),
            ("src/handlers.rs", "pub async fn create_charge() {}"),
        ]);
        let g = scan_default_branch(&git, "demo").unwrap();
        assert!(
            handled_routes(&g).is_empty(),
            "the handler is not declared in the file that registers the route"
        );
        // The route itself is still there, served by its file.
        assert!(g.edges.iter().any(|e| e.rel == EdgeRel::Serves));
    }

    #[test]
    fn calls_the_resolver_declined_are_counted_not_merely_absent() {
        // Refusing to guess is the right behaviour — a bare-name match would
        // link every `.map()` in a repo to one homonym — but it is invisible.
        // In object-oriented code most call sites are method calls, so a small
        // `calls` count reads as a fact about the code when it is a fact about
        // the tool. The count of what was dropped is what tells them apart.
        let git = repo(&[(
            "src/pay.rs",
            "pub struct Ledger;\n\
             impl Ledger {\n\
                 pub fn charge(&self, other: &Ledger) {\n\
                     other.audit();\n\
                     other.settle();\n\
                 }\n\
                 fn audit(&self) {}\n\
             }",
        )]);
        let g = scan_default_branch(&git, "demo").unwrap();

        assert_eq!(
            g.unresolved.method_calls, 2,
            "both calls on `other` were dropped: {:?}",
            g.unresolved
        );
        assert_eq!(
            g.edges.iter().filter(|e| e.rel == EdgeRel::Calls).count(),
            0,
            "and none of them became an edge"
        );
        assert_eq!(g.unresolved.total(), 2);
    }

    #[cfg(feature = "go")]
    #[test]
    fn a_go_self_call_resolves_to_the_receivers_own_method() {
        // Go binds its receiver to a name rather than reserving a keyword, so
        // `l.audit()` was indistinguishable from a call on any other value and
        // every Go method call was abandoned. Threading the receiver's name down
        // to the call site settles the one case that needs no type analysis.
        let git = repo(&[(
            "internal/pay/pay.go",
            "package pay\n\
             type Ledger struct{}\n\
             func (l *Ledger) Charge() { l.audit() }\n\
             func (l *Ledger) audit() {}",
        )]);
        let g = scan_default_branch(&git, "demo").unwrap();
        let sym = |qn: &str| {
            g.nodes
                .iter()
                .find(|n| n.kind == NodeKind::Symbol && n.qualified_name == qn)
                .map(|n| n.id.clone())
                .expect("symbol exists")
        };
        let (charge, audit) = (
            sym("internal/pay.Ledger.Charge"),
            sym("internal/pay.Ledger.audit"),
        );
        assert!(
            g.edges
                .iter()
                .any(|e| e.rel == EdgeRel::Calls && e.from == charge && e.to == audit),
            "l.audit() resolves to Ledger.audit"
        );
        assert_eq!(g.unresolved.method_calls, 0);
    }

    #[test]
    fn a_repository_that_outruns_its_budget_is_abandoned_and_reported() {
        // A repository that keeps answering, just slowly. Every individual read
        // succeeds, so a per-invocation git timeout never fires and nothing is
        // ever wrong enough to stop — which is exactly how one repository holds
        // a rayon worker of `scan_many` for the life of the process, and how a
        // handful of them wedge an org-wide run with no message and no progress.
        let mut git = repo(&[
            ("src/a.rs", "pub fn a() {}"),
            ("src/b.rs", "pub fn b() {}"),
            ("src/c.rs", "pub fn c() {}"),
        ]);
        git.read_delay = Duration::from_millis(120);
        let limits = ScanLimits {
            // One file per round, so the budget is checked between reads.
            batch_bytes: 1,
            repo_budget: Duration::from_millis(150),
            ..ScanLimits::default()
        };

        let started = Instant::now();
        let outcome = scan_with_limits(&git, "slow-repo", &NullStore, limits);
        let waited = started.elapsed();

        match outcome {
            Err(EngineError::BudgetSpent { repo, after, .. }) => {
                assert_eq!(repo, "slow-repo");
                assert!(after >= Duration::from_millis(150), "{after:?}");
            }
            other => panic!("expected the budget to be spent, got {other:?}"),
        }
        // It gave up rather than finishing the tree: three 120 ms reads would be
        // ~360 ms, and it stopped well before the last of them.
        assert!(waited < Duration::from_millis(350), "{waited:?}");

        // An overrun is a *failure*, not a short graph: a repository half read
        // and presented as whole is the silence this crate is written against.
        // `scan_many` files it under `failures`, where a reader can see it.
        assert!(
            scan_with_limits(&git, "slow-repo", &NullStore, ScanLimits::default()).is_ok(),
            "the same repository under the default budget still scans"
        );
    }

    #[test]
    fn a_build_with_no_language_refuses_to_scan_rather_than_return_nothing() {
        // `is_supported` answers false for every path when no extractor is
        // compiled in, so the pipeline runs to completion and hands back a
        // well-formed graph with zero nodes, zero edges, nothing skipped and no
        // error. Nothing downstream can tell that apart from a repository that
        // genuinely holds no code — `scan_many` would report it as a success and
        // the process would exit 0.
        assert!(matches!(
            no_languages_is_an_error(&[]),
            Err(EngineError::NoLanguages)
        ));
        assert!(no_languages_is_an_error(&["rust"]).is_ok());

        // And this build does speak at least one language, so the guard it just
        // asserted is the only thing standing between the two states.
        assert!(!riftr_scan_extract::enabled_languages().is_empty());
        assert!(
            scan_default_branch(&repo(&[("src/pay.rs", "pub fn refund() {}")]), "demo").is_ok()
        );
    }

    #[test]
    fn a_partly_warm_cache_produces_the_same_graph_as_a_cold_one() {
        // Two files carrying the same qualified name. `crates/*/src/pay.rs` with
        // no `Cargo.toml` anywhere keeps the path-derived `crate::pay::refund`
        // for both, so both land on one content-addressed symbol node and only
        // one of them lends the node its `path` — whichever the assembler saw
        // first.
        //
        // Facts used to be assembled as "cache hits, then cache misses", which
        // is not blob order. So the answer depended on *which* of the two files
        // happened to be cached: warming `b` put b's facts first and the node
        // carried b's path; warming `a` put a's first and it carried a's. Same
        // repository, same revision, two different graphs — while `engine`'s own
        // doc promises "the resulting graph is identical either way".
        let files = &[
            ("crates/a/src/pay.rs", "pub fn refund() {}"),
            ("crates/b/src/pay.rs", "pub fn refund() {}"),
        ];
        let node_path = |g: &RepoGraph| {
            g.nodes
                .iter()
                .find(|n| n.kind == NodeKind::Symbol && n.qualified_name == "crate::pay::refund")
                .and_then(|n| n.path.clone())
                .expect("the shared symbol node exists")
        };

        // A cache warmed for exactly one of the two files, either way round.
        let warmed = |warm: &str| {
            let git = repo(files);
            let store = MemStore::default();
            let blobs = git.list_blobs("main").unwrap();
            let blob = blobs.iter().find(|b| b.path == warm).expect("listed");
            let facts = extract(
                &SourceFile {
                    path: &blob.path,
                    source: files
                        .iter()
                        .find(|(p, _)| *p == warm)
                        .map(|(_, s)| *s)
                        .expect("fixture"),
                },
                Limits::default(),
            )
            .expect("extracts");
            store.put(&fact_key(&blob.path, &blob.oid), &facts);
            scan_with_store(&git, "demo", &store).unwrap()
        };

        let cold = scan_default_branch(&repo(files), "demo").unwrap();
        let warm_a = warmed("crates/a/src/pay.rs");
        let warm_b = warmed("crates/b/src/pay.rs");

        assert_eq!(
            node_path(&warm_a),
            node_path(&warm_b),
            "which file the cache happened to hold must not decide which file \
             the symbol is reported in"
        );
        assert_eq!(node_path(&cold), node_path(&warm_a));
        assert_eq!(cold.content_hash(), warm_a.content_hash());
        assert_eq!(cold.content_hash(), warm_b.content_hash());
    }

    #[test]
    fn deterministic_across_runs() {
        let git = repo(&[("src/lib.rs", "fn a() { b(); }\nfn b() {}")]);
        let one = scan_default_branch(&git, "demo").unwrap();
        let two = scan_default_branch(&git, "demo").unwrap();
        assert_eq!(one.content_hash(), two.content_hash());
    }

    #[test]
    fn warm_cache_reads_only_changed_files() {
        let store = MemStore::default();
        let git = repo(&[
            ("src/pay.rs", "pub fn refund() {}"),
            ("src/order.rs", "pub fn checkout() {}"),
        ]);

        // Cold scan: both files are missing from the cache, so both are read.
        let cold = scan_with_store(&git, "demo", &store).unwrap();
        assert_eq!(git.take_read_count(), 2);

        // Warm scan of the same tree: every blob oid is unchanged, so nothing is
        // read from git, and the graph is byte-for-byte identical.
        let warm = scan_with_store(&git, "demo", &store).unwrap();
        assert_eq!(git.take_read_count(), 0);
        assert_eq!(cold.content_hash(), warm.content_hash());

        // Change one file: only that blob's oid moves, so only it is re-read.
        let git2 = repo(&[
            ("src/pay.rs", "pub fn refund() {}"),
            (
                "src/order.rs",
                "pub fn checkout() { charge(); }\npub fn charge() {}",
            ),
        ]);
        let changed = scan_with_store(&git2, "demo", &store).unwrap();
        assert_eq!(git2.take_read_count(), 1);
        assert_ne!(warm.content_hash(), changed.content_hash());
    }
}
