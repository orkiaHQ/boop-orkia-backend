//! `riftr-scan <repo-path> [--json] [--cache <dir>]` — scan a repository's
//! default branch and print its producer/consumer dependency graph (summary, or
//! full JSON). `--cache` points at a directory of per-file facts so re-scans read
//! and parse only the files whose content changed.
//!
//! `riftr-scan link <repo-path>... [--json]` scans several repos and prints the
//! cross-repo dependency graph between them (which repo imports which).

use std::collections::HashMap;

use anyhow::{Context, Result, bail};
use riftr_scan_link::{DepKind, OrgGraph, RepoFailure, link};
use riftr_scan_model::{EdgeRel, LangCoverage, NodeKind, RepoGraph, UnresolvedCalls};
use riftr_scan_orchestrate::{OrgScan, scan_many};
use riftr_scan_store::{FactStore, FsFactStore, NullStore};

const USAGE: &str = "usage: riftr-scan <repo-path> [--json] [--cache <dir>]\n       \
                     riftr-scan link <repo-path>... [--json] [--cache <dir>]";

fn main() -> Result<()> {
    let mut positionals: Vec<String> = Vec::new();
    let mut json = false;
    let mut cache: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--cache" => {
                cache = Some(args.next().context("--cache needs a directory argument")?);
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            other => positionals.push(other.to_string()),
        }
    }

    let store: Box<dyn FactStore> = match &cache {
        Some(dir) => Box::new(FsFactStore::new(dir)),
        None => Box::new(NullStore),
    };

    match positionals.split_first() {
        Some((cmd, repos)) if cmd == "link" => {
            if repos.is_empty() {
                bail!("{USAGE}");
            }
            run_link(repos, store.as_ref(), json)
        }
        Some((path, [])) => run_single(path, store.as_ref(), json),
        _ => bail!("{USAGE}"),
    }
}

/// Scan one repo and print its intra-repo graph.
fn run_single(path: &str, store: &dyn FactStore, json: bool) -> Result<()> {
    let scan = scan_many(std::slice::from_ref(&path.to_string()), store);
    if let Some((repo, err)) = scan.failures.first() {
        bail!("scanning repository at {repo}: {err}");
    }
    let graph = scan
        .graphs
        .into_iter()
        .next()
        .context("no graph produced")?;
    if json {
        println!("{}", serde_json::to_string_pretty(&graph)?);
    } else {
        print_summary(&graph);
    }
    Ok(())
}

/// Scan every repo in parallel, then link them into a cross-repo dependency graph.
///
/// A repo that failed to scan contributes no nodes, no dependencies and no
/// collisions — exactly what a repo with none of those contributes. That
/// difference has to survive into **both** output modes: JSON carries a
/// `failures` list, and either way the command exits non-zero, so a pipeline that
/// only checks the status code cannot mistake a partial graph for a complete one.
fn run_link(paths: &[String], store: &dyn FactStore, json: bool) -> Result<()> {
    let scan = scan_many(paths, store);
    let mut org = link(&scan.graphs);
    org.failures = scan
        .failures
        .iter()
        .map(|(repo, error)| RepoFailure {
            repo: repo.clone(),
            error: error.clone(),
        })
        .collect();
    if json {
        println!("{}", serde_json::to_string_pretty(&org)?);
    } else {
        print_scan_summary(&scan);
        print_org(&org);
    }
    if !scan.failures.is_empty() {
        bail!(
            "{} of {} repositories failed to scan; the graph above covers only the rest",
            scan.failures.len(),
            paths.len()
        );
    }
    Ok(())
}

/// Per-repo scan results: what scanned, how big, and what failed.
fn print_scan_summary(scan: &OrgScan) {
    println!(
        "scanned {} repos ({} failed)",
        scan.graphs.len(),
        scan.failures.len()
    );
    for g in &scan.graphs {
        let skipped = match g.skipped.len() {
            0 => String::new(),
            n => format!("  {n} files skipped"),
        };
        println!(
            "  {:<24} {:>5} nodes  {:>5} edges{skipped}",
            short(&g.repo),
            g.nodes.len(),
            g.edges.len()
        );
    }
    for (repo, err) in &scan.failures {
        println!("  ! {}: {err}", short(repo));
    }
    println!();
}

/// The last path component of a repo identifier, for compact display.
fn short(repo: &str) -> &str {
    repo.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(repo)
}

fn print_org(org: &OrgGraph) {
    println!("cross-repo deps: {}", org.deps.len());
    if org.deps.is_empty() {
        println!("(no cross-repo dependencies found)");
    }
    for dep in &org.deps {
        let (tag, unit) = match dep.kind {
            DepKind::Code => ("code", "imports"),
            DepKind::Network => ("http", "calls"),
        };
        println!(
            "  {} → {}  [{tag}] ({} {unit})",
            short(&dep.from),
            short(&dep.to),
            dep.weight
        );
        for via in &dep.via {
            println!("      {via}");
        }
    }

    if !org.namespace_collisions.is_empty() {
        println!("\nnamespace collisions: {}", org.namespace_collisions.len());
        for c in &org.namespace_collisions {
            let owners = c
                .owners
                .iter()
                .map(|o| short(o))
                .collect::<Vec<_>>()
                .join(", ");
            println!("  {} [{}] published by: {}", c.prefix, c.family, owners);
        }
    }

    if !org.route_collisions.is_empty() {
        println!("\nroute collisions: {}", org.route_collisions.len());
        for c in &org.route_collisions {
            let servers = c
                .servers
                .iter()
                .map(|s| short(s))
                .collect::<Vec<_>>()
                .join(", ");
            println!("  {} served by: {}", c.route, servers);
        }
    }

    if !org.symbol_collisions.is_empty() {
        println!("\nsymbol collisions: {}", org.symbol_collisions.len());
        for c in org.symbol_collisions.iter().take(SYMBOL_COLLISION_LIMIT) {
            let owners = c
                .owners
                .iter()
                .map(|o| short(o))
                .collect::<Vec<_>>()
                .join(", ");
            println!("  {} [{}] defined by: {}", c.symbol, c.kind, owners);
        }
        let hidden = org
            .symbol_collisions
            .len()
            .saturating_sub(SYMBOL_COLLISION_LIMIT);
        if hidden > 0 {
            println!("  … and {hidden} more (see --json)");
        }
    }

    if !org.skipped.is_empty() {
        println!("\nfiles skipped: {}", org.skipped.len());
        for s in org.skipped.iter().take(SKIPPED_FILE_LIMIT) {
            println!("  {}: {} — {}", short(&s.repo), s.path, s.reason);
        }
        let hidden = org.skipped.len().saturating_sub(SKIPPED_FILE_LIMIT);
        if hidden > 0 {
            println!("  … and {hidden} more (see --json)");
        }
    }

    if !org.failures.is_empty() {
        println!("\nrepositories not scanned: {}", org.failures.len());
        for f in &org.failures {
            println!("  {}: {}", short(&f.repo), f.error);
        }
    }

    print_coverage(&org.coverage);
}

/// What the scanner detects, per language.
///
/// Every category is counted, so one no extractor implements prints the same `0`
/// a repository with none of them prints. Stating the gap next to the counts is
/// what keeps a `calls_http 0` from reading as "this service calls nobody" when
/// it means "nothing looked".
fn print_coverage(coverage: &[LangCoverage]) {
    if coverage.is_empty() {
        return;
    }
    println!("\ndetection coverage:");
    for c in coverage {
        let identity = if c.namespaced_symbols {
            "namespace-rooted"
        } else {
            "path-derived (no symbol collisions reported)"
        };
        println!("  {:<12} detects: {}", c.lang, c.detects.join(", "));
        if !c.missing.is_empty() {
            println!("  {:<12} NOT detected: {}", "", c.missing.join(", "));
        }
        println!("  {:<12} via: {}", "", c.libraries.join(", "));
        println!("  {:<12} symbol identity: {identity}", "");
    }
}

/// Call sites the resolver saw and declined to turn into an edge.
///
/// The `calls` count above cannot be read on its own. The resolver refuses to
/// guess — a method call on a receiver whose type it cannot know produces
/// nothing rather than linking every `.map()` in the repository to one homonym
/// — and in object-oriented TypeScript, Python or Go that is most call sites.
/// Without this line, `calls 12` on a 50 000-line repository reads as a fact
/// about the code when it is a fact about the tool.
fn print_unresolved(u: &UnresolvedCalls) {
    if u.total() == 0 {
        return;
    }
    println!("\ncalls seen but not resolved: {}", u.total());
    for (count, why) in [
        (u.method_calls, "method calls on a receiver of unknown type"),
        (
            u.external_or_ambiguous,
            "callee imported from outside this repo, or ambiguously within it",
        ),
        (u.ambiguous_name, "name defined more than once here"),
        (
            u.unknown_caller,
            "call site outside any symbol this build extracts",
        ),
    ] {
        if count > 0 {
            println!("  {count:>6}  {why}");
        }
    }
}

/// Cap on skipped files printed; the full list is in JSON.
const SKIPPED_FILE_LIMIT: usize = 20;

/// Cap on symbol collisions printed; forks can share hundreds. Full list in JSON.
const SYMBOL_COLLISION_LIMIT: usize = 20;

fn print_summary(g: &RepoGraph) {
    let mut node_counts: HashMap<&str, usize> = HashMap::new();
    for n in &g.nodes {
        *node_counts.entry(n.kind.tag()).or_default() += 1;
    }
    let mut edge_counts: HashMap<&str, usize> = HashMap::new();
    for e in &g.edges {
        *edge_counts.entry(e.rel.tag()).or_default() += 1;
    }

    println!("repo:    {}", g.repo);
    println!("branch:  {}", g.default_branch);
    println!("hash:    {}", g.content_hash());
    println!(
        "nodes:   {} ({})",
        g.nodes.len(),
        counts_line(&node_counts, &["file", "symbol", "module", "route"])
    );
    println!(
        "edges:   {} ({})",
        g.edges.len(),
        counts_line(
            &edge_counts,
            &[
                "defines",
                "calls",
                "imports",
                "serves",
                "handles",
                "calls_http",
            ]
        )
    );

    print_unresolved(&g.unresolved);

    if !g.skipped.is_empty() {
        println!("\nfiles skipped: {}", g.skipped.len());
        for s in g.skipped.iter().take(SKIPPED_FILE_LIMIT) {
            println!("  {} — {}", s.path, s.reason);
        }
        let hidden = g.skipped.len().saturating_sub(SKIPPED_FILE_LIMIT);
        if hidden > 0 {
            println!("  … and {hidden} more (see --json)");
        }
    }

    print_coverage(&g.coverage);

    // Top producers: symbols with the highest incoming Calls fan-in.
    let mut fan_in: HashMap<&riftr_scan_model::NodeId, usize> = HashMap::new();
    for e in &g.edges {
        if e.rel == EdgeRel::Calls {
            *fan_in.entry(&e.to).or_default() += 1;
        }
    }
    let mut top: Vec<(&str, usize)> = g
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Symbol)
        .filter_map(|n| fan_in.get(&n.id).map(|c| (n.qualified_name.as_str(), *c)))
        .collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    if !top.is_empty() {
        println!("\ntop producers (by callers):");
        for (name, callers) in top.iter().take(10) {
            println!("  {callers:>3}  {name}");
        }
    }
}

fn counts_line(counts: &HashMap<&str, usize>, order: &[&str]) -> String {
    order
        .iter()
        .map(|k| format!("{k} {}", counts.get(k).copied().unwrap_or(0)))
        .collect::<Vec<_>>()
        .join(", ")
}
