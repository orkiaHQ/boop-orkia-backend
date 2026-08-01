//! Scan many repositories in parallel into their per-repo graphs, isolating
//! failures so one broken repo never sinks the batch.
//!
//! Each repo scan is independent and already file-parallel; running the repos
//! themselves in parallel (rayon) turns an org-wide scan into one work-stealing
//! pass. A shared content-addressed [`FactStore`] is safe and beneficial across
//! repos — keys fold in the file path and blob oid, so identical vendored files
//! share a cache entry while same-path/different-content files never collide.
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use rayon::prelude::*;
use riftr_scan_engine::scan_with_store;
use riftr_scan_git::ShellGit;
use riftr_scan_model::RepoGraph;
use riftr_scan_store::FactStore;

/// The outcome of scanning a set of repositories.
pub struct OrgScan {
    /// Graphs of the repos that scanned cleanly, in input order.
    pub graphs: Vec<RepoGraph>,
    /// `(repo, error)` for the repos that failed, in input order.
    pub failures: Vec<(String, String)>,
}

/// Scan every repo in `repos` (each a path `ShellGit` can open) in parallel,
/// sharing `store`. A repo that fails to scan lands in `failures`; it does not
/// abort the others.
pub fn scan_many(repos: &[String], store: &dyn FactStore) -> OrgScan {
    let outcomes: Vec<(String, Result<RepoGraph, String>)> = repos
        .par_iter()
        .map(|repo| {
            let git = ShellGit::new(repo);
            let result = scan_with_store(&git, repo, store).map_err(|e| e.to_string());
            (repo.clone(), result)
        })
        .collect();
    partition(outcomes)
}

/// Split scan outcomes into successes and failures, preserving input order.
fn partition(outcomes: Vec<(String, Result<RepoGraph, String>)>) -> OrgScan {
    let mut graphs = Vec::new();
    let mut failures = Vec::new();
    for (repo, result) in outcomes {
        match result {
            Ok(g) => graphs.push(g),
            Err(e) => failures.push((repo, e)),
        }
    }
    OrgScan { graphs, failures }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use riftr_scan_model::GraphBuilder;

    #[test]
    fn partition_isolates_failures_and_keeps_order() {
        let ok = GraphBuilder::default().finish("ok-repo", "main", "main");
        let outcomes = vec![
            ("ok-repo".to_string(), Ok(ok)),
            ("bad-repo".to_string(), Err("no default branch".to_string())),
        ];
        let scan = partition(outcomes);
        assert_eq!(scan.graphs.len(), 1);
        assert_eq!(scan.graphs[0].repo, "ok-repo");
        assert_eq!(
            scan.failures,
            vec![("bad-repo".to_string(), "no default branch".to_string())]
        );
    }

    /// The `default = [...]` list of a crate manifest in this workspace.
    fn default_features(crate_name: &str) -> Vec<String> {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join(crate_name)
            .join("Cargo.toml");
        let text = std::fs::read_to_string(&manifest)
            .unwrap_or_else(|e| panic!("read {}: {e}", manifest.display()));
        let line = text
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with("default"))
            .unwrap_or_else(|| panic!("{crate_name} declares no `default` feature list"));
        let list = line
            .split_once('[')
            .and_then(|(_, r)| r.split_once(']'))
            .map(|(inner, _)| inner)
            .unwrap_or("");
        let mut features: Vec<String> = list
            .split(',')
            .map(|f| f.trim().trim_matches('"').to_string())
            .filter(|f| !f.is_empty())
            .collect();
        features.sort();
        features
    }

    #[test]
    fn the_library_entry_point_speaks_the_languages_the_shipped_binary_does() {
        // This crate is the library entry point (`scan_many`), and its language
        // support is a build-time choice a consumer inherits without seeing it.
        // It shipped `default = []`, which — via `riftr-scan-engine`'s own
        // `default = ["rust"]` — left a consumer with a Rust-only scanner: point
        // it at a TypeScript or Go repository and every scan succeeds, returns
        // an empty graph, reports no failure and skips nothing.
        //
        // The manifests are read rather than the compiled feature set, so this
        // still fails if someone empties the list — a `#[cfg(feature = …)]`
        // assertion would simply evaporate along with the languages, which is
        // the one case worth catching.
        assert_eq!(
            default_features("riftr-scan-orchestrate"),
            default_features("riftr-scan-cli"),
            "the library and the binary must scan the same languages"
        );
        assert!(
            !default_features("riftr-scan-orchestrate").is_empty(),
            "a scanner that speaks no language by default reports every \
             repository as empty without an error"
        );
    }
}
