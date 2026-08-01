//! A call to a third party is not a dependency on whoever serves the same path.
//!
//! A route's identity was `METHOD /normalized/path` with the host discarded, so
//! `https://api.stripe.com/v1/charges` and an internal `POST /v1/charges` minted
//! the same node and the linker reported a cross-repo network dependency between
//! two repositories that have nothing to do with each other. Generic paths make
//! it routine: `POST /login`, `GET /users/{}`, `GET /api/v1/items`.
//!
//! This goes through the real pipeline — git, extraction, engine, linker — so
//! the fixture can actually produce the bad edge rather than assume it away.

use std::path::{Path, PathBuf};
use std::process::Command;

use riftr_scan_link::{DepKind, link};
use riftr_scan_orchestrate::scan_many;
use riftr_scan_store::NullStore;

/// A repository directory whose *last path component is the repository's name*.
/// That matters here: a repo is identified to the scanner by its path, and the
/// host-to-repository comparison reads the last component of it.
struct TempDir {
    root: PathBuf,
    repo: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> TempDir {
        let root = std::env::temp_dir().join(format!(
            "riftr-scan-host-{}-{name}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let repo = root.join(name);
        std::fs::create_dir_all(&repo).expect("create dir");
        TempDir { root, repo }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A one-commit repository. The git identity is passed on the command line: a
/// test that leans on the machine's configured `user.email` passes for whoever
/// set one and fails in CI.
fn repo(name: &str, files: &[(&str, &str)]) -> TempDir {
    let dir = TempDir::new(name);
    for (path, source) in files {
        let full = dir.repo.join(path);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(&full, source).expect("write source");
    }
    git(&dir.repo, &["init", "-q", "-b", "main"]);
    git(&dir.repo, &["add", "-A"]);
    git(&dir.repo, &["commit", "-qm", "init"]);
    dir
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(["-c", "user.email=scan@riftr.test", "-c", "user.name=riftr"])
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The `(from, to)` pairs of every network dependency between these repos.
fn network_pairs(repos: &[&TempDir]) -> Vec<(String, String)> {
    let paths: Vec<String> = repos
        .iter()
        .map(|r| r.repo.to_string_lossy().into_owned())
        .collect();
    let scan = scan_many(&paths, &NullStore);
    assert!(scan.failures.is_empty(), "{:?}", scan.failures);
    let name = |repo: &str| {
        repo.trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or(repo)
            .to_string()
    };
    let org = link(&scan.graphs);
    let mut pairs: Vec<(String, String)> = org
        .deps
        .iter()
        .filter(|d| d.kind == DepKind::Network)
        .map(|d| (name(&d.from), name(&d.to)))
        .collect();
    pairs.sort();
    pairs
}

/// A Rust service serving `POST /v1/charges` — the path a third-party API also
/// happens to serve.
const BILLING_SERVER: (&str, &str) = (
    "src/api.rs",
    "use axum::{Router, routing::post};\n\
     pub fn router() -> Router {\n\
         Router::new().route(\"/v1/charges\", post(create_charge))\n\
     }\n\
     pub async fn create_charge() {}\n",
);

#[test]
fn a_call_to_a_third_party_host_is_not_a_dependency_on_a_repo_serving_that_path() {
    let billing = repo("billing", &[BILLING_SERVER]);
    let shop = repo(
        "shop",
        &[(
            "src/pay.rs",
            "pub async fn charge() {\n\
                 let _ = reqwest::Client::new()\n\
                     .post(\"https://api.stripe.com/v1/charges\")\n\
                     .send()\n\
                     .await;\n\
             }\n",
        )],
    );

    assert_eq!(
        network_pairs(&[&billing, &shop]),
        Vec::<(String, String)>::new(),
        "`shop` calls Stripe; that `billing` also serves /v1/charges is a \
         coincidence of paths, not a dependency between the two repositories"
    );
}

#[test]
fn a_call_with_no_spelled_host_still_matches_the_repo_that_serves_the_path() {
    // The common case, and the one the route matching exists for: services
    // configure their peers, so the base URL lives in a variable and the source
    // spells only the path. Nothing here regresses.
    let billing = repo("billing", &[BILLING_SERVER]);
    let shop = repo(
        "shop",
        &[(
            "src/pay.rs",
            "pub async fn charge(base: &str) {\n\
                 let _ = reqwest::Client::new()\n\
                     .post(format!(\"{base}/v1/charges\"))\n\
                     .send()\n\
                     .await;\n\
             }\n",
        )],
    );

    assert_eq!(
        network_pairs(&[&billing, &shop]),
        vec![("shop".to_string(), "billing".to_string())],
        "an unspelled base is what route matching is for"
    );
}

#[test]
fn a_host_that_names_the_serving_repository_still_matches() {
    // `http://billing/v1/charges` — a bare service name, the shape an address
    // takes inside a cluster or a compose file. The host is satisfied rather
    // than ignored: it is equal to the repository's own name.
    let billing = repo("billing", &[BILLING_SERVER]);
    let shop = repo(
        "shop",
        &[(
            "src/pay.rs",
            "pub async fn charge() {\n\
                 let _ = reqwest::Client::new()\n\
                     .post(\"http://billing/v1/charges\")\n\
                     .send()\n\
                     .await;\n\
             }\n",
        )],
    );

    assert_eq!(
        network_pairs(&[&billing, &shop]),
        vec![("shop".to_string(), "billing".to_string())]
    );
}
