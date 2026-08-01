//! End-to-end `scan → Calls edge` tests, one per language whose import paths do
//! not coincide with the index's path-derived qualified names: Go, absolute
//! Python imports, aliased TypeScript. These assert the *edge*, not the
//! extractor's `call.module` string — asserting the string is exactly what let
//! the call graph be structurally empty for these languages while every
//! per-language unit test stayed green.
//!
//! The negative tests are the other half: an import that leaves the repo, or a
//! specifier that names two files, must yield no edge at all. Widening the
//! bare-name fallback to cover the gap would pass the positive tests and fail
//! these — replacing silence with fabricated edges.

use std::collections::HashMap;

use riftr_scan_engine::scan_default_branch;
use riftr_scan_git::{Blob, GitError, GitRepo};
use riftr_scan_model::{Confidence, EdgeRel, NodeId, NodeKind, RepoGraph};

/// An in-memory repository: a fixed default branch over a path→source map.
struct FakeGit {
    files: HashMap<String, String>,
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
                oid: format!("oid-{p}"),
                size: s.len() as u64,
            })
            .collect())
    }
    fn files_at(&self, _rev: &str, paths: &[String]) -> Result<HashMap<String, String>, GitError> {
        Ok(paths
            .iter()
            .filter_map(|p| self.files.get(p).map(|s| (p.clone(), s.clone())))
            .collect())
    }
}

fn scan(files: &[(&str, &str)]) -> RepoGraph {
    let git = FakeGit {
        files: files
            .iter()
            .map(|(p, s)| (p.to_string(), s.to_string()))
            .collect(),
    };
    match scan_default_branch(&git, "demo") {
        Ok(g) => g,
        Err(e) => panic!("scan failed: {e}"),
    }
}

/// The id of the single symbol node with this qualified name.
fn symbol(graph: &RepoGraph, qualified: &str) -> NodeId {
    let mut hits = graph
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Symbol && n.qualified_name == qualified);
    let Some(node) = hits.next() else {
        let defined: Vec<&str> = graph
            .nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Symbol)
            .map(|n| n.qualified_name.as_str())
            .collect();
        panic!("no symbol `{qualified}`; the scan defined {defined:?}");
    };
    node.id.clone()
}

/// The confidence of the `Calls` edge between two symbols, if there is one.
fn call_edge(graph: &RepoGraph, from: &NodeId, to: &NodeId) -> Option<Confidence> {
    graph
        .edges
        .iter()
        .find(|e| e.rel == EdgeRel::Calls && e.from == *from && e.to == *to)
        .map(|e| e.confidence)
}

fn calls_from(graph: &RepoGraph, from: &NodeId) -> usize {
    graph
        .edges
        .iter()
        .filter(|e| e.rel == EdgeRel::Calls && e.from == *from)
        .count()
}

/// Calls claiming a pinned import path, as opposed to a bare-name guess.
fn resolved_calls_from(graph: &RepoGraph, from: &NodeId) -> usize {
    graph
        .edges
        .iter()
        .filter(|e| {
            e.rel == EdgeRel::Calls && e.from == *from && e.confidence == Confidence::Resolved
        })
        .count()
}

/// The id of the file node at this path.
fn file(graph: &RepoGraph, path: &str) -> NodeId {
    match graph
        .nodes
        .iter()
        .find(|n| n.kind == NodeKind::File && n.path.as_deref() == Some(path))
    {
        Some(node) => node.id.clone(),
        None => panic!("no file node `{path}`"),
    }
}

#[cfg(feature = "go")]
#[test]
fn go_cross_package_call_resolves_through_the_module_path() {
    // `github.com/x/repo/internal/pay` (import namespace) has to be reconciled
    // with `internal/pay` (the path namespace the index is keyed by).
    let g = scan(&[
        ("go.mod", "module github.com/x/repo\n\ngo 1.22\n"),
        ("internal/pay/pay.go", "package pay\n\nfunc Refund() {}\n"),
        (
            "internal/api/api.go",
            "package api\n\n\
             import \"github.com/x/repo/internal/pay\"\n\n\
             func Handle() { pay.Refund() }\n",
        ),
    ]);
    let handle = symbol(&g, "internal/api.Handle");
    let refund = symbol(&g, "internal/pay.Refund");
    assert_eq!(
        call_edge(&g, &handle, &refund),
        Some(Confidence::Resolved),
        "Handle --Calls--> Refund, pinned by the import path"
    );
}

#[cfg(feature = "go")]
#[test]
fn go_aliased_import_resolves_too() {
    let g = scan(&[
        ("go.mod", "module github.com/x/repo\n"),
        ("internal/pay/pay.go", "package pay\n\nfunc Refund() {}\n"),
        (
            "cmd/api/main.go",
            "package main\n\n\
             import p \"github.com/x/repo/internal/pay\"\n\n\
             func Handle() { p.Refund() }\n",
        ),
    ]);
    let handle = symbol(&g, "cmd/api.Handle");
    let refund = symbol(&g, "internal/pay.Refund");
    assert_eq!(call_edge(&g, &handle, &refund), Some(Confidence::Resolved));
}

#[cfg(feature = "go")]
#[test]
fn go_call_into_the_standard_library_never_captures_a_local_homonym() {
    // `fmt` is not under this repo's module path, so `fmt.Println` is external —
    // and must not be retargeted at the repo's own `Println`.
    let g = scan(&[
        ("go.mod", "module github.com/x/repo\n"),
        ("internal/log/log.go", "package log\n\nfunc Println() {}\n"),
        (
            "internal/api/api.go",
            "package api\n\n\
             import \"fmt\"\n\n\
             func Handle() { fmt.Println() }\n",
        ),
    ]);
    let handle = symbol(&g, "internal/api.Handle");
    assert_eq!(
        calls_from(&g, &handle),
        0,
        "an external callee must produce no Calls edge"
    );
}

#[cfg(feature = "go")]
#[test]
fn go_call_to_a_symbol_the_imported_package_does_not_define_stays_unlinked() {
    // The package resolves inside the repo but does not define `Charge`; another
    // package does. Linking to it would be a fabricated edge.
    let g = scan(&[
        ("go.mod", "module github.com/x/repo\n"),
        ("internal/pay/pay.go", "package pay\n\nfunc Refund() {}\n"),
        (
            "internal/billing/billing.go",
            "package billing\n\nfunc Charge() {}\n",
        ),
        (
            "internal/api/api.go",
            "package api\n\n\
             import \"github.com/x/repo/internal/pay\"\n\n\
             func Handle() { pay.Charge() }\n",
        ),
    ]);
    let handle = symbol(&g, "internal/api.Handle");
    assert_eq!(calls_from(&g, &handle), 0);
}

#[cfg(feature = "python")]
#[test]
fn python_absolute_import_call_resolves_to_the_package_file() {
    // `from svc.core import compute` names `svc/core`; the file is `src/svc/core.py`.
    let g = scan(&[
        ("src/svc/__init__.py", ""),
        ("src/svc/core.py", "def compute():\n    return 1\n"),
        (
            "src/svc/api.py",
            "from svc.core import compute\n\n\
             def handle():\n    return compute()\n",
        ),
    ]);
    let handle = symbol(&g, "src/svc/api.handle");
    let compute = symbol(&g, "src/svc/core.compute");
    assert_eq!(call_edge(&g, &handle, &compute), Some(Confidence::Resolved));
}

#[cfg(feature = "python")]
#[test]
fn python_import_of_a_third_party_package_stays_unlinked() {
    // `requests.get` is external even though the repo defines its own `get`.
    let g = scan(&[
        ("src/svc/__init__.py", ""),
        ("src/svc/store.py", "def get():\n    return 1\n"),
        (
            "src/svc/api.py",
            "import requests\n\n\
             def handle():\n    return requests.get()\n",
        ),
    ]);
    let handle = symbol(&g, "src/svc/api.handle");
    assert_eq!(calls_from(&g, &handle), 0);
}

#[cfg(feature = "python")]
#[test]
fn python_third_party_import_does_not_capture_the_repo_file_that_shadows_it() {
    // The repo holds `src/api/requests.py` defining `get` — the exact shape that
    // makes a suffix match land on the wrong file. `import requests` names PyPI's
    // package: `api` is what this repo publishes, `requests` is not.
    let g = scan(&[
        ("src/api/__init__.py", ""),
        ("src/api/requests.py", "def get():\n    return 1\n"),
        (
            "src/api/svc.py",
            "import requests\n\n\
             def handle():\n    return requests.get()\n",
        ),
    ]);
    let handle = symbol(&g, "src/api/svc.handle");
    symbol(&g, "src/api/requests.get"); // the shadowing definition really is indexed
    assert_eq!(
        calls_from(&g, &handle),
        0,
        "a third-party import must not link to the repo file that shadows its name"
    );
}

#[cfg(feature = "python")]
#[test]
fn python_stdlib_import_does_not_capture_the_repo_file_that_shadows_it() {
    // Same shape against the standard library, and through `from X import y`
    // rather than `import X`.
    let g = scan(&[
        ("src/lib/__init__.py", ""),
        ("src/lib/logging.py", "def getLogger():\n    return 1\n"),
        (
            "src/lib/svc.py",
            "from logging import getLogger\n\n\
             def handle():\n    return getLogger()\n",
        ),
    ]);
    let handle = symbol(&g, "src/lib/svc.handle");
    symbol(&g, "src/lib/logging.getLogger");
    assert_eq!(calls_from(&g, &handle), 0);
}

#[cfg(feature = "typescript")]
#[test]
fn typescript_scoped_package_does_not_capture_the_repo_file_that_shadows_it() {
    // `@testing-library/react` tails to `react`, which suffix-matches the repo's
    // own `src/shims/react.ts`. A scoped specifier is indistinguishable from an
    // npm package without a tsconfig, so it yields no call edge either way.
    let g = scan(&[
        ("src/shims/react.ts", "export function render() {}\n"),
        (
            "src/boot.ts",
            "import { render } from '@testing-library/react';\n\
             export function boot() { render(); }\n",
        ),
    ]);
    let boot = symbol(&g, "src/boot.boot");
    symbol(&g, "src/shims/react.render");
    assert_eq!(calls_from(&g, &boot), 0);
}

#[cfg(feature = "typescript")]
#[test]
fn typescript_alias_import_call_resolves_to_the_aliased_file_as_a_guess() {
    // `@/pay` can only mean this repo, but its base lives in a tsconfig `paths`
    // entry the scan does not read, so the file is found by unique suffix. The
    // edge is real and worth drawing — as `Inferred`, not as a pinned path.
    let g = scan(&[
        ("src/pay.ts", "export function processRefund() {}\n"),
        (
            "src/api.ts",
            "import { processRefund } from '@/pay';\n\
             export function handle() { processRefund(); }\n",
        ),
    ]);
    let handle = symbol(&g, "src/api.handle");
    let refund = symbol(&g, "src/pay.processRefund");
    assert_eq!(call_edge(&g, &handle, &refund), Some(Confidence::Inferred));
}

#[cfg(feature = "typescript")]
#[test]
fn typescript_renamed_import_still_resolves() {
    // The call site says `pr`, the module path still carries `processRefund`.
    // Recovering the specifier by subtracting the *local* name would fail here.
    let g = scan(&[
        ("src/pay.ts", "export function processRefund() {}\n"),
        (
            "src/api.ts",
            "import { processRefund as pr } from '@/pay';\n\
             export function handle() { pr(); }\n",
        ),
    ]);
    let handle = symbol(&g, "src/api.handle");
    let refund = symbol(&g, "src/pay.processRefund");
    assert_eq!(call_edge(&g, &handle, &refund), Some(Confidence::Inferred));
}

#[cfg(feature = "python")]
#[test]
fn python_renamed_import_still_resolves() {
    let g = scan(&[
        ("src/svc/__init__.py", ""),
        ("src/svc/core.py", "def compute():\n    return 1\n"),
        (
            "src/svc/api.py",
            "from svc.core import compute as c\n\n\
             def handle():\n    return c()\n",
        ),
    ]);
    let handle = symbol(&g, "src/svc/api.handle");
    let compute = symbol(&g, "src/svc/core.compute");
    assert_eq!(call_edge(&g, &handle, &compute), Some(Confidence::Resolved));
}

#[cfg(feature = "python")]
#[test]
fn python_relative_import_above_the_scan_root_binds_nothing() {
    // `....pay` from `src/svc/api.py` walks above the tree. Saturating at the
    // root would silently retarget it at the root's own `pay.py` and pin it.
    let g = scan(&[
        ("pay.py", "def refund():\n    return 1\n"),
        ("src/svc/__init__.py", ""),
        (
            "src/svc/api.py",
            "from ....pay import refund\n\n\
             def handle():\n    return refund()\n",
        ),
    ]);
    let api = file(&g, "src/svc/api.py");
    let root_pay = file(&g, "pay.py");
    assert!(
        !g.edges
            .iter()
            .any(|e| e.rel == EdgeRel::Imports && e.from == api && e.to == root_pay),
        "an import from above the scan root must not link to the root's own module"
    );
    // The call itself is left to the ordinary unqualified path: no binding info,
    // a unique bare name, so `Inferred` — never a pinned `Resolved` edge.
    let handle = symbol(&g, "src/svc/api.handle");
    assert_eq!(resolved_calls_from(&g, &handle), 0);
}

#[cfg(feature = "go")]
#[test]
fn go_nested_module_import_resolves_inside_its_own_module() {
    // Two `go.mod`s, each with an `internal/db`. The nested module's import must
    // name the nested package, not the root's.
    let g = scan(&[
        ("go.mod", "module github.com/x/repo\n"),
        ("internal/db/db.go", "package db\n\nfunc Connect() {}\n"),
        ("services/pay/go.mod", "module github.com/x/pay\n"),
        (
            "services/pay/internal/db/db.go",
            "package db\n\nfunc Connect() {}\n",
        ),
        (
            "services/pay/api.go",
            "package pay\n\n\
             import \"github.com/x/pay/internal/db\"\n\n\
             func Handle() { db.Connect() }\n",
        ),
    ]);
    let handle = symbol(&g, "services/pay.Handle");
    let nested = symbol(&g, "services/pay/internal/db.Connect");
    let root = symbol(&g, "internal/db.Connect");
    assert_eq!(call_edge(&g, &handle, &nested), Some(Confidence::Resolved));
    assert_eq!(call_edge(&g, &handle, &root), None);
}

#[cfg(feature = "typescript")]
#[test]
fn typescript_alias_naming_two_files_resolves_to_neither() {
    // `@/dup` suffix-matches both `a/dup.ts` and `b/dup.ts`. Unique-match-only:
    // an ambiguous specifier yields no edge rather than an arbitrary one.
    let g = scan(&[
        ("src/a/dup.ts", "export function run() {}\n"),
        ("src/b/dup.ts", "export function run() {}\n"),
        (
            "src/api.ts",
            "import { run } from '@/dup';\n\
             export function handle() { run(); }\n",
        ),
    ]);
    let handle = symbol(&g, "src/api.handle");
    assert_eq!(calls_from(&g, &handle), 0);
}

#[cfg(feature = "typescript")]
#[test]
fn typescript_alias_import_does_not_capture_a_same_named_method() {
    // The aliased file exports `help` *and* defines a class method `help`. The
    // import names the module-level one; the method must not win.
    let g = scan(&[
        (
            "src/svc.ts",
            "export class Svc { help() {} }\n\
             export function help() {}\n",
        ),
        (
            "src/api.ts",
            "import { help } from '@/svc';\n\
             export function handle() { help(); }\n",
        ),
    ]);
    let handle = symbol(&g, "src/api.handle");
    let free_help = symbol(&g, "src/svc.help");
    let method_help = symbol(&g, "src/svc.Svc.help");
    assert_eq!(
        call_edge(&g, &handle, &free_help),
        Some(Confidence::Inferred)
    );
    assert_eq!(call_edge(&g, &handle, &method_help), None);
}

#[test]
fn rust_use_path_still_resolves_unchanged() {
    // The one language whose import paths were already index keys: guard against
    // the reconciliation regressing it.
    let g = scan(&[
        ("src/pay.rs", "pub fn refund() {}\n"),
        (
            "src/api.rs",
            "use crate::pay::refund;\nfn handle() { refund(); }\n",
        ),
    ]);
    let handle = symbol(&g, "crate::api::handle");
    let refund = symbol(&g, "crate::pay::refund");
    assert_eq!(call_edge(&g, &handle, &refund), Some(Confidence::Resolved));
}

/// The confidence on the `Imports` edge between two files, if there is one.
fn import_edge(graph: &RepoGraph, from: &NodeId, to: &NodeId) -> Option<Confidence> {
    graph
        .edges
        .iter()
        .find(|e| e.rel == riftr_scan_model::EdgeRel::Imports && &e.from == from && &e.to == to)
        .map(|e| e.confidence)
}

#[cfg(feature = "python")]
#[test]
fn an_import_edge_found_by_coincidence_is_inferred_not_resolved() {
    // Same repo as `python_third_party_import_does_not_capture_the_repo_file…`:
    // it publishes `api`, holds `src/api/requests.py`, and `svc.py` writes
    // `import requests` — meaning PyPI's package. The resolver classifies that as
    // `Match::Ambiguous`: a repo file merely suffix-matches the specifier.
    //
    // The `Calls` edge is correctly absent (that is #37's hardening). The
    // file-level `Imports` edge is still drawn, which is defensible — a good guess
    // at which file is meant is useful — but it must not be labelled `Resolved`,
    // whose definition in the model is "pinned by import path". A consumer that
    // filters on `confidence == resolved` to keep only what is certain would
    // otherwise be handed exactly the guesses.
    let g = scan(&[
        ("src/api/__init__.py", ""),
        ("src/api/requests.py", "def get():\n    return 1\n"),
        (
            "src/api/svc.py",
            "import requests\n\n\
             def handle():\n    return requests.get()\n",
        ),
    ]);
    let svc = file(&g, "src/api/svc.py");
    let shadow = file(&g, "src/api/requests.py");
    assert_eq!(
        import_edge(&g, &svc, &shadow),
        Some(Confidence::Inferred),
        "a suffix match on a name that could be a PyPI package is a guess"
    );
}

#[cfg(feature = "python")]
#[test]
fn an_import_edge_that_named_a_path_stays_resolved() {
    // The opposite case, so the fix above narrows nothing it should not: `svc`
    // is a package this repo publishes, so `svc.core` names a path outright.
    let g = scan(&[
        ("src/svc/__init__.py", ""),
        ("src/svc/core.py", "def compute():\n    return 1\n"),
        (
            "src/svc/api.py",
            "from svc.core import compute\n\n\
             def handle():\n    return compute()\n",
        ),
    ]);
    let api = file(&g, "src/svc/api.py");
    let core = file(&g, "src/svc/core.py");
    assert_eq!(import_edge(&g, &api, &core), Some(Confidence::Resolved));
}

#[test]
fn a_rust_use_path_import_edge_stays_resolved() {
    let g = scan(&[
        ("src/pay.rs", "pub fn refund() {}\n"),
        (
            "src/api.rs",
            "use crate::pay::refund;\nfn handle() { refund(); }\n",
        ),
    ]);
    let api = file(&g, "src/api.rs");
    let pay = file(&g, "src/pay.rs");
    assert_eq!(import_edge(&g, &api, &pay), Some(Confidence::Resolved));
}

#[cfg(feature = "python")]
#[test]
fn a_namespace_package_declared_by_pyproject_resolves_its_calls() {
    // PEP 420: no `__init__.py` anywhere, `src/` layout, package named by
    // `pyproject.toml` — the ordinary shape of a current Python repository. With
    // only the `__init__.py` sweep to go on, this repo published no root at all,
    // so `from svc.core import compute` fell back to a suffix guess, which is
    // `Match::Ambiguous`, which draws no `Calls` edge. The scan reported zero
    // calls for a repo that plainly has one.
    let g = scan(&[
        (
            "pyproject.toml",
            "[project]\nname = \"svc\"\nversion = \"1.0\"\n",
        ),
        ("src/svc/core.py", "def compute():\n    return 1\n"),
        (
            "src/svc/api.py",
            "from svc.core import compute\n\n\
             def handle():\n    return compute()\n",
        ),
    ]);
    let handle = symbol(&g, "src/svc/api.handle");
    let compute = symbol(&g, "src/svc/core.compute");
    assert_eq!(
        call_edge(&g, &handle, &compute),
        Some(Confidence::Resolved),
        "the manifest names the package and the directory holds it — a path, not a guess"
    );
}

#[cfg(feature = "python")]
#[test]
fn a_pyproject_name_with_no_matching_package_directory_publishes_nothing() {
    // A distribution name is not an import name — `scikit-learn` imports as
    // `sklearn`. Claiming the distribution name as a namespace on the manifest's
    // word alone would hand this repo every org import of `scikit_learn`, so the
    // directory has to actually be there.
    let g = scan(&[
        (
            "pyproject.toml",
            "[project]\nname = \"scikit-learn\"\nversion = \"1.0\"\n",
        ),
        ("src/sklearn/core.py", "def compute():\n    return 1\n"),
    ]);
    assert!(
        !g.module_roots
            .iter()
            .any(|r| r.family == "python" && r.prefix == "scikit_learn"),
        "no `scikit_learn/` directory exists, so nothing is published: {:?}",
        g.module_roots
    );
}
