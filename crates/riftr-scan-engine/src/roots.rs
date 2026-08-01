//! Detect the namespaces a repository publishes under, so a cross-repo linker can
//! attribute another repo's imports back to it.
//!
//! Four sources, each authoritative for its ecosystem:
//! - `go.mod`  → the `module` path (Go imports are full paths under it).
//! - `package.json` → the `name` field (ES/CommonJS bare specifiers).
//! - `Cargo.toml`   → `[package] name`, as the crate's import identifier.
//! - Python: top-level packages (a directory with `__init__.py` whose parent has
//!   none), **and** `pyproject.toml`'s distribution name when a directory of that
//!   name holding Python actually exists. Namespace packages (PEP 420) carry no
//!   `__init__.py` at all, and a `src/` layout is the modern default, so the
//!   `__init__.py` sweep alone finds nothing in an ordinary current repository —
//!   and without a root, every absolute import falls back to a suffix guess and
//!   draws no `Calls` edge.
//!
//! A monorepo yields several manifests, hence several roots.

use std::collections::HashSet;

use riftr_scan_git::{Blob, GitError, GitRepo};
use riftr_scan_model::ModuleRoot;

/// Every namespace `blobs`' manifests and package layout declare, deduplicated.
///
/// `blobs` must already be filtered to first-party paths: a manifest under
/// `node_modules/` or `vendor/` declares the namespace of the library it belongs
/// to, and reading it here would claim that namespace for this repository.
pub fn detect(git: &dyn GitRepo, rev: &str, blobs: &[Blob]) -> Result<Vec<ModuleRoot>, GitError> {
    let manifest_paths: Vec<String> = blobs
        .iter()
        .map(|b| b.path.clone())
        .filter(|p| {
            matches!(
                basename(p),
                "go.mod" | "package.json" | "Cargo.toml" | "pyproject.toml"
            )
        })
        .collect();
    let sources = git.files_at(rev, &manifest_paths)?;

    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut roots: Vec<ModuleRoot> = Vec::new();
    let mut push = |prefix: String, family: &str, dir: &str| {
        if !prefix.is_empty() && seen.insert((prefix.clone(), family.to_string())) {
            roots.push(ModuleRoot {
                prefix,
                family: family.to_string(),
                dir: dir.to_string(),
            });
        }
    };

    // Sorted, so a monorepo's roots come out in a stable order whatever order the
    // manifests were read in — and so the shallowest manifest is seen first.
    let mut manifests: Vec<(&String, &String)> = sources.iter().collect();
    manifests.sort();
    for (path, text) in manifests {
        let dir = manifest_dir(path);
        match basename(path) {
            "go.mod" => {
                if let Some(m) = go_module(text) {
                    push(m, "go", dir);
                }
            }
            "package.json" => {
                if let Some(n) = package_name(text) {
                    push(n, "ecma", dir);
                }
            }
            "Cargo.toml" => {
                if let Some(n) = cargo_crate(text) {
                    push(n, "rust", dir);
                }
            }
            "pyproject.toml" => {
                if let Some((pkg, root_dir)) = pyproject_package(text, dir, blobs) {
                    push(pkg, "python", &root_dir);
                }
            }
            _ => {}
        }
    }
    for (pkg, dir) in python_roots(blobs) {
        push(pkg, "python", &dir);
    }
    Ok(roots)
}

/// The import package a `pyproject.toml` publishes, and the directory it is
/// reached from — but only when that directory demonstrably exists and holds
/// Python.
///
/// A distribution name is not an import name (`scikit-learn` imports as
/// `sklearn`), so the manifest alone cannot be trusted. Requiring a matching
/// directory with `.py` files in it makes the answer a fact about the tree rather
/// than a reading of the manifest: the name is declared *and* the package is
/// there. Both layouts are tried, flat first then `src/`, and neither matching
/// yields nothing rather than a guess.
fn pyproject_package(text: &str, dir: &str, blobs: &[Blob]) -> Option<(String, String)> {
    let name = toml_string(text, "project", "name")
        .or_else(|| toml_string(text, "tool.poetry", "name"))?;
    let import_name = normalize_dist_name(&name);
    if import_name.is_empty() {
        return None;
    }
    for base in ["", "src"] {
        let root_dir = join(dir, base);
        let package_dir = join(&root_dir, &import_name);
        let prefix = format!("{package_dir}/");
        if blobs
            .iter()
            .any(|b| b.path.starts_with(&prefix) && b.path.ends_with(".py"))
        {
            return Some((import_name, root_dir));
        }
    }
    None
}

/// Join two repo-relative fragments, tolerating either being empty.
fn join(a: &str, b: &str) -> String {
    match (a.is_empty(), b.is_empty()) {
        (true, _) => b.to_string(),
        (_, true) => a.to_string(),
        _ => format!("{a}/{b}"),
    }
}

/// A PyPI distribution name as an import name: separators fold to `_`, case
/// folds down (PEP 503 normalization, minus the parts that do not apply to a
/// directory name).
fn normalize_dist_name(name: &str) -> String {
    name.trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c == '-' || c == '.' { '_' } else { c })
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect()
}

/// The string value of `key` inside `[section]` of a TOML document.
///
/// A deliberate line scanner, like [`cargo_crate`]: these manifests are read for
/// one field each, and a TOML dependency to reach it would be the largest thing
/// in the crate. A key outside its section is never returned, which is what keeps
/// `[tool.black] name` from being read as the project's.
fn toml_string(text: &str, section: &str, key: &str) -> Option<String> {
    let mut in_section = false;
    for line in text.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix('[') {
            in_section = rest.strip_suffix(']').is_some_and(|s| s.trim() == section);
            continue;
        }
        if in_section
            && let Some(rest) = l.strip_prefix(key)
            && let Some(val) = rest.trim_start().strip_prefix('=')
        {
            let v = val.trim().trim_matches(['"', '\'']);
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The repo-relative directory holding a manifest — empty at the repo root.
fn manifest_dir(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// The `module <path>` line of a go.mod.
fn go_module(text: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("module")?;
        let m = rest.trim().trim_matches('"');
        (!m.is_empty()).then(|| m.to_string())
    })
}

/// The `name` field of a package.json.
fn package_name(text: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    v.get("name")?
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// `[package] name` of a Cargo.toml, as the crate's import identifier (`-`→`_`).
/// Workspace-only manifests (no `[package]`) yield nothing.
fn cargo_crate(text: &str) -> Option<String> {
    let mut in_package = false;
    for line in text.lines() {
        let l = line.trim();
        if let Some(section) = l.strip_prefix('[') {
            in_package = section.starts_with("package]");
            continue;
        }
        if in_package
            && let Some(rest) = l.strip_prefix("name")
            && let Some(val) = rest.trim_start().strip_prefix('=')
        {
            let name = val.trim().trim_matches(['"', '\'']);
            if !name.is_empty() {
                return Some(name.replace('-', "_"));
            }
        }
    }
    None
}

/// Top-level Python packages: the import name (last path segment) of every
/// `__init__.py` directory whose parent directory is not itself a package, paired
/// with the directory that holds it — the import root the package is reached
/// from, so `src/repob/__init__.py` publishes `repob` out of `src`.
fn python_roots(blobs: &[Blob]) -> Vec<(String, String)> {
    let pkg_dirs: HashSet<&str> = blobs
        .iter()
        .filter_map(|b| b.path.strip_suffix("/__init__.py"))
        .collect();
    let mut out: Vec<(String, String)> = pkg_dirs
        .iter()
        .filter_map(|d| {
            let (parent, name) = d.rsplit_once('/').unwrap_or(("", d));
            (parent.is_empty() || !pkg_dirs.contains(parent))
                .then(|| (name.to_string(), parent.to_string()))
        })
        .collect();
    out.sort();
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_go_and_cargo_and_package_json() {
        assert_eq!(
            go_module("go 1.22\nmodule github.com/org/repob\nrequire (\n)"),
            Some("github.com/org/repob".to_string())
        );
        assert_eq!(
            cargo_crate("[workspace]\n[package]\nname = \"repo-b\"\nversion = \"1\""),
            Some("repo_b".to_string())
        );
        // a workspace-only manifest has no [package] name
        assert_eq!(cargo_crate("[workspace]\nmembers = [\"a\"]"), None);
        assert_eq!(
            package_name("{\"name\": \"@org/repob\", \"version\": \"1.0.0\"}"),
            Some("@org/repob".to_string())
        );
    }

    #[test]
    fn python_roots_are_top_level_packages_with_the_directory_holding_them() {
        let blobs = |paths: &[&str]| -> Vec<Blob> {
            paths
                .iter()
                .map(|p| Blob {
                    path: p.to_string(),
                    oid: "oid".to_string(),
                    size: 0,
                })
                .collect()
        };
        let roots = python_roots(&blobs(&[
            "src/repob/__init__.py",
            "src/repob/pay/__init__.py",
            "src/repob/pay/refund.py",
        ]));
        // `repob` is imported from `src`, so `repob.pay` is `src/repob/pay`.
        assert_eq!(roots, vec![("repob".to_string(), "src".to_string())]);
    }

    #[test]
    fn a_manifest_carries_the_directory_that_declared_it() {
        assert_eq!(manifest_dir("services/pay/go.mod"), "services/pay");
        assert_eq!(manifest_dir("go.mod"), "");
    }
}
