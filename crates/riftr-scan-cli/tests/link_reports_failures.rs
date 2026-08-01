//! `link` must not present a partial graph as a complete one.
//!
//! A repository that failed to scan contributes no repos entry, no dependencies
//! and no collisions — exactly what a repository with none of those contributes.
//! In `--json`, the mode built for pipelines and dashboards, that difference used
//! to vanish entirely and the command still exited 0.

use std::path::{Path, PathBuf};
use std::process::Command;

/// A directory that cleans itself up.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let dir = std::env::temp_dir().join(format!(
            "riftr-scan-cli-{}-{name}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?} failed");
}

#[test]
fn link_json_names_the_repos_that_could_not_be_scanned_and_exits_non_zero() {
    let good = TempDir::new("good");
    std::fs::create_dir_all(good.0.join("src")).expect("src dir");
    std::fs::write(good.0.join("src/lib.rs"), "pub fn refund() {}").expect("write source");
    std::fs::write(good.0.join("Cargo.toml"), "[package]\nname = \"good\"")
        .expect("write manifest");
    git(&good.0, &["init", "-q", "-b", "main"]);
    git(&good.0, &["add", "-A"]);
    git(
        &good.0,
        &[
            "-c",
            "user.email=t@example.com",
            "-c",
            "user.name=test",
            "commit",
            "-qm",
            "init",
        ],
    );

    // Not a git repository at all: the scan of it fails, the way a shallow clone
    // with no detectable default branch does in a nightly pipeline.
    let broken = TempDir::new("broken");

    let out = Command::new(env!("CARGO_BIN_EXE_riftr-scan"))
        .args([
            "link",
            &good.0.to_string_lossy(),
            &broken.0.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("run riftr-scan");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let org: serde_json::Value = serde_json::from_str(&stdout).expect("stdout is the org graph");

    let failures = org["failures"].as_array().expect("a failures array");
    assert_eq!(failures.len(), 1, "the unreadable repo is named: {stdout}");
    assert!(
        failures[0]["repo"]
            .as_str()
            .expect("repo field")
            .contains("broken")
    );
    assert!(
        !failures[0]["error"]
            .as_str()
            .expect("error field")
            .is_empty()
    );

    // The repo that did scan is still reported, so the failure narrows the graph
    // rather than discarding it.
    let repos = org["repos"].as_array().expect("a repos array");
    assert_eq!(repos.len(), 1);

    // And a pipeline that only reads the status code still learns something went
    // wrong — silence plus exit 0 was the whole failure mode.
    assert!(
        !out.status.success(),
        "a scan with failures must not exit 0"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("failed to scan"),
        "stderr should say so too"
    );
}
