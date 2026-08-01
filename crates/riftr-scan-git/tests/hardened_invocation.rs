//! `git` must read the repository it was handed, using no configuration and no
//! environment it did not choose.
//!
//! This file holds exactly one test, and that is deliberate: it mutates the
//! process environment, which every thread of a test binary shares. Cargo gives
//! each integration test file its own process, so a single test here cannot race
//! anything.

use std::path::{Path, PathBuf};
use std::process::Command;

use riftr_scan_git::{GitRepo, ShellGit};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let dir = std::env::temp_dir().join(format!(
            "riftr-scan-hardening-{}-{name}",
            std::process::id()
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

/// Run git in `dir` with an identity supplied on the command line. A test that
/// relies on the machine's `user.email` passes for whoever configured git and
/// fails in CI, so nothing here reads the ambient one.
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

/// A one-commit repository holding a single named file.
fn repo_with(name: &str, file: &str) -> TempDir {
    let dir = TempDir::new(name);
    git(&dir.0, &["init", "--quiet", "--initial-branch=main"]);
    std::fs::write(dir.0.join(file), "pub fn f() {}\n").expect("write source");
    git(&dir.0, &["add", "."]);
    git(&dir.0, &["commit", "--quiet", "-m", "one"]);
    dir
}

fn tracked_paths(git_repo: &ShellGit) -> Vec<String> {
    let branch = git_repo.default_branch().expect("default branch");
    let mut paths: Vec<String> = git_repo
        .list_blobs(&branch)
        .expect("list blobs")
        .into_iter()
        .map(|b| b.path)
        .collect();
    paths.sort();
    paths
}

#[test]
fn an_inherited_git_environment_never_redirects_a_scan_to_another_repository() {
    let wanted = repo_with("wanted", "wanted.rs");
    let other = repo_with("other", "other.rs");

    // A `GIT_DIR` in the environment outranks the repository git would discover
    // from its working directory. Whatever put it there — a git hook, a CI step,
    // a developer's shell, an outer `git` that exported it for a subcommand —
    // every read `ShellGit` makes then answers about a *different* repository
    // than the path it was constructed with, and the graph is filed under the
    // wrong repo's name with nothing anywhere to say so. `GIT_WORK_TREE`,
    // `GIT_INDEX_FILE` and `GIT_OBJECT_DIRECTORY` bend the same way.
    //
    // SAFETY: this test binary holds exactly one test, so no other thread can be
    // reading the environment while it is written.
    unsafe {
        std::env::set_var("GIT_DIR", other.0.join(".git"));
        std::env::set_var("GIT_WORK_TREE", &other.0);
    }

    // The ambient variable really does redirect git — otherwise the assertion
    // below would hold for a reason that has nothing to do with the hardening.
    let leaked = Command::new("git")
        .current_dir(&wanted.0)
        .args(["ls-tree", "-r", "--name-only", "HEAD"])
        .output()
        .expect("run git");
    assert_eq!(
        String::from_utf8_lossy(&leaked.stdout).trim(),
        "other.rs",
        "the fixture must actually be able to redirect git, or it proves nothing"
    );

    let scanned = tracked_paths(&ShellGit::new(&wanted.0));

    unsafe {
        std::env::remove_var("GIT_DIR");
        std::env::remove_var("GIT_WORK_TREE");
    }

    assert_eq!(
        scanned,
        vec!["wanted.rs".to_string()],
        "a scan must read the repository it was handed, not the one the \
         environment happened to name"
    );
}
