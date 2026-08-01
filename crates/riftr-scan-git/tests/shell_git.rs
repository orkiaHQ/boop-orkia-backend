//! `ShellGit` against a real `git` process, on the paths that break naive
//! parsing: non-ASCII names, spaces, and blob sizes.

use std::path::{Path, PathBuf};
use std::process::Command;

use riftr_scan_git::{GitRepo, ShellGit};

/// A throwaway repository holding `files`, committed on `main`.
struct TempRepo(PathBuf);

impl TempRepo {
    fn path_for(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "riftr-scan-git-{}-{name}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ))
    }

    /// A clone of this repository, as the scanner works from: `git` records the
    /// remote's default branch in `origin/HEAD` while cloning.
    fn clone_of(&self, name: &str) -> TempRepo {
        let dir = TempRepo::path_for(name);
        let _ = std::fs::remove_dir_all(&dir);
        let (src, dst) = (self.0.to_string_lossy(), dir.to_string_lossy());
        run(&std::env::temp_dir(), &["clone", "-q", &src, &dst]);
        TempRepo(dir)
    }

    fn new(name: &str, files: &[(&str, &str)]) -> TempRepo {
        let dir = TempRepo::path_for(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create repo dir");
        run(&dir, &["init", "-q", "-b", "main"]);
        for (path, contents) in files {
            let full = dir.join(path);
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent).expect("create parent dir");
            }
            std::fs::write(&full, contents).expect("write file");
        }
        run(&dir, &["add", "-A"]);
        run(
            &dir,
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
        TempRepo(dir)
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?} failed");
}

#[test]
fn non_ascii_paths_are_listed_and_read_verbatim() {
    // `core.quotePath` defaults to true, so a plain `ls-tree` renders these as
    // `"caf\303\251.rs"` — a path whose extension no longer parses, which is how
    // they used to drop out of the scan without a word. Force the default on, so
    // the test cannot pass by inheriting a lenient environment.
    let repo = TempRepo::new(
        "non-ascii",
        &[
            ("café.rs", "pub fn a() {}"),
            ("plain.rs", "pub fn b() {}"),
            ("sous dossier/日本.rs", "pub fn c() {}"),
        ],
    );
    run(&repo.0, &["config", "core.quotePath", "true"]);
    let git = ShellGit::new(&repo.0);

    let blobs = git.list_blobs("main").expect("list blobs");
    let mut paths: Vec<&str> = blobs.iter().map(|b| b.path.as_str()).collect();
    paths.sort();
    assert_eq!(paths, vec!["café.rs", "plain.rs", "sous dossier/日本.rs"]);

    // sizes come from git, so a caller can budget before reading anything
    let accented = blobs
        .iter()
        .find(|b| b.path == "café.rs")
        .expect("café.rs listed");
    assert_eq!(accented.size, "pub fn a() {}".len() as u64);

    // and the path round-trips through `cat-file --batch`
    let sources = git
        .files_at(
            "main",
            &paths.iter().map(|p| p.to_string()).collect::<Vec<_>>(),
        )
        .expect("read blobs");
    assert_eq!(
        sources.get("café.rs").map(String::as_str),
        Some("pub fn a() {}")
    );
    assert_eq!(
        sources.get("sous dossier/日本.rs").map(String::as_str),
        Some("pub fn c() {}")
    );
}

#[test]
fn the_default_branch_is_the_one_the_remote_names_not_the_one_we_expect() {
    // A repository that still has `main` but integrates on `next` — what every
    // riftr repository looks like. Reading `main` because it exists scanned the
    // wrong tree and then reported it *as* the default branch, with nothing in
    // the output to contradict it.
    let origin = TempRepo::new("origin-next", &[("a.rs", "pub fn a() {}")]);
    run(&origin.0, &["checkout", "-q", "-b", "next"]);
    let clone = origin.clone_of("clone-next");

    let git = ShellGit::new(&clone.0);
    assert_eq!(git.default_branch().expect("a default branch"), "next");
    // and it names a revision the rest of the scan can read
    assert!(!git.list_blobs("next").expect("list blobs").is_empty());
}

#[test]
fn a_repository_with_no_origin_head_still_falls_back_to_main() {
    // Nothing recorded the remote's answer — a bare repository, or a clone made
    // before git wrote one. The conventional trunk is the best guess left.
    let repo = TempRepo::new("no-origin", &[("a.rs", "pub fn a() {}")]);
    let git = ShellGit::new(&repo.0);
    assert_eq!(git.default_branch().expect("a default branch"), "main");
}
