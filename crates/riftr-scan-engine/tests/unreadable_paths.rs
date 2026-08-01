//! A tracked path whose bytes are not valid UTF-8 must not leave the scan in
//! silence.
//!
//! STA-01 fixed the *quoting* problem: `ls-tree -z` hands the real bytes over
//! instead of `"caf\303\251.rs"`. But the bytes still cross a `String` on the way
//! in, and a latin-1 name — an ordinary legacy from a Windows checkout — comes
//! back with U+FFFD in it, so `cat-file` answers `missing` for a path that plainly
//! exists. Whether such a file is scanned or refused, it has to be *named*: a file
//! present in the tree and absent from both the graph and `skipped` is the exact
//! silence this work is about.
//!
//! The tree is built with `git mktree -z`, so the test never asks the filesystem
//! to hold a name it may refuse (APFS rejects invalid UTF-8 outright).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use riftr_scan_engine::scan_default_branch;
use riftr_scan_git::ShellGit;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(name: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!(
        "riftr-scan-latin1-{}-{name}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create dir");
    TempDir(dir)
}

fn git_out(dir: &Path, args: &[&str], stdin: &[u8]) -> Vec<u8> {
    // `commit-tree` needs an identity, and a CI runner has none: the test passed
    // on any machine whose author had configured git globally and failed
    // everywhere else. The other tests in this workspace that commit already
    // pass it this way — this one did not.
    let mut child = Command::new("git")
        .current_dir(dir)
        .args(["-c", "user.email=t@example.com", "-c", "user.name=test"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn git");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(stdin)
        .expect("write stdin");
    let out = child.wait_with_output().expect("git output");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn trimmed(bytes: Vec<u8>) -> String {
    String::from_utf8_lossy(&bytes).trim().to_string()
}

#[test]
fn a_non_utf8_path_is_either_scanned_or_reported_never_both_absent() {
    let dir = temp_dir("repo");
    git_out(&dir.0, &["init", "-q", "-b", "main"], b"");

    let plain_oid = trimmed(git_out(
        &dir.0,
        &["hash-object", "-w", "--stdin"],
        b"pub fn plain() {}",
    ));
    let odd_oid = trimmed(git_out(
        &dir.0,
        &["hash-object", "-w", "--stdin"],
        b"pub fn odd() {}",
    ));

    // `cafe\xe9.rs` — latin-1, not valid UTF-8. `mktree -z` takes the raw bytes.
    let mut entries: Vec<u8> = Vec::new();
    entries.extend_from_slice(format!("100644 blob {plain_oid}\tplain.rs").as_bytes());
    entries.push(0);
    entries.extend_from_slice(format!("100644 blob {odd_oid}\tcaf").as_bytes());
    entries.push(0xe9);
    entries.extend_from_slice(b".rs");
    entries.push(0);

    let tree = trimmed(git_out(&dir.0, &["mktree", "-z"], &entries));
    let commit = trimmed(git_out(&dir.0, &["commit-tree", &tree, "-m", "init"], b""));
    git_out(&dir.0, &["update-ref", "refs/heads/main", &commit], b"");

    let graph = scan_default_branch(&ShellGit::new(&dir.0), "latin1").expect("scan succeeds");

    // The well-formed file is scanned, so the fixture is doing its job.
    assert!(
        graph
            .nodes
            .iter()
            .any(|n| n.qualified_name == "crate::plain::plain"),
        "the control file must be in the graph"
    );

    let scanned = graph.nodes.iter().any(|n| {
        n.path
            .as_deref()
            .is_some_and(|p| p.contains(".rs") && p.contains("caf"))
    });
    let reported = graph.skipped.iter().any(|s| s.path.contains("caf"));
    assert!(
        scanned || reported,
        "a path git tracks must be scanned or listed in `skipped`, not vanish; \
         skipped was {:?}",
        graph.skipped
    );
    if reported {
        let entry = graph
            .skipped
            .iter()
            .find(|s| s.path.contains("caf"))
            .expect("checked above");
        assert!(
            entry.reason.contains("could not be read"),
            "the reason should say what happened: {}",
            entry.reason
        );
    }
}
