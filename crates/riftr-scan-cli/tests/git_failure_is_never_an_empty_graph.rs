//! A `git` that fails must not read as a repository with no source.
//!
//! `cat-file --batch -z` is the newest thing this scanner asks git for. If git
//! refuses it — an older git, a restricted environment, a corrupt object — and
//! the failure is swallowed, every repository scans to zero nodes, `failures`
//! stays empty and the process exits 0. That is the same silence `link` reports
//! failures to prevent, one layer down, and it hits *all* repositories at once
//! instead of one.

use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let dir = std::env::temp_dir().join(format!(
            "riftr-scan-gitfail-{}-{name}-{:?}",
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

/// The real git binary, before we shadow it.
fn real_git() -> PathBuf {
    let out = Command::new("sh")
        .args(["-c", "command -v git"])
        .output()
        .expect("locate git");
    PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
}

/// A directory holding a `git` that passes everything through except `cat-file`,
/// which it refuses the way a git without `-z` support would.
fn shim_dir(real: &Path) -> TempDir {
    let dir = TempDir::new("shim");
    let shim = dir.0.join("git");
    std::fs::write(
        &shim,
        format!(
            // The subcommand is not necessarily `$1`: the scanner passes global
            // options (`--no-optional-locks`, `-c core.pager=cat`, …) ahead of
            // it, so the shim scans its whole argument list rather than reading
            // one position — a fixture that only matched `$1` stopped firing the
            // moment those were added, and this test would have gone on passing
            // while testing nothing.
            "#!/bin/sh\n\
             for arg in \"$@\"; do\n\
             \x20 if [ \"$arg\" = \"cat-file\" ]; then\n\
             \x20   echo 'fatal: unknown option `z'\"'\"'' >&2\n\
             \x20   exit 129\n\
             \x20 fi\n\
             done\n\
             exec {} \"$@\"\n",
            real.display()
        ),
    )
    .expect("write shim");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755))
            .expect("chmod shim");
    }
    dir
}

fn source_repo(name: &str) -> TempDir {
    let repo = TempDir::new(name);
    std::fs::create_dir_all(repo.0.join("src")).expect("src dir");
    std::fs::write(repo.0.join("src/lib.rs"), "pub fn refund() {}").expect("write source");
    git(&repo.0, &["init", "-q", "-b", "main"]);
    git(&repo.0, &["add", "-A"]);
    git(
        &repo.0,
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
    repo
}

#[test]
fn a_cat_file_that_fails_is_an_error_not_a_repository_without_source() {
    let real = real_git();
    assert!(real.exists(), "need a real git to shim");
    let shim = shim_dir(&real);
    let repo = source_repo("src");

    let path = std::env::var("PATH").unwrap_or_default();
    let shimmed = format!("{}:{path}", shim.0.display());

    // Single-repo scan: must not print a graph and exit 0.
    let out = Command::new(env!("CARGO_BIN_EXE_riftr-scan"))
        .env("PATH", &shimmed)
        .arg(repo.0.to_string_lossy().to_string())
        .output()
        .expect("run riftr-scan");
    assert!(
        !out.status.success(),
        "a scan whose git failed must not exit 0; stdout was:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("cat-file"),
        "the git error should reach the operator, got: {stderr}"
    );

    // And in JSON link mode — the mode built for pipelines — the repository has
    // to appear in `failures` rather than as a repo with nothing to say.
    let out = Command::new(env!("CARGO_BIN_EXE_riftr-scan"))
        .env("PATH", &shimmed)
        .args(["link", &repo.0.to_string_lossy(), "--json"])
        .output()
        .expect("run riftr-scan link");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let org: serde_json::Value = serde_json::from_str(&stdout).expect("stdout is the org graph");
    assert_eq!(
        org["failures"].as_array().map(Vec::len),
        Some(1),
        "the failure must be named, not absent: {stdout}"
    );
    assert!(!out.status.success(), "link must not exit 0 either");
}

#[test]
fn the_same_repository_scans_normally_with_the_real_git() {
    // The shim above must be the reason for the failure, not the fixture. With
    // git untouched, this repository produces a graph and exits 0.
    let repo = source_repo("control");
    let out = Command::new(env!("CARGO_BIN_EXE_riftr-scan"))
        .arg(repo.0.to_string_lossy().to_string())
        .output()
        .expect("run riftr-scan");
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("symbol 1"),
        "the control scan should find `refund`"
    );
}
