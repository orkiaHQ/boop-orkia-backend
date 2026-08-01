//! Read-only git access, isolated behind [`GitRepo`] so the engine never shells
//! out directly. [`ShellGit`] is the only impl today (wraps the `git` binary);
//! swapping in an API-backed, cached-clone, or in-memory git later touches
//! nothing else. Every byte git emits is treated as untrusted — failures return
//! `Err`, never panic.
//!
//! Phase 1 needs only three reads: resolve the default branch, list its tracked
//! files, and batch-read their blobs. Collision-era plumbing (diffs, merge-tree,
//! history) is deliberately absent — it lands when we need it.
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, thiserror::Error)]
pub enum GitError {
    #[error("failed to spawn git at {path}: {source}")]
    Spawn {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("git: {0}")]
    Git(String),
    #[error("no default branch in {0}")]
    NoDefaultBranch(PathBuf),
    #[error("git {command}: killed after {}s without finishing", .after.as_secs())]
    Timeout { command: String, after: Duration },
}

/// One tracked blob at a revision.
///
/// `size` is the blob's byte length as git already knows it, reported by
/// `ls-tree -l`. Carrying it here is what lets a caller decide *before* reading
/// whether a file is worth materializing — the whole point being that a 500 MiB
/// generated bundle must never reach memory in the first place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blob {
    pub path: String,
    pub oid: String,
    pub size: u64,
}

/// The plumbing the engine needs at a single revision. Deliberately dumb: no
/// windowing, no language knowledge — just git facts.
pub trait GitRepo: Sync {
    /// The repository's default branch: what `origin/HEAD` records the remote
    /// calling it, falling back to a conventional `main`/`master` when the
    /// repository has no `origin/HEAD` to read.
    fn default_branch(&self) -> Result<String, GitError>;
    /// The immutable commit `rev` names right now.
    ///
    /// A branch name is a moving target: a `fetch` landing mid-scan moves it, and
    /// then the sizes and oids of one tree get paired with the contents of
    /// another — a mixed graph, a bypassed size guard, and cache entries written
    /// under one blob's oid holding another blob's facts. Pinning the commit once
    /// and reading everything at *that* revision is what keeps a scan a snapshot.
    ///
    /// The default is the identity, for in-memory implementations whose revisions
    /// cannot move under them; [`ShellGit`] overrides it with `rev-parse`.
    fn resolve_commit(&self, rev: &str) -> Result<String, GitError> {
        Ok(rev.to_string())
    }
    /// Every tracked blob at `rev` (`git ls-tree -r -l -z`). The oid is the
    /// blob's content hash — a stable cache key that needs no file read. The
    /// caller filters by language and by size.
    fn list_blobs(&self, rev: &str) -> Result<Vec<Blob>, GitError>;
    /// Read many blobs at `rev` in one `git cat-file --batch` pass — one
    /// subprocess instead of a `git show` per path. Returns `path → contents`
    /// for the paths that exist at `rev`; missing paths are omitted.
    fn files_at(&self, rev: &str, paths: &[String]) -> Result<HashMap<String, String>, GitError>;
}

pub struct ShellGit {
    path: PathBuf,
    /// How long any one `git` invocation may take before it is killed.
    timeout: Duration,
}

/// Configuration `git` must not be allowed to take from the repository being
/// scanned, each neutralized on the command line where it outranks every config
/// file.
///
/// `git` runs with the *analysed* repository as its working directory, so it
/// honours that repository's `.git/config` — a file whose content is chosen by
/// whoever produced the repository. Several of its directives name a command
/// git will execute: `core.pager`, `core.fsmonitor`, `core.sshCommand`,
/// `core.hooksPath`, `diff.external`, `protocol.ext`. For a tool whose whole
/// job is to read code it did not write, that is code execution at scan time —
/// not from running the scanned code, but from *looking* at it.
///
/// Enumerating directives cannot be complete on its own, which is why the
/// system and global config files are dropped as well (see [`hardened_env`]) and
/// why git's own dubious-ownership guard is left in place rather than waved
/// through with `safe.directory=*`.
const NEUTRALIZED_CONFIG: &[&str] = &[
    "core.fsmonitor=",
    "core.pager=cat",
    "core.hooksPath=/dev/null",
    "core.sshCommand=",
    "core.askPass=",
    "core.editor=",
    "diff.external=",
    "protocol.ext.allow=never",
];

/// Environment `git` must not inherit from the process that launched the scan.
///
/// `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY` and
/// `GIT_COMMON_DIR` override the repository discovered from the working
/// directory, so an inherited one silently points every read at a *different*
/// repository than the one [`ShellGit::new`] was given — a scan labelled with
/// one repo's name carrying another repo's graph. `GIT_CONFIG_*` inject config
/// the same way the command line does. `GIT_ALTERNATE_OBJECT_DIRECTORIES` and
/// `GIT_NAMESPACE` bend object lookup. None of them is ever something this
/// crate meant to say, so none is passed on.
const CLEARED_ENV: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_CONFIG",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_ATTR_NOSYSTEM",
    "GIT_EXTERNAL_DIFF",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_PAGER",
    "GIT_ASKPASS",
    "GIT_EDITOR",
];

/// Environment `git` must be given, whatever the caller's own is.
///
/// The system and global config files are dropped so a scan reads the same on
/// any machine and cannot be steered by whatever a shared runner happens to
/// have in `/etc/gitconfig`. `GIT_TERMINAL_PROMPT=0` is the other half of the
/// timeout in [`ShellGit::timeout`]: a git that decides to ask for credentials
/// on a terminal that is not there waits forever.
///
/// Dropping the global config also drops any `safe.directory` allowances the
/// user configured, so a repository owned by another user is now refused by git
/// with its usual "dubious ownership" message — surfaced as a scan failure
/// rather than worked around. That guard exists precisely to stop git honouring
/// a config file this process does not control, which is the risk this whole
/// block is about.
fn hardened_env() -> [(&'static str, &'static str); 4] {
    [
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_TERMINAL_PROMPT", "0"),
        ("GIT_OPTIONAL_LOCKS", "0"),
    ]
}

/// 5 minutes per `git` invocation. Long enough for `cat-file --batch` over a
/// large tree on a cold page cache, short enough that a wedged git is noticed.
pub const DEFAULT_GIT_TIMEOUT: Duration = Duration::from_secs(300);

/// How often a waiting scan asks whether git has finished. Small enough that the
/// deadline is honoured closely, large enough not to spin a core.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

impl ShellGit {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            timeout: git_timeout_from_env(),
        }
    }

    /// [`ShellGit::new`] with an explicit per-invocation timeout.
    pub fn with_timeout(path: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            path: path.into(),
            timeout,
        }
    }

    fn spawn_err(&self, source: std::io::Error) -> GitError {
        GitError::Spawn {
            path: self.path.clone(),
            source,
        }
    }

    /// A `git` invocation that takes nothing from the machine or from the
    /// repository it is pointed at beyond the objects it is asked to read.
    ///
    /// Every subprocess this crate starts is built here, so hardening cannot be
    /// forgotten at one call site: there is no other place a `Command` is
    /// constructed.
    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new("git");
        cmd.current_dir(&self.path);
        for key in CLEARED_ENV {
            cmd.env_remove(key);
        }
        for (key, value) in hardened_env() {
            cmd.env(key, value);
        }
        // `--no-optional-locks` before the subcommand: a read must never write
        // to the repository it is reading, not even an index refresh.
        cmd.arg("--no-optional-locks");
        for setting in NEUTRALIZED_CONFIG {
            cmd.arg("-c").arg(setting);
        }
        cmd.args(args);
        cmd
    }

    /// Run git to completion within the invocation's time budget, collecting
    /// stdout and stderr.
    ///
    /// `Command::output()` waits without a bound. A git holding on an
    /// unreachable network filesystem, a dead NFS mount, or a lock it will never
    /// get, froze the scan for good — and under `scan_many` it froze a rayon
    /// worker with it, so a handful of such repositories wedged an entire
    /// org-wide run with no message and no progress.
    fn raw(&self, args: &[&str]) -> Result<std::process::Output, GitError> {
        let mut child = self
            .command(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|source| self.spawn_err(source))?;
        let (Some(mut out), Some(mut err)) = (child.stdout.take(), child.stderr.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(GitError::Git(format!("git {}: no pipes", args.join(" "))));
        };
        // The pipes are drained on their own threads and the deadline is watched
        // here. Reading first and waiting afterwards would put the bound behind
        // an unbounded read: a git that produces nothing and never exits blocks
        // in `read_to_end` for good, and the timeout below is never reached.
        // Killing the child is also what closes the pipes and lets the readers
        // finish, so the kill has to happen while they are still running.
        let label = args.join(" ");
        let (stdout, stderr, status) = std::thread::scope(|s| {
            let o = s.spawn(move || {
                let mut buf = Vec::new();
                let _ = out.read_to_end(&mut buf);
                buf
            });
            let e = s.spawn(move || {
                let mut buf = Vec::new();
                let _ = err.read_to_end(&mut buf);
                buf
            });
            let status = wait_or_kill(&mut child, self.timeout, &label);
            (
                o.join().unwrap_or_default(),
                e.join().unwrap_or_default(),
                status,
            )
        });
        Ok(std::process::Output {
            status: status?,
            stdout,
            stderr,
        })
    }

    /// A revision naming `branch`: the local branch when the repository has one,
    /// else its remote-tracking ref, else `None`. A clone has both; a mirror or
    /// a fetch-only checkout has only the second.
    fn branch_rev(&self, branch: &str) -> Result<Option<String>, GitError> {
        for (refspec, rev) in [
            (format!("refs/heads/{branch}"), branch.to_string()),
            (
                format!("refs/remotes/origin/{branch}"),
                format!("origin/{branch}"),
            ),
        ] {
            if self
                .raw(&["show-ref", "--verify", "--quiet", &refspec])?
                .status
                .success()
            {
                return Ok(Some(rev));
            }
        }
        Ok(None)
    }

    /// Run git, require success, return stdout as a string.
    fn checked(&self, args: &[&str]) -> Result<String, GitError> {
        let out = self.raw(args)?;
        if !out.status.success() {
            return Err(GitError::Git(format!(
                "git {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

impl GitRepo for ShellGit {
    /// `origin/HEAD` first, because it is the only thing here that *records* an
    /// answer rather than guessing one: git writes it from what the remote
    /// reported at clone time.
    ///
    /// This used to prefer a real `main`/`master`, on the grounds that
    /// `origin/HEAD` can go stale — it is refreshed only by an explicit
    /// `git remote set-head origin -a`. But avoiding an answer that *may* be out
    /// of date by falling back to one that is *categorically* wrong on every
    /// repository whose trunk is not called `main` is the worse trade, and it
    /// fails silently: a repository that integrates on another branch was
    /// scanned at `main` and reported as its default branch, with nothing in the
    /// output to say otherwise. The remedy for staleness is a fresh clone (which
    /// is what the scanner works from) — and, either way, the branch a scan
    /// resolved travels with its graph so the answer can be checked.
    fn default_branch(&self) -> Result<String, GitError> {
        if let Ok(s) = self.checked(&["symbolic-ref", "--short", "refs/remotes/origin/HEAD"])
            && let Some(branch) = s.trim().strip_prefix("origin/")
            && let Some(rev) = self.branch_rev(branch)?
        {
            return Ok(rev);
        }
        // No `origin/HEAD` to read — a bare repository, or a clone made before
        // git recorded one. Fall back to the conventional trunk names.
        for cand in ["main", "master"] {
            if let Some(rev) = self.branch_rev(cand)? {
                return Ok(rev);
            }
        }
        // Neither: take whatever branch this repository is actually on.
        if let Ok(s) = self.checked(&["rev-parse", "--abbrev-ref", "HEAD"]) {
            let s = s.trim();
            if s != "HEAD" {
                return Ok(s.to_string());
            }
        }
        Err(GitError::NoDefaultBranch(self.path.clone()))
    }

    /// `-z` is not a detail: without it git applies `core.quotePath`, which
    /// escapes and quotes every path holding a non-ASCII byte (`café.rs` →
    /// `"caf\303\251.rs"`). The quoted form carries no recognizable extension, so
    /// such files used to fall out of the scan with no message at all. NUL
    /// termination emits the real bytes. `-l` adds each blob's size.
    fn list_blobs(&self, rev: &str) -> Result<Vec<Blob>, GitError> {
        Ok(self
            .checked(&["ls-tree", "-r", "-l", "-z", rev])?
            .split('\0')
            .filter_map(parse_tree_line)
            .collect())
    }

    fn files_at(&self, rev: &str, paths: &[String]) -> Result<HashMap<String, String>, GitError> {
        if paths.is_empty() {
            return Ok(HashMap::new());
        }
        let mut child = self
            .command(&["cat-file", "--batch", "-z"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // Kept, not discarded: when git refuses the invocation this message is
            // the only thing that can explain an otherwise empty scan.
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|source| self.spawn_err(source))?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| GitError::Git("cat-file: no stdin".into()))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| GitError::Git("cat-file: no stdout".into()))?;
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| GitError::Git("cat-file: no stderr".into()))?;
        // NUL-delimited requests (`-z`), so a path is passed through verbatim
        // however it is spelled — the newline a LF-delimited protocol would
        // desynchronize on included.
        let query: Vec<u8> = paths
            .iter()
            .flat_map(|p| format!("{rev}:{p}\0").into_bytes())
            .collect();
        // Write requests and drain output concurrently: git streams a blob per
        // request, so writing all input first would deadlock once the stdout
        // pipe fills (~64 KB) before we start reading. The deadline is watched
        // on this thread for the same reason as in `raw` — reading first would
        // put the bound behind an unbounded read — and killing the child is what
        // releases all three pipe threads.
        let (buf, errbuf, wrote, status) = std::thread::scope(|s| {
            let write = s.spawn(move || stdin.write_all(&query).and_then(|()| stdin.flush()));
            let drain_out = s.spawn(move || {
                let mut o = Vec::new();
                let _ = stdout.read_to_end(&mut o);
                o
            });
            let drain_err = s.spawn(move || {
                let mut e = Vec::new();
                let _ = stderr.read_to_end(&mut e);
                e
            });
            let status = wait_or_kill(&mut child, self.timeout, "cat-file --batch -z");
            (
                drain_out.join().unwrap_or_default(),
                drain_err.join().unwrap_or_default(),
                write
                    .join()
                    .unwrap_or_else(|_| Err(std::io::Error::other("the request writer panicked"))),
                status,
            )
        });
        let status = status?;
        // A non-zero exit has to be an error, not an empty map. `cat-file` can
        // refuse the invocation outright — an unsupported `-z`, a corrupt object,
        // a git that is not what we expected — and returning `Ok` on that turns
        // "git failed" into "this repository has no source", which is the exact
        // silence the failure reporting above it exists to prevent: every repo
        // scans to zero nodes, `failures` stays empty, and the process exits 0.
        if !status.success() {
            return Err(GitError::Git(format!(
                "git cat-file --batch -z ({status}): {}",
                String::from_utf8_lossy(&errbuf).trim()
            )));
        }
        // A failed write is the same silence one door along: the requests git
        // never received come back as paths simply absent from the map, and a
        // half-read repository becomes a half-empty graph presented as complete.
        // It was discarded by a `let _ =`. When git nonetheless exited cleanly,
        // the only honest answer is that this read did not happen.
        if let Err(source) = wrote {
            return Err(GitError::Git(format!(
                "git cat-file --batch -z: only part of the request was written \
                 ({source}), so an unknown number of files were never read"
            )));
        }
        Ok(parse_batch(&buf, paths))
    }

    /// `git rev-parse <rev>^{commit}` — the immutable commit a branch name points
    /// at right now.
    fn resolve_commit(&self, rev: &str) -> Result<String, GitError> {
        let out = self.checked(&["rev-parse", &format!("{rev}^{{commit}}")])?;
        let oid = out.trim();
        if oid.is_empty() {
            return Err(GitError::Git(format!("rev-parse {rev}: no commit")));
        }
        Ok(oid.to_string())
    }
}

/// Wait for `child`, killing it if it outlasts `timeout`.
///
/// Neither `Command::output()` nor `Child::wait()` is bounded in time, and a
/// `git` that never returns is not hypothetical: an `index.lock` held by another
/// process, a dead NFS mount, a filesystem that stopped answering, a credential
/// prompt on a terminal that is not there (which `GIT_TERMINAL_PROMPT=0` also
/// closes off). Unbounded, one such repository holds a rayon worker of
/// `scan_many` for the lifetime of the process, and a handful of them wedge the
/// whole org-wide run with no message and no progress.
///
/// The child is reaped after the kill, so a killed git never becomes a zombie.
fn wait_or_kill(
    child: &mut Child,
    timeout: Duration,
    command: &str,
) -> Result<ExitStatus, GitError> {
    // `None` when the budget does not fit an `Instant` — the caller asked for no
    // bound at all, which stays a supported (if unwise) choice.
    let deadline = Instant::now().checked_add(timeout);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            Err(source) => return Err(GitError::Git(format!("git {command}: wait: {source}"))),
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            let _ = child.kill();
            let _ = child.wait(); // reap it; the kill has already landed
            return Err(GitError::Timeout {
                command: command.to_string(),
                after: timeout,
            });
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// The per-invocation git timeout, `RIFTR_SCAN_GIT_TIMEOUT_SECS` overriding the
/// default when set to a number of seconds. `0` disables the bound, for the
/// caller who would rather hang than lose a very slow read. An unparsable value
/// falls back to the default rather than failing a scan over an environment
/// variable, as the other limits do.
fn git_timeout_from_env() -> Duration {
    match std::env::var("RIFTR_SCAN_GIT_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        Some(0) => Duration::MAX,
        Some(secs) => Duration::from_secs(secs),
        None => DEFAULT_GIT_TIMEOUT,
    }
}

/// Parse one `git ls-tree -r -l -z` record — `<mode> <type> <oid> <size>\t<path>`
/// — into a [`Blob`], keeping only blobs (trees are skipped by `-r`, but submodule
/// `commit` entries can appear and carry no readable content). `-l` right-aligns
/// the size in a padded column, which `split_whitespace` absorbs.
///
/// A size that does not parse becomes `u64::MAX` rather than `0`: an unreadable
/// size must make the caller *report* the file as over budget, never quietly wave
/// a file of unknown length through.
fn parse_tree_line(record: &str) -> Option<Blob> {
    let (meta, path) = record.split_once('\t')?;
    let mut fields = meta.split_whitespace();
    let _mode = fields.next()?;
    let kind = fields.next()?;
    let oid = fields.next()?;
    let size = fields.next()?.parse::<u64>().unwrap_or(u64::MAX);
    (kind == "blob").then(|| Blob {
        path: path.to_string(),
        oid: oid.to_string(),
        size,
    })
}

/// Walk `git cat-file --batch` output, pairing each record with its request path
/// (records return in request order). Present records are `<oid> <type> <size>\n`
/// followed by `<size>` bytes and a trailing LF; missing paths yield only
/// `<request> missing\n`.
///
/// Every read is bounds-checked rather than sliced. Output truncated in the
/// middle of a blob — git killed, an object that stopped being readable partway
/// through a batch, a header promising more bytes than arrived — drives `pos`
/// past the end, and `out[pos..]` would panic there. This runs inside a rayon
/// worker of `scan_many`, where a panic propagates to the caller and takes every
/// other repository's scan with it: the same blast radius as the stack overflow
/// SEC-01 closed, through a different door. Truncation instead ends the walk, and
/// the paths left unpaired are missing from the map — which the engine reports.
fn parse_batch(out: &[u8], paths: &[String]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut pos = 0;
    for path in paths {
        let Some(rest) = out.get(pos..) else {
            break;
        };
        let Some(nl) = rest.iter().position(|&b| b == b'\n') else {
            break;
        };
        let header = String::from_utf8_lossy(&rest[..nl]);
        pos += nl + 1;
        if header.ends_with(" missing") {
            continue;
        }
        let Some(size) = header
            .rsplit(' ')
            .next()
            .and_then(|s| s.parse::<usize>().ok())
        else {
            break;
        };
        let Some(content) = out.get(pos..pos + size) else {
            break; // truncated mid-blob: stop, and leave the rest unpaired
        };
        map.insert(path.clone(), String::from_utf8_lossy(content).into_owned());
        pos += size + 1; // skip content + its trailing LF
    }
    map
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn blob(path: &str, oid: &str, size: u64) -> Option<Blob> {
        Some(Blob {
            path: path.to_string(),
            oid: oid.to_string(),
            size,
        })
    }

    #[test]
    fn tree_line_parses_blobs_and_skips_submodules() {
        assert_eq!(
            parse_tree_line("100644 blob a1b2c3     42\tsrc/pay.rs"),
            blob("src/pay.rs", "a1b2c3", 42)
        );
        // paths with spaces survive the single tab split
        assert_eq!(
            parse_tree_line("100644 blob deadbeef      7\tsrc/my file.rs"),
            blob("src/my file.rs", "deadbeef", 7)
        );
        // `-z` hands the path over unescaped, so a non-ASCII name keeps its
        // extension instead of arriving as `"caf\303\251.rs"`.
        assert_eq!(
            parse_tree_line("100644 blob cce4506       8\tcafé.rs"),
            blob("café.rs", "cce4506", 8)
        );
        // submodule entry (gitlink) has no blob content; its size column is `-`
        assert_eq!(
            parse_tree_line("160000 commit abc123       -\tvendor/sub"),
            None
        );
        // an unreadable size is over every budget, never under one
        assert_eq!(
            parse_tree_line("100644 blob abc       ?\tsrc/x.rs"),
            blob("src/x.rs", "abc", u64::MAX)
        );
    }

    #[test]
    fn batch_pairs_records_with_paths_and_skips_missing() {
        let out = b"aaa blob 5\nhello\nrev:b.rs missing\nccc blob 3\nfoo\n";
        let paths = vec!["a.rs".to_string(), "b.rs".to_string(), "c.rs".to_string()];
        let map = parse_batch(out, &paths);
        assert_eq!(map.get("a.rs").map(String::as_str), Some("hello"));
        assert!(!map.contains_key("b.rs")); // missing paths are omitted
        assert_eq!(map.get("c.rs").map(String::as_str), Some("foo"));
    }

    #[test]
    fn a_git_that_never_finishes_is_killed_at_its_deadline() {
        // A real `git` that genuinely blocks: `hash-object --stdin` reads until
        // its input closes, and this test never closes it. That is the shape of
        // every hang the timeout exists for — an `index.lock` held elsewhere, a
        // dead NFS mount, a credential prompt — reproduced without waiting for
        // one. Unbounded, `Child::wait` here does not return, and under
        // `scan_many` it holds a rayon worker for the life of the process.
        let mut child = Command::new("git")
            .args(["hash-object", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn git");
        // Held, not dropped: dropping it would close the pipe and let git exit.
        let _stdin = child.stdin.take().expect("stdin");

        let budget = Duration::from_millis(300);
        let started = Instant::now();
        let outcome = wait_or_kill(&mut child, budget, "hash-object --stdin");
        let waited = started.elapsed();

        match outcome {
            Err(GitError::Timeout { after, .. }) => assert_eq!(after, budget),
            other => panic!("expected a timeout, got {other:?}"),
        }
        assert!(
            waited < Duration::from_secs(10),
            "the wait must end at the deadline, not at git's convenience ({waited:?})"
        );
        // Killed and reaped, so nothing is left behind for the process to
        // accumulate over a large scan.
        assert!(
            matches!(child.try_wait(), Ok(Some(_)) | Err(_)),
            "a killed git must not be left as a zombie"
        );
    }

    #[test]
    fn a_git_that_finishes_inside_its_budget_is_not_disturbed() {
        // The bound must refuse hangs, not ordinary work: the same path with a
        // command that exits promptly returns its real status.
        let mut child = Command::new("git")
            .args(["--version"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn git");
        let status = wait_or_kill(&mut child, Duration::from_secs(60), "--version")
            .expect("git --version finishes well inside a minute");
        assert!(status.success());
    }

    #[test]
    fn every_git_invocation_carries_the_hardening() {
        // The neutralizations are only worth anything if no call site can miss
        // them, so they live in one constructor and this asserts what it builds.
        let git = ShellGit::new("/nonexistent");
        let cmd = git.command(&["ls-tree", "-r", "-l", "-z", "HEAD"]);
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();

        // Each directive that names a command git would execute is overridden on
        // the command line, which outranks every config file — including the
        // `.git/config` of the repository being analysed, whose content is
        // chosen by whoever produced it.
        for setting in NEUTRALIZED_CONFIG {
            assert!(
                args.windows(2).any(|w| w[0] == "-c" && w[1] == *setting),
                "{setting} is not neutralized: {args:?}"
            );
        }
        assert!(args.contains(&"--no-optional-locks".to_string()));
        // The global options precede the subcommand, or git rejects them.
        let subcommand = args
            .iter()
            .position(|a| a == "ls-tree")
            .expect("the subcommand is still there");
        assert!(
            args[..subcommand].iter().any(|a| a == "-c"),
            "config overrides must come before the subcommand"
        );
        assert_eq!(&args[subcommand..], &["ls-tree", "-r", "-l", "-z", "HEAD"]);

        // The system and global config files are dropped, and git may not stop
        // to ask a terminal that is not there for credentials.
        let env: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        for (key, value) in hardened_env() {
            assert!(
                env.contains(&(key.to_string(), Some(value.to_string()))),
                "{key} is not set to {value}: {env:?}"
            );
        }
        // …and every variable that could redirect the read to another repository
        // is removed rather than passed on.
        for key in CLEARED_ENV {
            assert!(
                env.contains(&((*key).to_string(), None)),
                "{key} is not cleared: {env:?}"
            );
        }
    }

    #[test]
    fn truncated_batch_output_stops_the_walk_instead_of_panicking() {
        let paths = vec!["a.rs".to_string(), "b.rs".to_string(), "c.rs".to_string()];

        // Cut off in the middle of a blob's content, with requests still to pair.
        // The old arithmetic drove `pos` past the end and the next iteration
        // sliced `out[pos..]` — a panic inside a rayon worker, which `scan_many`
        // propagates to every other repository in the batch.
        let map = parse_batch(b"aaa blob 5\nhel", &paths);
        assert!(map.is_empty(), "a half-delivered blob is not content");

        // Header promising more bytes than were delivered, after a good record.
        let map = parse_batch(b"aaa blob 5\nhello\nbbb blob 900\nshort", &paths);
        assert_eq!(map.get("a.rs").map(String::as_str), Some("hello"));
        assert!(!map.contains_key("b.rs"));
        assert!(!map.contains_key("c.rs"));

        // Cut exactly at a record boundary, and empty output.
        assert!(parse_batch(b"aaa blob 5\nhello\n", &paths).len() == 1);
        assert!(parse_batch(b"", &paths).is_empty());
    }
}
