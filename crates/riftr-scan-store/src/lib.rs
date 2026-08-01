//! Content-addressed cache of per-file extraction facts.
//!
//! A file's [`FileFacts`] is a pure function of its path and blob content, so it
//! can be cached under `sha256(path + blob_oid)` and reused whenever that exact
//! (path, content) pair reappears — the basis of incremental re-scans: an
//! unchanged file is never re-read from git nor re-parsed.
//!
//! The cache is strictly an optimization. Every I/O error degrades to a miss (on
//! read) or a silent skip (on write), so a corrupt or unwritable cache only costs
//! recomputation — it can never change or break a scan's result.
//!
//! # The cache directory is a trust boundary
//!
//! Entries are deserialized and used **as extraction facts**, without being
//! re-derived from the source. Nothing in a JSON document executes, but whoever
//! can write to the cache directory decides what the graph says: a call edge
//! removed, a route invented, a whole file's dependencies emptied. The scan will
//! not notice, because not re-reading an unchanged file is precisely what the
//! cache is for.
//!
//! [`FsFactStore`] therefore creates its root `0700` on Unix, and every entry
//! carries the key it was written under so a file that has been moved, renamed
//! or landed in the wrong shard is a miss rather than another file's facts.
//! Neither of those authenticates an entry against an attacker who already holds
//! write access to the directory — a signature would need a key this crate has
//! nowhere to keep — so the directory's permissions are the boundary, and it
//! should be treated like one: private to the user running the scan, and not
//! shared with anything that does not already control the scan's output.
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use riftr_scan_extract::{EXTRACTOR_VERSION, FileFacts};
use riftr_scan_sha2::{Digest, Sha256};

/// A cache of extraction facts keyed by [`fact_key`]. `Sync`: the engine reads
/// and writes entries from parallel workers.
pub trait FactStore: Sync {
    /// The cached facts for `key`, or `None` on a miss (including any read error).
    fn get(&self, key: &str) -> Option<FileFacts>;
    /// Store `facts` under `key`. Best-effort: write errors are swallowed.
    fn put(&self, key: &str, facts: &FileFacts);
}

/// The cache key for a file: `sha256(extractor_version + path + blob_oid)`, hex.
///
/// Path is part of the key because facts bake in path-derived qualified names —
/// the same bytes at a different path produce different facts. The extractor
/// version is part of it for the same reason one step up: the facts are a pure
/// function of the bytes *and of the code that read them*. Without it, upgrading
/// the binary over an existing cache silently reuses entries written by an older
/// extractor — the `FileFacts` shape is unchanged, so they deserialize perfectly
/// — and the scan reports a coverage it never actually ran.
pub fn fact_key(path: &str, blob_oid: &str) -> String {
    fact_key_for(EXTRACTOR_VERSION, path, blob_oid)
}

/// [`fact_key`] against an explicit extractor version, so a test can write the
/// entry a *previous* build would have written.
pub fn fact_key_for(extractor_version: &str, path: &str, blob_oid: &str) -> String {
    let mut h = Sha256::new();
    h.update(extractor_version.as_bytes());
    h.update([0]);
    h.update(path.as_bytes());
    h.update([0]);
    h.update(blob_oid.as_bytes());
    let digest = h.finalize();
    let mut s = String::with_capacity(digest.len() * 2);
    for b in digest {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap_or('0'));
        s.push(char::from_digit((b & 0xf) as u32, 16).unwrap_or('0'));
    }
    s
}

/// A no-op store: every lookup misses, every write is dropped. Turns an
/// incremental scan back into a full one (used when no cache is configured).
pub struct NullStore;

impl FactStore for NullStore {
    fn get(&self, _key: &str) -> Option<FileFacts> {
        None
    }
    fn put(&self, _key: &str, _facts: &FileFacts) {}
}

/// A filesystem-backed store: one JSON file per entry, sharded by the key's first
/// two hex chars so a single directory never holds the whole cache.
pub struct FsFactStore {
    root: PathBuf,
}

impl FsFactStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn entry_path(&self, key: &str) -> PathBuf {
        let shard = key.get(0..2).unwrap_or("00");
        self.root.join(shard).join(format!("{key}.json"))
    }
}

/// What one cache file holds: the facts, and the key they were computed for.
///
/// The key is written down rather than inferred from the file name so an entry
/// can be checked against what was asked for. A file that ended up under another
/// key — moved, renamed, restored from a different cache, or written to the
/// wrong shard by a bug — then reads as a miss instead of silently supplying one
/// file's symbols, imports and calls in place of another's. Cheap, and it costs
/// a scan only the recomputation it would have done anyway.
#[derive(Serialize, Deserialize)]
struct Entry {
    key: String,
    facts: FileFacts,
}

impl FactStore for FsFactStore {
    fn get(&self, key: &str) -> Option<FileFacts> {
        let bytes = fs::read(self.entry_path(key)).ok()?;
        let entry: Entry = serde_json::from_slice(&bytes).ok()?;
        (entry.key == key).then_some(entry.facts)
    }

    fn put(&self, key: &str, facts: &FileFacts) {
        let path = self.entry_path(key);
        let Ok(bytes) = serde_json::to_vec(&Entry {
            key: key.to_string(),
            facts: facts.clone(),
        }) else {
            return;
        };
        let _ = write_entry(&self.root, &path, &bytes);
    }
}

/// Write `bytes` to `path`, creating the cache root and the entry's shard
/// directory first.
///
/// The root is created `0700`: its contents are used as extraction facts without
/// being re-derived, so anything that can write here decides what the graph says
/// (see the module docs). Directories that already exist are left as the
/// operator set them — this chooses a safe default, it does not override a
/// deliberate choice.
fn write_entry(root: &Path, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if !root.exists() {
        create_private_dir(root)?;
    }
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(path, bytes)
}

#[cfg(unix)]
fn create_private_dir(root: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(root)
}

#[cfg(not(unix))]
fn create_private_dir(root: &Path) -> std::io::Result<()> {
    fs::create_dir_all(root)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use riftr_scan_extract::{CallRef, SymbolDef};
    use riftr_scan_model::{Span, SymbolKind, Visibility};

    /// Facts with one symbol and one call, so the round-trip exercises every
    /// nested type the graph depends on.
    fn sample_facts() -> FileFacts {
        FileFacts {
            path: "src/pay.rs".to_string(),
            lang: "rust".to_string(),
            symbols: vec![SymbolDef {
                name: "process_refund".to_string(),
                qualified_name: "crate::pay::process_refund".to_string(),
                kind: SymbolKind::Fn,
                visibility: Visibility::Public,
                span: Span {
                    start_line: 1,
                    end_line: 1,
                },
            }],
            imports: Vec::new(),
            calls: vec![CallRef {
                caller: "crate::pay::process_refund".to_string(),
                callee: "helper".to_string(),
                module: None,
                is_method: false,
                on_self: false,
            }],
            routes: Vec::new(),
            http_calls: Vec::new(),
        }
    }

    #[test]
    fn key_depends_on_path_blob_and_extractor_version() {
        assert_ne!(fact_key("a.rs", "oid1"), fact_key("b.rs", "oid1"));
        assert_ne!(fact_key("a.rs", "oid1"), fact_key("a.rs", "oid2"));
        assert_eq!(fact_key("a.rs", "oid1"), fact_key("a.rs", "oid1"));
        assert_eq!(fact_key("a.rs", "oid1").len(), 64);

        // Same file, same bytes, different extractor: a different key, so the
        // entry an older build wrote can never be read back as this build's work.
        assert_ne!(
            fact_key_for("1", "a.rs", "oid1"),
            fact_key_for("2", "a.rs", "oid1")
        );
        assert_eq!(
            fact_key("a.rs", "oid1"),
            fact_key_for(riftr_scan_extract::EXTRACTOR_VERSION, "a.rs", "oid1")
        );
    }

    #[test]
    fn fs_store_round_trips_facts() {
        let dir = std::env::temp_dir().join(format!("riftr-store-test-{}", std::process::id()));
        let store = FsFactStore::new(&dir);
        let key = fact_key("src/pay.rs", "deadbeef");

        assert!(store.get(&key).is_none());
        let facts = sample_facts();
        store.put(&key, &facts);

        let got = store.get(&key).expect("cached facts");
        assert_eq!(got.path, facts.path);
        assert_eq!(got.symbols.len(), facts.symbols.len());
        let names: Vec<&SymbolDef> = got.symbols.iter().collect();
        assert!(names.iter().any(|s| s.name == "process_refund"));

        let _ = fs::remove_dir_all(&dir);
    }

    /// A cache directory that cleans itself up.
    struct TempCache(PathBuf);

    impl TempCache {
        fn new(name: &str) -> TempCache {
            let dir = std::env::temp_dir().join(format!(
                "riftr-store-{name}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = fs::remove_dir_all(&dir);
            TempCache(dir)
        }
    }

    impl Drop for TempCache {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn an_entry_filed_under_another_key_is_a_miss_not_that_file_s_facts() {
        // Entries are used as extraction facts without being re-derived from the
        // source, so an entry that ends up under the wrong key hands one file's
        // symbols, imports and calls to another file — and the scan cannot
        // notice, because not re-reading an unchanged file is the whole point of
        // the cache. Reachable without an attacker: a shard written by a
        // different build, a cache restored from elsewhere, a bug in keying.
        let cache = TempCache::new("wrongkey");
        let store = FsFactStore::new(&cache.0);
        let (mine, theirs) = (fact_key("src/pay.rs", "aaa"), fact_key("src/tax.rs", "bbb"));
        store.put(&theirs, &sample_facts());

        // Their entry, byte for byte, filed under my key.
        let theirs_path = store.entry_path(&theirs);
        let mine_path = store.entry_path(&mine);
        if let Some(dir) = mine_path.parent() {
            fs::create_dir_all(dir).expect("shard");
        }
        fs::copy(&theirs_path, &mine_path).expect("plant the entry");

        assert!(
            store.get(&mine).is_none(),
            "an entry that was not written for this key is not this key's facts"
        );
        assert!(
            store.get(&theirs).is_some(),
            "and the entry is still valid under the key it was written for"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_cache_root_is_created_private_to_its_owner() {
        // The directory is the trust boundary: its contents become the graph
        // without being checked against the source. A world-writable cache under
        // a shared `/tmp` — the obvious place to put one — lets anything on the
        // machine decide what a scan reports.
        use std::os::unix::fs::PermissionsExt;
        let cache = TempCache::new("perms");
        let store = FsFactStore::new(&cache.0);
        store.put(&fact_key("src/pay.rs", "oid"), &sample_facts());

        let mode = fs::metadata(&cache.0)
            .expect("the root was created")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o077,
            0,
            "the cache root must not be readable or writable by group or other (mode {mode:o})"
        );
    }

    #[test]
    fn null_store_always_misses() {
        let store = NullStore;
        let key = fact_key("x.rs", "oid");
        store.put(&key, &sample_facts());
        assert!(store.get(&key).is_none());
    }
}
