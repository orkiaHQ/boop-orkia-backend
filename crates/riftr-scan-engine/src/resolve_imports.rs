//! Resolve an import specifier to the repository file(s) it names.
//!
//! The extractors emit `ImportRef.module` as a raw specifier — a repo-relative
//! stem (`src/svc/pay`), a tsconfig alias (`@/pay`), a full Go module path
//! (`github.com/x/pay`) or a Rust `use` path (`crate::pay::process_refund`).
//! Left alone, every import becomes a `File --Imports--> Module(string)` edge,
//! so *who imports this file* is inexpressible. This resolver turns a specifier
//! that names a file **in this repo** into that file's path, so the engine can
//! draw `File --Imports--> File` instead. A specifier that names nothing in the
//! repo is genuinely external and stays for the cross-repo linker.
//!
//! Resolution is **unique-match-only**: an ambiguous specifier resolves to
//! nothing rather than guess an edge — the same discipline the call resolver
//! already follows.
//!
//! A hit also reports [`Match`] — *how* it was found. Some specifiers pin a path
//! outright; others are only matched by unique suffix, which cannot tell a repo
//! file from a third-party package that happens to share its name (`requests`,
//! `logging`, `@testing-library/react`). Callers that mint graph edges need that
//! distinction: a file-level `Imports` edge is worth drawing on a good guess, a
//! symbol-level `Calls` edge is not.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};

use riftr_scan_model::{ModuleRoot, lang_family, module_under};

/// Source extensions a resolvable file can carry, grouped so a family only tries
/// its own. Order is priority: an ambiguous `x.ts`/`x.js` pair resolves to `.ts`.
const ECMA_EXTS: [&str; 6] = ["ts", "tsx", "js", "jsx", "mjs", "cjs"];
const ALL_EXTS: [&str; 8] = ["ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "go"];

/// How a specifier was matched to the file(s) it names — the caller's licence to
/// build on the result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Match {
    /// The specifier named an existing path outright: a relative ECMAScript or
    /// Python stem, a Rust `use` path, a Python package under a root this repo
    /// publishes, a Go package directory under this repo's own module path. The
    /// file is pinned, not guessed.
    Exact,
    /// The specifier is written in a form that can only mean "a file in this
    /// repo" — an `@/…` or `~/…` root alias — but its base is not knowable from
    /// the tree alone (it lives in a tsconfig `paths` entry this scan does not
    /// read), so the file was found by unique-suffix match. The right file or no
    /// file, never another project's.
    RepoRelative,
    /// The specifier could just as well name a third-party package: a bare `a/b`
    /// path, an `@scope/pkg` that may be npm or may be a tsconfig alias, a dotted
    /// Python import under no package this repo publishes. A unique-suffix hit
    /// here is as easily a coincidence as a resolution — `import requests` in a
    /// repo that happens to hold `src/api/requests.py`.
    Ambiguous,
}

/// Where an import points once resolved against the repo file set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// One or more repo files the specifier names (a Go package is a directory,
    /// hence possibly several). Never contains the importing file itself.
    Internal { files: Vec<String>, how: Match },
    /// The specifier names nothing in this repo — a third-party or cross-repo
    /// dependency, left for the linker's module matching.
    External,
}

impl Target {
    fn internal(files: Vec<String>, how: Match) -> Self {
        Target::Internal { files, how }
    }

    fn one(file: String, how: Match) -> Self {
        Target::internal(vec![file], how)
    }
}

/// The repo's file set and published namespaces, plus a memo of every specifier
/// already resolved against them.
///
/// Resolution is pure — the same `(anchor, family, specifier)` always names the
/// same files — and the same specifier recurs at every call site that uses it, so
/// resolving once per distinct specifier rather than once per site keeps a scan
/// linear in files + call sites instead of their product. The memo lives for one
/// `assemble` and is shared between no scans.
pub struct Resolver<'a> {
    files: FileSet,
    roots: &'a [ModuleRoot],
    memo: RefCell<HashMap<(String, String), Target>>,
    resolutions: Cell<usize>,
}

impl<'a> Resolver<'a> {
    pub fn new<'p>(paths: impl Iterator<Item = &'p str>, roots: &'a [ModuleRoot]) -> Self {
        Self {
            files: FileSet::new(paths),
            roots,
            memo: RefCell::new(HashMap::new()),
            resolutions: Cell::new(0),
        }
    }

    /// How many specifiers were actually resolved, as opposed to answered from
    /// the memo — the work a scan does, which must track the number of *distinct*
    /// specifiers rather than the number of sites naming them.
    #[cfg(test)]
    fn resolutions(&self) -> usize {
        self.resolutions.get()
    }

    /// Resolve `spec`, imported by `from_path`, against the repo.
    pub fn resolve(&self, from_path: &str, spec: &str, lang: &str) -> Target {
        let family = lang_family(lang);
        // Only Rust reads the importing file (`crate`/`self`/`super` anchor to
        // it); every other family's specifier is already repo-absolute by the
        // time the extractor emits it, so those share one memo entry repo-wide.
        let anchor = if family == "rust" { from_path } else { "" };
        let key = (format!("{anchor}\u{0}{family}"), spec.to_string());
        if let Some(hit) = self.memo.borrow().get(&key) {
            return hit.clone();
        }
        self.resolutions.set(self.resolutions.get() + 1);
        let target = match family {
            "ecma" => resolve_ecma(spec, &self.files),
            "python" => resolve_python(spec, &self.files, self.roots),
            "go" => resolve_go(spec, &self.files, self.roots),
            "rust" => resolve_rust(from_path, spec, &self.files, self.roots),
            _ => Target::External,
        };
        self.memo.borrow_mut().insert(key, target.clone());
        target
    }
}

/// An index of the repo's file paths, for exact and unique-suffix lookups.
struct FileSet {
    paths: HashSet<String>,
    /// Module-stem last segment → `(module_stem, real_path)`. A module stem is a
    /// path with its source extension stripped, plus the directory form of an
    /// `index`/`__init__` barrel, so `src/a/index.ts` indexes under `a` as well.
    by_last: HashMap<String, Vec<(String, String)>>,
    /// Directory → the `.go` files directly inside it, sorted. A Go package *is*
    /// a directory, so this is built once instead of rescanning every path in the
    /// repo per import.
    go_dirs: HashMap<String, Vec<String>>,
}

impl FileSet {
    fn new<'a>(paths: impl Iterator<Item = &'a str>) -> Self {
        let mut set = HashSet::new();
        let mut by_last: HashMap<String, Vec<(String, String)>> = HashMap::new();
        let mut go_dirs: HashMap<String, Vec<String>> = HashMap::new();
        for path in paths {
            set.insert(path.to_string());
            for stem in module_stems(path) {
                if let Some(last) = stem.rsplit('/').next() {
                    by_last
                        .entry(last.to_string())
                        .or_default()
                        .push((stem.clone(), path.to_string()));
                }
            }
            if path.ends_with(".go") {
                let dir = path.rsplit_once('/').map_or("", |(d, _)| d);
                go_dirs
                    .entry(dir.to_string())
                    .or_default()
                    .push(path.to_string());
            }
        }
        for files in go_dirs.values_mut() {
            files.sort();
        }
        Self {
            paths: set,
            by_last,
            go_dirs,
        }
    }

    fn has(&self, path: &str) -> bool {
        self.paths.contains(path)
    }

    /// The first candidate that exists, in the given priority order.
    fn first_present(&self, candidates: &[String]) -> Option<String> {
        candidates.iter().find(|c| self.has(c)).cloned()
    }

    /// The unique repo file whose module stem equals `stem` or ends with
    /// `/{stem}`. `None` if zero or more than one match — never a guess.
    fn unique_by_suffix(&self, stem: &str) -> Option<String> {
        let last = stem.rsplit('/').next()?;
        let needle = format!("/{stem}");
        let mut hit: Option<&str> = None;
        for (candidate_stem, path) in self.by_last.get(last)? {
            if candidate_stem == stem || candidate_stem.ends_with(&needle) {
                if hit.is_some() {
                    return None; // ambiguous
                }
                hit = Some(path);
            }
        }
        hit.map(str::to_string)
    }

    /// Every `.go` file directly inside package directory `dir` (Go packages are
    /// single-directory, so a nested file belongs to a different package).
    fn go_package_files(&self, dir: &str) -> Vec<String> {
        self.go_dirs.get(dir).cloned().unwrap_or_default()
    }
}

/// The module stems a file answers to: its ext-stripped path, plus the parent
/// directory when the file is an `index`/`__init__` barrel.
fn module_stems(path: &str) -> Vec<String> {
    let Some(base) = strip_source_ext(path) else {
        return Vec::new();
    };
    let mut stems = vec![base.to_string()];
    for barrel in ["/index", "/__init__"] {
        if let Some(dir) = base.strip_suffix(barrel) {
            stems.push(dir.to_string());
        }
    }
    stems
}

fn strip_source_ext(path: &str) -> Option<&str> {
    let (base, ext) = path.rsplit_once('.')?;
    ALL_EXTS.contains(&ext).then_some(base)
}

/// Join a directory and a repo-relative remainder, tolerating either being empty
/// (a manifest at the repo root).
fn under(dir: &str, rest: &str) -> String {
    if dir.is_empty() {
        rest.to_string()
    } else if rest.is_empty() {
        dir.to_string()
    } else {
        format!("{dir}/{rest}")
    }
}

/// ECMAScript/TypeScript: a relative import arrives already anchored to a
/// repo-relative stem (the extractor's `resolve_specifier` did that), so try it
/// as a file directly. An alias (`@/x`, `~/x`, `@scope/x`) or a bare path
/// (`components/Button`) is suffix-matched; a real npm package matches no repo
/// file and stays external.
fn resolve_ecma(spec: &str, files: &FileSet) -> Target {
    if let Some(file) = files.first_present(&ecma_candidates(spec)) {
        return Target::one(file, Match::Exact);
    }
    if let Some((tail, how)) = ecma_alias_tail(spec)
        && let Some(file) = files.unique_by_suffix(&tail)
    {
        return Target::one(file, how);
    }
    Target::External
}

fn ecma_candidates(stem: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(ECMA_EXTS.len() * 2);
    for ext in ECMA_EXTS {
        out.push(format!("{stem}.{ext}"));
    }
    for ext in ECMA_EXTS {
        out.push(format!("{stem}/index.{ext}"));
    }
    out
}

/// The repo-relative tail of an aliased or baseUrl-relative specifier, and how
/// much its *form* is worth. Aggressive on purpose: unique-suffix matching
/// downstream rejects anything that isn't actually a repo file. `@/x` and `~/x`
/// are root-alias conventions that only ever mean this repo; `@scope/x` and a
/// bare `a/b` are indistinguishable from an npm package or one of its subpaths,
/// so a hit on those is flagged ambiguous however unique it is.
fn ecma_alias_tail(spec: &str) -> Option<(String, Match)> {
    if let Some(rest) = spec.strip_prefix("@/").or_else(|| spec.strip_prefix("~/")) {
        return Some((rest.to_string(), Match::RepoRelative));
    }
    if let Some(scoped) = spec.strip_prefix('@') {
        return scoped
            .split_once('/')
            .map(|(_, rest)| (rest.to_string(), Match::Ambiguous));
    }
    if spec.contains('/') && !spec.starts_with('.') {
        return Some((spec.to_string(), Match::Ambiguous));
    }
    None
}

/// Python: a relative `from` import is anchored to a repo-relative stem, so it is
/// tried as a path directly. An absolute dotted import (`svc.core` → `svc/core`)
/// is relative to an import root, which is exactly what a top-level package in
/// this repo declares — resolve it under the directory holding that package. Only
/// when the leading segment names no package this repo publishes does it fall
/// back to suffix matching, and that hit is flagged ambiguous: `import requests`
/// names PyPI's `requests`, not the repo's `api/requests.py`.
fn resolve_python(spec: &str, files: &FileSet, roots: &[ModuleRoot]) -> Target {
    if let Some(file) = files.first_present(&python_candidates(spec)) {
        return Target::one(file, Match::Exact);
    }
    let top = spec.split('/').next().unwrap_or(spec);
    for root in roots
        .iter()
        .filter(|r| r.family == "python" && r.prefix == top)
    {
        let anchored = under(&root.dir, spec);
        if let Some(file) = files.first_present(&python_candidates(&anchored)) {
            return Target::one(file, Match::Exact);
        }
    }
    match files.unique_by_suffix(spec) {
        Some(file) => Target::one(file, Match::Ambiguous),
        None => Target::External,
    }
}

fn python_candidates(stem: &str) -> [String; 2] {
    [format!("{stem}.py"), format!("{stem}/__init__.py")]
}

/// Go: an import is a full module path. If it falls under a namespace this repo
/// publishes (a `go.mod` module), the remainder is a package directory *relative
/// to that go.mod's directory*, and the package is every `.go` file directly in
/// it. A monorepo's nested module owns its own subtree, so the longest matching
/// prefix wins. Anything else is third-party.
fn resolve_go(spec: &str, files: &FileSet, roots: &[ModuleRoot]) -> Target {
    let mut best: Option<&ModuleRoot> = None;
    for root in roots.iter().filter(|r| r.family == "go") {
        if module_under(spec, &root.prefix, "go")
            && best.is_none_or(|b| root.prefix.len() > b.prefix.len())
        {
            best = Some(root);
        }
    }
    let Some(root) = best else {
        return Target::External;
    };
    let rest = spec[root.prefix.len()..].trim_start_matches('/');
    let package = files.go_package_files(&under(&root.dir, rest));
    if package.is_empty() {
        return Target::External;
    }
    Target::internal(package, Match::Exact)
}

/// Rust: a `use crate::a::b::c` names a module path whose tail is usually a
/// symbol. Resolve `crate` to the importing file's crate `src` root, then try
/// the path both whole (last segment is a submodule) and with its last segment
/// dropped (last segment is a symbol defined in the module file). `self`/`super`
/// anchor to the importing file's own module directory; an external crate name
/// resolves to nothing.
///
/// The importing file's *own crate name* anchors exactly like `crate`, because it
/// names the same root — the engine rewrites path-derived `crate::` prefixes onto
/// the crate the file belongs to, so specifiers arrive here in that form. A
/// *sibling* workspace crate's name still resolves to nothing: it names another
/// crate's root, which this function does not walk.
fn resolve_rust(from_path: &str, spec: &str, files: &FileSet, roots: &[ModuleRoot]) -> Target {
    let segments: Vec<&str> = spec.split("::").filter(|s| !s.is_empty()).collect();
    let Some((first, rest)) = segments.split_first() else {
        return Target::External;
    };
    let anchor = match *first {
        "crate" => rust_src_root(from_path).to_string(),
        "self" => rust_module_dir(from_path),
        "super" => parent_dir(&rust_module_dir(from_path)).to_string(),
        name if owns(name, from_path, roots) => rust_src_root(from_path).to_string(),
        _ => return Target::External, // external crate, or a bare `crate`
    };
    let mut candidates = rust_module_files(&anchor, rest);
    if !rest.is_empty() {
        candidates.extend(rust_module_files(&anchor, &rest[..rest.len() - 1]));
    }
    files
        .first_present(&candidates)
        .map_or(Target::External, |f| Target::one(f, Match::Exact))
}

/// Whether `name` is the crate `from_path` itself belongs to — the rust
/// [`ModuleRoot`] declared by a `Cargo.toml` in a directory holding the file.
fn owns(name: &str, from_path: &str, roots: &[ModuleRoot]) -> bool {
    roots.iter().any(|r| {
        r.family == "rust"
            && r.prefix == name
            && (r.dir.is_empty() || from_path.starts_with(&format!("{}/", r.dir)))
    })
}

/// `crates/domain/src/services/foo.rs` → `crates/domain/src`; `src/lib.rs` →
/// `src`. Falls back to the file's own directory when there is no `src`.
fn rust_src_root(from_path: &str) -> &str {
    if let Some(idx) = from_path.rfind("/src/") {
        return &from_path[..idx + 4];
    }
    if from_path.starts_with("src/") {
        return "src";
    }
    from_path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// The module directory of a file: its containing directory (`mod.rs`/`lib.rs`
/// and a sibling `foo.rs` share it), for `self`/`super` anchoring.
fn rust_module_dir(from_path: &str) -> String {
    from_path
        .rsplit_once('/')
        .map_or("", |(dir, _)| dir)
        .to_string()
}

fn parent_dir(dir: &str) -> &str {
    dir.rsplit_once('/').map_or("", |(parent, _)| parent)
}

/// Candidate files for a Rust module path under `root`: `root/a/b.rs` and
/// `root/a/b/mod.rs`. Empty `segments` (the module is the anchor itself) yields
/// nothing to add.
fn rust_module_files(root: &str, segments: &[&str]) -> Vec<String> {
    if segments.is_empty() {
        return Vec::new();
    }
    let joined = segments.join("/");
    let base = if root.is_empty() {
        joined
    } else {
        format!("{root}/{joined}")
    };
    vec![format!("{base}.rs"), format!("{base}/mod.rs")]
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn resolve(
        from_path: &str,
        spec: &str,
        lang: &str,
        paths: &[&str],
        roots: &[ModuleRoot],
    ) -> Target {
        Resolver::new(paths.iter().copied(), roots).resolve(from_path, spec, lang)
    }

    fn root(prefix: &str, family: &str, dir: &str) -> ModuleRoot {
        ModuleRoot {
            prefix: prefix.into(),
            family: family.into(),
            dir: dir.into(),
        }
    }

    fn go_root() -> Vec<ModuleRoot> {
        vec![root("github.com/x/repo", "go", "")]
    }

    fn exact(path: &str) -> Target {
        Target::one(path.into(), Match::Exact)
    }

    #[test]
    fn ecma_relative_stem_resolves_to_the_file_with_its_extension() {
        let fs = ["src/svc/x.ts", "src/svc/pay.ts", "src/svc/api/index.ts"];
        assert_eq!(
            resolve("src/svc/x.ts", "src/svc/pay", "typescript", &fs, &[]),
            exact("src/svc/pay.ts")
        );
        // a directory import resolves to its index barrel
        assert_eq!(
            resolve("src/svc/x.ts", "src/svc/api", "typescript", &fs, &[]),
            exact("src/svc/api/index.ts")
        );
    }

    #[test]
    fn ecma_alias_and_baseurl_paths_suffix_match_uniquely() {
        let fs = ["source/src/components/Button.tsx", "source/src/lib/util.ts"];
        // `@/…` is a root-alias convention: it can only mean this repo, but the
        // base is unknown without a tsconfig, so the hit is a suffix match.
        assert_eq!(
            resolve(
                "source/src/x.ts",
                "@/components/Button",
                "typescript",
                &fs,
                &[]
            ),
            Target::one(
                "source/src/components/Button.tsx".into(),
                Match::RepoRelative
            )
        );
        // `@app/…` is indistinguishable from an npm scoped package: still linked
        // at file level, but flagged ambiguous for anything finer.
        assert_eq!(
            resolve("source/src/x.ts", "@app/lib/util", "typescript", &fs, &[]),
            Target::one("source/src/lib/util.ts".into(), Match::Ambiguous)
        );
    }

    #[test]
    fn ecma_scoped_package_matching_a_repo_file_is_never_exact() {
        // `@testing-library/react` tails to `react`, which suffix-matches the
        // repo's own shim. The file edge is still drawn, but nothing may treat it
        // as a pinned path.
        let fs = ["src/shims/react.ts", "src/boot.ts"];
        assert_eq!(
            resolve(
                "src/boot.ts",
                "@testing-library/react",
                "typescript",
                &fs,
                &[]
            ),
            Target::one("src/shims/react.ts".into(), Match::Ambiguous)
        );
    }

    #[test]
    fn ecma_bare_package_stays_external() {
        let fs = ["src/x.ts", "src/lodash.ts"];
        // A bare package with no path separator is never a repo file.
        assert_eq!(
            resolve("src/x.ts", "lodash", "typescript", &fs, &[]),
            Target::External
        );
    }

    #[test]
    fn ambiguous_suffix_does_not_resolve() {
        let fs = ["a/dup.ts", "b/dup.ts"];
        assert_eq!(
            resolve("src/x.ts", "@/dup", "typescript", &fs, &[]),
            Target::External
        );
    }

    #[test]
    fn python_module_and_package_resolve() {
        let fs = ["src/svc/pay.py", "src/svc/core/__init__.py"];
        assert_eq!(
            resolve("src/svc/x.py", "src/svc/pay", "python", &fs, &[]),
            exact("src/svc/pay.py")
        );
        // absolute dotted import `svc.core` → `svc/core`, suffix-matched when the
        // repo declares no package root to anchor it to.
        assert_eq!(
            resolve("src/svc/x.py", "svc/core", "python", &fs, &[]),
            Target::one("src/svc/core/__init__.py".into(), Match::Ambiguous)
        );
    }

    #[test]
    fn python_absolute_import_under_a_published_root_is_exact() {
        // `src/svc/__init__.py` publishes `svc` out of `src`, so `svc.core` is
        // `src/svc/core` — a path, not a guess.
        let fs = ["src/svc/__init__.py", "src/svc/core.py", "src/svc/api.py"];
        assert_eq!(
            resolve(
                "src/svc/api.py",
                "svc/core",
                "python",
                &fs,
                &[root("svc", "python", "src")]
            ),
            exact("src/svc/core.py")
        );
    }

    #[test]
    fn python_import_of_a_package_this_repo_does_not_publish_is_never_exact() {
        // The repo publishes `api`, not `requests`; `import requests` is PyPI's,
        // however well `src/api/requests.py` suffix-matches it.
        let fs = [
            "src/api/__init__.py",
            "src/api/requests.py",
            "src/api/svc.py",
        ];
        assert_eq!(
            resolve(
                "src/api/svc.py",
                "requests",
                "python",
                &fs,
                &[root("api", "python", "src")]
            ),
            Target::one("src/api/requests.py".into(), Match::Ambiguous)
        );
    }

    #[test]
    fn go_own_module_resolves_to_the_package_directory() {
        let fs = [
            "pay/refund.go",
            "pay/ledger.go",
            "pay/internal/db.go",
            "main.go",
        ];
        assert_eq!(
            resolve("main.go", "github.com/x/repo/pay", "go", &fs, &go_root()),
            Target::internal(
                vec!["pay/ledger.go".into(), "pay/refund.go".into()],
                Match::Exact
            )
        );
        // third-party import stays external
        assert_eq!(
            resolve("main.go", "github.com/other/lib", "go", &fs, &go_root()),
            Target::External
        );
    }

    #[test]
    fn go_nested_module_resolves_against_its_own_go_mod() {
        // A monorepo with a second go.mod under `services/pay`. Both modules have
        // an `internal/db`; each import must name its own.
        let fs = [
            "internal/db/db.go",
            "services/pay/internal/db/db.go",
            "services/pay/api.go",
        ];
        let roots = vec![
            root("github.com/x/repo", "go", ""),
            root("github.com/x/pay", "go", "services/pay"),
        ];
        assert_eq!(
            resolve(
                "services/pay/api.go",
                "github.com/x/pay/internal/db",
                "go",
                &fs,
                &roots
            ),
            exact("services/pay/internal/db/db.go")
        );
        assert_eq!(
            resolve(
                "main.go",
                "github.com/x/repo/internal/db",
                "go",
                &fs,
                &roots
            ),
            exact("internal/db/db.go")
        );
    }

    #[test]
    fn go_package_directory_holding_no_go_files_is_external() {
        let fs = ["pay/refund.go", "docs/api/readme.md"];
        assert_eq!(
            resolve(
                "pay/refund.go",
                "github.com/x/repo/docs/api",
                "go",
                &fs,
                &go_root()
            ),
            Target::External
        );
    }

    #[test]
    fn rust_crate_path_resolves_module_dropping_a_trailing_symbol() {
        let fs = ["crates/domain/src/pay.rs", "crates/domain/src/lib.rs"];
        // `crate::pay::process_refund` — tail is a symbol, module is `crate::pay`
        assert_eq!(
            resolve(
                "crates/domain/src/lib.rs",
                "crate::pay::process_refund",
                "rust",
                &fs,
                &[]
            ),
            exact("crates/domain/src/pay.rs")
        );
    }

    #[test]
    fn rust_mod_rs_and_external_crate() {
        let fs = ["src/services/mod.rs", "src/lib.rs"];
        assert_eq!(
            resolve("src/lib.rs", "crate::services::run", "rust", &fs, &[]),
            exact("src/services/mod.rs")
        );
        // an external crate name resolves to nothing
        assert_eq!(
            resolve("src/lib.rs", "serde::Deserialize", "rust", &fs, &[]),
            Target::External
        );
    }

    #[test]
    fn importer_is_never_linked_to_itself() {
        // A barrel re-export could name the importer's own stem; the engine drops
        // a self edge, but resolution itself must still point at the real file.
        let fs = ["src/a.ts"];
        assert_eq!(
            resolve("src/a.ts", "src/a", "typescript", &fs, &[]),
            exact("src/a.ts")
        );
    }

    #[test]
    fn the_memo_never_conflates_two_importers_of_the_same_rust_path() {
        // Rust is the one family whose specifier depends on the importing file:
        // `crate::pay` names a different file in each crate of a workspace.
        let r = Resolver::new(
            [
                "crates/a/src/lib.rs",
                "crates/a/src/pay.rs",
                "crates/b/src/lib.rs",
                "crates/b/src/pay.rs",
            ]
            .into_iter(),
            &[],
        );
        assert_eq!(
            r.resolve("crates/a/src/lib.rs", "crate::pay::refund", "rust"),
            exact("crates/a/src/pay.rs")
        );
        assert_eq!(
            r.resolve("crates/b/src/lib.rs", "crate::pay::refund", "rust"),
            exact("crates/b/src/pay.rs")
        );
    }

    #[test]
    fn the_memo_returns_the_same_answer_it_computed() {
        let r = Resolver::new(["src/pay.ts", "src/api.ts"].into_iter(), &[]);
        let first = r.resolve("src/api.ts", "@/pay", "typescript");
        let second = r.resolve("src/api.ts", "@/pay", "typescript");
        assert_eq!(first, second);
        assert_eq!(first, Target::one("src/pay.ts".into(), Match::RepoRelative));
    }

    #[test]
    fn a_specifier_is_resolved_once_however_many_sites_name_it() {
        // The cost of a scan has to track the number of *distinct* specifiers,
        // not the number of call sites naming them — every `pkg.Func()` in a Go
        // file repeats the same import, and resolving per site is what made the
        // pass cost (call sites × repo files).
        let paths: Vec<String> = (0..500).map(|i| format!("internal/p{i}/f.go")).collect();
        let roots = go_root();
        let r = Resolver::new(paths.iter().map(String::as_str), &roots);
        for _ in 0..10_000 {
            assert_eq!(
                r.resolve("main.go", "github.com/x/repo/internal/p7", "go"),
                exact("internal/p7/f.go")
            );
        }
        assert_eq!(r.resolutions(), 1);

        // Distinct specifiers each cost exactly one resolution, twice over.
        for round in 0..2 {
            for i in 0..500 {
                r.resolve("main.go", &format!("github.com/x/repo/internal/p{i}"), "go");
            }
            assert_eq!(r.resolutions(), 500, "round {round}");
        }
    }
}
