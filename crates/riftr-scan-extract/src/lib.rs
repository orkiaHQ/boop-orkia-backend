//! Per-file symbol and dependency extraction.
//!
//! Each language extractor turns one parsed source file into [`FileFacts`]: the
//! symbols it *produces* (definitions), the modules and symbols it *consumes*
//! (imports and calls). These facts are cross-file-resolution-free — the engine
//! joins them into a graph once every file is parsed.
//!
//! Extraction is hand-written recursive descent over the concrete syntax tree
//! (no tree-sitter `.scm` queries): more code, but full control over what counts
//! as a producer vs a consumer, and easy to extend per language.
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use riftr_scan_model::{LangCoverage, Span, SymbolKind, Visibility};
use riftr_scan_sitter::{Lang, max_depth, parse};
use serde::{Deserialize, Serialize};

#[cfg(any(feature = "typescript", feature = "javascript"))]
mod ecma;
#[cfg(feature = "go")]
mod go;
#[cfg(feature = "python")]
mod py;
#[cfg(feature = "rust")]
mod rust;

/// A source file handed to an extractor.
pub struct SourceFile<'a> {
    pub path: &'a str,
    pub source: &'a str,
}

/// A defined symbol — a producer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolDef {
    pub name: String,
    pub qualified_name: String,
    pub kind: SymbolKind,
    pub visibility: Visibility,
    pub span: Span,
}

/// An import — the file consumes `module`, bound locally as `local`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportRef {
    pub local: String,
    pub module: String,
}

/// A call site — `caller` (a qualified symbol name) consumes `callee`. `module`
/// is the import path the callee was bound from, when known. `is_method` marks a
/// receiver call (`x.foo()`), whose target can't be pinned without type info —
/// the resolver treats those far more conservatively than free-function calls.
/// `on_self` narrows that: the receiver is `this`/`self`, so the callee is a
/// method of the caller's *own* enclosing type — a lexical fact, not inference,
/// which the resolver can pin without any type analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallRef {
    pub caller: String,
    pub callee: String,
    pub module: Option<String>,
    pub is_method: bool,
    #[serde(default)]
    pub on_self: bool,
}

/// An HTTP endpoint this file serves — a network producer. `method` and `path`
/// are raw as written; the model canonicalizes them into a route identity.
/// `handler` is the function the route dispatches to, when it's a plain name.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteDef {
    pub method: String,
    pub path: String,
    pub handler: Option<String>,
    pub span: Span,
}

/// An outbound HTTP call — a network consumer. `path` is the request path with
/// interpolations reduced to `{}`, so it can match a served route's identity.
/// `caller` is the enclosing symbol, when the call sits inside one.
///
/// `host` is the host the URL spelled, lower-cased and without its port, or
/// `None` when the call gave none — a relative path, or a base URL that lives in
/// a variable. It is what keeps a call to a third party from being read as a
/// call to whichever repository happens to serve the same path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpCallRef {
    pub method: String,
    pub path: String,
    pub caller: Option<String>,
    pub span: Span,
    #[serde(default)]
    pub host: Option<String>,
}

/// Everything one file contributes to the graph, before resolution.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct FileFacts {
    pub path: String,
    pub lang: String,
    pub symbols: Vec<SymbolDef>,
    pub imports: Vec<ImportRef>,
    pub calls: Vec<CallRef>,
    #[serde(default)]
    pub routes: Vec<RouteDef>,
    #[serde(default)]
    pub http_calls: Vec<HttpCallRef>,
}

/// Split a raw outbound request URL — interpolations already collapsed to `{}`
/// by the caller — into the host it named, if it named a literal one, and its
/// route path: any `scheme://host` (or protocol-relative `//host`) prefix, any
/// leading interpolated base, and any query or fragment are removed from the
/// path. Returns `None` for a path with no literal segment (e.g. `{}{}`), which
/// can't match a served route.
///
/// A *leading* `{}` is a base URL, not a path segment: clients spell their calls
/// `format!("{base}/v1/sessions")` or `fetch(`${API}/me`)`, where the variable
/// holds the scheme, the host, and sometimes a mount prefix. Keeping it would
/// leave every such call on a route identity (`{}/v1/sessions`) that no served
/// route can equal, so the base is dropped and what remains is matched as the
/// path suffix it is. Interpolations elsewhere are path parameters and stay.
///
/// The host used to be thrown away, which made a route's identity `METHOD
/// /normalized/path` and nothing else. A call to `https://api.stripe.com/v1/
/// charges` and an internal `POST /v1/charges` then minted the *same* node, and
/// the linker read that as a cross-repo network dependency on whoever happens to
/// serve `/v1/charges`. Generic paths (`POST /login`, `GET /users/{}`) paired up
/// services with no relationship at all, and the result was presented as a fact
/// with a weight, next to dependencies derived from published namespaces.
///
/// A host that is only a variable (`${API}/me`) is still `None`: nothing was
/// spelled, so nothing is claimed. That is the case where matching on the path
/// alone is the intended behaviour, and it is by far the common one.
pub(crate) fn split_url(raw: &str) -> Option<(Option<String>, String)> {
    let mut host = None;
    // Scheme and base alternate, so neither strip can be a single pass. Only the
    // *scheme* is interpolated in `` `${protocol}//${host}/items` `` — the
    // authority is still spelled right there — but a leading `{}` hides the
    // `//` from the authority strip, and stripping the base first leaves
    // `//{}/items`, which the authority strip must then see. `{}://{}/items`
    // needs the same two passes in the other order, hence the loop.
    let mut rest = raw;
    loop {
        if let Some(after_scheme) = strip_authority(rest) {
            let (authority, path) = match after_scheme.find('/') {
                Some(i) => (&after_scheme[..i], &after_scheme[i..]),
                None => (after_scheme, "/"),
            };
            // A host built from an interpolation names nothing we can compare;
            // only a literal one is recorded. The port is dropped: it is part of
            // the address, not of the service's identity.
            let literal = authority.split(':').next().unwrap_or(authority);
            if !literal.is_empty() && !literal.contains("{}") {
                host = Some(literal.to_ascii_lowercase());
            }
            // `path` starts with `/`, so nothing below can strip further.
            rest = path;
            break;
        }
        match rest.strip_prefix("{}") {
            Some(after_base) => rest = after_base,
            None => break,
        }
    }
    let path = rest.split(['?', '#']).next().unwrap_or(rest);
    if !path.bytes().any(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    Some((host, path.to_string()))
}

/// What follows the `scheme://` (or protocol-relative `//`) marker that opens a
/// URL's authority, or `None` when `raw` does not open one.
///
/// A bare `://` is listed because the scheme is the part clients interpolate:
/// `` `${scheme}://${host}/x` `` reduces to `{}://{}/x`, and once the leading
/// `{}` is gone what remains still opens an authority.
fn strip_authority(raw: &str) -> Option<&str> {
    ["http://", "https://", "://", "//"]
        .iter()
        .find_map(|marker| raw.strip_prefix(marker))
}

/// The language tags this build has an extractor compiled in for.
///
/// Language support is a cargo feature, so "which languages does this binary
/// speak" is a build-time fact that nothing at runtime could otherwise ask.
/// A build with none of them enabled answers `false` from [`is_supported`] for
/// every file and scans every repository to an empty graph, with no error and
/// nothing skipped — the canonical shape of a scanner that reports a clean run
/// without having looked at anything. The engine refuses to start in that state,
/// and this is what it asks.
pub fn enabled_languages() -> &'static [&'static str] {
    &[
        #[cfg(feature = "rust")]
        "rust",
        #[cfg(feature = "go")]
        "go",
        #[cfg(feature = "typescript")]
        "typescript",
        #[cfg(feature = "javascript")]
        "javascript",
        #[cfg(feature = "python")]
        "python",
    ]
}

/// Whether this path maps to a language an extractor is implemented for.
pub fn is_supported(path: &str) -> bool {
    match Lang::from_path(path) {
        #[cfg(feature = "rust")]
        Some(Lang::Rust) => true,
        #[cfg(feature = "go")]
        Some(Lang::Go) => true,
        #[cfg(feature = "typescript")]
        Some(Lang::TypeScript | Lang::Tsx) => true,
        #[cfg(feature = "javascript")]
        Some(Lang::JavaScript) => true,
        #[cfg(feature = "python")]
        Some(Lang::Python) => true,
        _ => false,
    }
}

// ── limits ───────────────────────────────────────────────────────────────────

/// Bounds an extractor refuses to cross, because crossing them costs the whole
/// process rather than one file.
///
/// Both are resource guards on untrusted input: a repository is not a trusted
/// document, and a single generated or hostile file must not be able to abort a
/// scan of hundreds of repositories.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Deepest syntax nesting an extractor will walk. Beyond it the file is
    /// refused: the walks are recursive, and Rust cannot catch a blown stack.
    pub max_depth: usize,
    /// Largest source file, in bytes, handed to a parser. tree-sitter's tree runs
    /// roughly an order of magnitude larger than the source it came from.
    pub max_file_bytes: u64,
}

/// 500 levels of nesting; hand-written code in any of these languages sits one to
/// two orders of magnitude below it, while the depth at which a rayon worker's
/// 2 MiB stack gives out is a few thousand.
pub const DEFAULT_MAX_DEPTH: usize = 500;
/// 2 MiB per file. Larger source files are generated — bundles, data tables,
/// vendored blobs — and contribute nothing a dependency graph wants.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_depth: DEFAULT_MAX_DEPTH,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }
}

/// Why a file the scan listed produced no facts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Skipped {
    /// No extractor is enabled for this file's language. Not a failure — the
    /// caller filtered on [`is_supported`] and simply gets nothing here.
    Unsupported,
    /// Nested past [`Limits::max_depth`]; `depth` stops one past the limit.
    TooDeep { depth: usize, limit: usize },
    /// Larger than [`Limits::max_file_bytes`].
    TooLarge { bytes: u64, limit: u64 },
    /// The grammar produced no tree at all.
    Unparsable,
    /// Listed in the tree, but its content never arrived: a path whose bytes are
    /// not valid UTF-8 and so cannot be asked for verbatim, a batch truncated
    /// before this record, an object that stopped being readable. The file exists
    /// and was not analysed, which is worth exactly as much as saying so.
    Unreadable,
}

impl std::fmt::Display for Skipped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Skipped::Unsupported => write!(f, "no extractor for this language"),
            Skipped::TooDeep { depth, limit } => write!(
                f,
                "syntax nested deeper than {limit} levels (measured at least {depth})"
            ),
            Skipped::TooLarge { bytes, limit } => {
                write!(f, "{bytes} bytes exceeds the {limit}-byte file limit")
            }
            Skipped::Unparsable => write!(f, "the grammar produced no parse tree"),
            Skipped::Unreadable => write!(
                f,
                "listed in the tree but its content could not be read back"
            ),
        }
    }
}

/// Bumped whenever extraction changes what it produces from unchanged bytes.
///
/// [`FileFacts`] is cached under (path, blob oid) on the premise that it is a
/// pure function of them — but it is a pure function of them *and of this code*.
/// Adding Rust outbound-HTTP detection changed what the same bytes yield, and
/// without this in the cache key an upgraded binary reads back facts produced by
/// an extractor that never looked for HTTP calls, then prints a coverage table
/// promising it did. Folding the version in makes such an entry a miss.
///
/// `3`: Go self-calls now carry `on_self`, ECMAScript emits declarations nested
/// in blocks, namespaces and class fields, and `HttpCallRef` records the literal
/// host a URL spelled. All three change what the same bytes yield.
///
/// `4`: ECMAScript wrapper detection and verb resolution both changed. The
/// path-shape guard is back on `client_url_arg`, so functions that merely call
/// `x.get(param)` are no longer wrappers and emit no call at all; the verb now
/// follows a three-level precedence (call-site options object, then the
/// wrapper's fixed method, then a bare verb argument), so the same call site
/// can yield a different method than it did; a bare verb is only read from
/// argument 0 when the wrapper forwards its path at index 1; and an
/// interpolated scheme is re-parsed after the leading `{}` is stripped, which
/// changes the host and route path recorded. Every one of them changes the
/// facts read out of unchanged bytes, and a cache keyed on `3` would serve the
/// old ones to a binary that reports the new behaviour.
///
/// `5`: ECMAScript verb resolution is read from the wrapper's body instead of
/// from a fixed precedence order, and every source moves. A verb the wrapper
/// fixes structurally — an `axios.<verb>` callee, or a `method` literal no
/// spread follows — is no longer overridable by a call site's options object, so
/// `axios.delete` wrappers yield `DELETE` again and `{ ...init, method: 'POST' }`
/// wrappers `POST`. A call-site options object is read only at the argument the
/// wrapper forwards as options, so a payload's own `method` field is no longer
/// the request's method. And a bare verb literal is read only at the parameter
/// the wrapper binds into `method`, so `atRef('HEAD', …)` is a `GET` while
/// `request(path, method)` gains the `DELETE` the positional rule refused. Each
/// one changes the method recorded for unchanged bytes, and a method is half a
/// route's identity — a cache keyed on `4` would serve the old verbs to a binary
/// that matches on the new ones.
///
/// `6`: an ECMAScript wrapper's options argument is recognized through the
/// guards that leave the value whole. `5` matched two literal shapes — an
/// argument that *is* an identifier, or a spread whose operand *is* one — so
/// every wrapper that guards its optional `init` (`{ ...(init ?? {}) }`,
/// `{ ...(opts || {}) }`, `{ ...(init as RequestInit) }`, `{ ...init! }`,
/// `fetch(url, init ?? {})`, `Object.assign({}, init)`) forwarded no options at
/// all, and every call site through one collapsed to `GET`. Those wrappers now
/// carry the call site's method again, which changes the verb recorded for
/// unchanged bytes — and a method is half a route's identity, so a cache keyed
/// on `5` would serve the collapsed `GET`s to a binary that publishes the real
/// verbs.
pub const EXTRACTOR_VERSION: &str = "6";

/// Extract dependency facts from a file, or the reason it was refused.
///
/// Both guards live here rather than in each language module so no extractor can
/// forget one: the size check runs before a parser ever sees the bytes, and the
/// depth check before any recursive walk starts. What the guards protect is the
/// *scan*, not the file — a refused file is reported, and the other files, and
/// the other repositories, carry on.
pub fn extract(file: &SourceFile, limits: Limits) -> Result<FileFacts, Skipped> {
    let lang = Lang::from_path(file.path).ok_or(Skipped::Unsupported)?;
    if !is_supported(file.path) {
        return Err(Skipped::Unsupported);
    }
    let bytes = file.source.len() as u64;
    if bytes > limits.max_file_bytes {
        return Err(Skipped::TooLarge {
            bytes,
            limit: limits.max_file_bytes,
        });
    }
    let tree = parse(file.source, lang).ok_or(Skipped::Unparsable)?;
    let depth = max_depth(tree.root_node(), limits.max_depth);
    if depth > limits.max_depth {
        return Err(Skipped::TooDeep {
            depth,
            limit: limits.max_depth,
        });
    }
    Ok(match lang {
        #[cfg(feature = "rust")]
        Lang::Rust => rust::extract(file, &tree),
        #[cfg(feature = "go")]
        Lang::Go => go::extract(file, &tree),
        #[cfg(feature = "typescript")]
        lang @ (Lang::TypeScript | Lang::Tsx) => ecma::extract(file, lang, &tree),
        #[cfg(feature = "javascript")]
        Lang::JavaScript => ecma::extract(file, Lang::JavaScript, &tree),
        #[cfg(feature = "python")]
        Lang::Python => py::extract(file, &tree),
        // Catch-all for languages behind other cargo features; unreachable when
        // only `rust` is enabled, which is fine — it activates as they land.
        #[allow(unreachable_patterns)]
        _ => return Err(Skipped::Unsupported),
    })
}

// ── coverage ─────────────────────────────────────────────────────────────────

/// Every fact category the graph counts.
const CATEGORIES: [&str; 5] = ["symbols", "imports", "calls", "routes", "http_calls"];

/// What this build's extractor for `lang` actually detects.
///
/// Categories are counted per graph, so one an extractor never populates reports
/// the same `0` a repository with none of them reports — a silence that reads as
/// coverage. Stating the gap per language is what keeps `calls_http 0` honest.
///
/// `namespaced_symbols` is left `false` here and answered by the caller, which is
/// the only place that knows: whether a symbol identity is namespace-rooted
/// depends on what the *scanned repository* publishes, not on its language.
///
/// `None` for a language this build has no extractor for.
pub fn coverage(lang: &str) -> Option<LangCoverage> {
    // (categories implemented, routing/HTTP libraries recognized)
    let (detects, libraries): (&[&str], &[&str]) = match lang {
        #[cfg(feature = "rust")]
        "rust" => (&CATEGORIES, &["axum", "reqwest", "ureq"]),
        #[cfg(feature = "go")]
        "go" => (&CATEGORIES, &["net/http", "gin", "chi", "echo"]),
        #[cfg(feature = "typescript")]
        "typescript" | "tsx" => (&CATEGORIES, &["fetch", "axios", "express", "nestjs"]),
        #[cfg(feature = "javascript")]
        "javascript" => (&CATEGORIES, &["fetch", "axios", "express", "nestjs"]),
        #[cfg(feature = "python")]
        "python" => (&CATEGORIES, &["requests", "httpx", "flask", "fastapi"]),
        _ => return None,
    };
    Some(LangCoverage {
        lang: lang.to_string(),
        detects: detects.iter().map(|s| s.to_string()).collect(),
        missing: CATEGORIES
            .iter()
            .filter(|c| !detects.contains(c))
            .map(|s| s.to_string())
            .collect(),
        libraries: libraries.iter().map(|s| s.to_string()).collect(),
        namespaced_symbols: false,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod url_tests {
    use super::*;

    /// Just the path, for the assertions that are only about path cleanup.
    fn clean_url_path_for_test(raw: &str) -> Option<String> {
        split_url(raw).map(|(_, path)| path)
    }

    #[test]
    fn strips_scheme_host_query_and_fragment() {
        assert_eq!(
            clean_url_path_for_test("https://api.example.com/pay/charge?x=1#f"),
            Some("/pay/charge".to_string())
        );
        assert_eq!(
            clean_url_path_for_test("//cdn.example.com/assets"),
            Some("/assets".to_string())
        );
    }

    #[test]
    fn a_leading_interpolation_is_a_base_url_and_is_dropped() {
        // `format!("{backend}/v1/sessions")` and `` `${API}/me` `` — the variable
        // holds scheme+host (and sometimes a mount prefix), so what remains is
        // the path the server can be asked for.
        assert_eq!(
            clean_url_path_for_test("{}/v1/sessions"),
            Some("/v1/sessions".to_string())
        );
        // `format!("{scheme}{host}/graphql")` — several leading interpolations
        // are still just a base.
        assert_eq!(
            clean_url_path_for_test("{}{}/graphql"),
            Some("/graphql".to_string())
        );
    }

    #[test]
    fn an_interpolated_scheme_still_reaches_the_authority() {
        // `` fetch(`${protocol}//${host}/api/v1/items`) `` and
        // `format!("{scheme}://{host}/graphql")`. The leading `{}` hides the
        // authority marker from the first strip; once it is gone the marker is
        // there, and what follows it is a host — not a path. Returning
        // `//{}/api/v1/items` as the path would mint a route node for an
        // endpoint no server declares, and lose the real call.
        assert_eq!(
            split_url("{}//{}/api/v1/items"),
            Some((None, "/api/v1/items".to_string()))
        );
        assert_eq!(
            split_url("{}://{}/graphql"),
            Some((None, "/graphql".to_string()))
        );
        // The host is still recorded when the scheme is the only variable part.
        assert_eq!(
            split_url("{}://api.stripe.com/v1/charges"),
            Some((
                Some("api.stripe.com".to_string()),
                "/v1/charges".to_string()
            ))
        );
    }

    #[test]
    fn interpolations_inside_the_path_are_parameters_and_stay() {
        assert_eq!(
            clean_url_path_for_test("{}/orgs/{}/members"),
            Some("/orgs/{}/members".to_string())
        );
    }

    #[test]
    fn a_literal_host_is_kept_and_a_variable_one_is_not() {
        // The host is what separates a call to a third party from a call to a
        // sibling service that happens to serve the same path. Keeping it is not
        // optional information: `https://api.stripe.com/v1/charges` and an
        // internal `POST /v1/charges` used to be the same route identity.
        assert_eq!(
            split_url("https://api.stripe.com/v1/charges"),
            Some((
                Some("api.stripe.com".to_string()),
                "/v1/charges".to_string()
            ))
        );
        // Case and port belong to the address, not to the service's identity.
        assert_eq!(
            split_url("http://Billing:8080/v1/charges"),
            Some((Some("billing".to_string()), "/v1/charges".to_string()))
        );
        // Protocol-relative URLs name a host too.
        assert_eq!(
            split_url("//cdn.example.com/assets"),
            Some((Some("cdn.example.com".to_string()), "/assets".to_string()))
        );
        // A base URL that lives in a variable spells no host, so none is claimed
        // — the common case, and the one route matching exists for.
        assert_eq!(
            split_url("{}/v1/sessions"),
            Some((None, "/v1/sessions".to_string()))
        );
        assert_eq!(
            split_url("https://{}/v1/sessions"),
            Some((None, "/v1/sessions".to_string()))
        );
        assert_eq!(
            split_url("/v1/sessions"),
            Some((None, "/v1/sessions".to_string()))
        );
    }

    #[test]
    fn a_url_with_no_literal_segment_is_not_a_route() {
        // Nothing survives the base, so there is no path to match a route on.
        assert_eq!(clean_url_path_for_test("{}{}"), None);
        assert_eq!(clean_url_path_for_test("{}/"), None);
    }
}

#[cfg(all(test, feature = "rust"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod guard_tests {
    use super::*;

    /// `fn f() { let _ = ((((…1…)))) ; }` — the shape that aborts a process when
    /// walked recursively without a bound.
    fn nested(depth: usize) -> String {
        format!(
            "fn f() {{ let _ = {}1{}; }}",
            "(".repeat(depth),
            ")".repeat(depth)
        )
    }

    #[test]
    fn a_file_nested_past_the_limit_is_refused_not_fatal() {
        // 10 000 levels: measured to abort the process on `main` at ~8–12 k on a
        // main thread, and around 2–3 k on a rayon worker's smaller stack. The
        // point of this test is that it *returns*.
        let source = nested(10_000);
        let err = extract(
            &SourceFile {
                path: "src/deep.rs",
                source: &source,
            },
            Limits::default(),
        )
        .expect_err("a file this deep must be refused");
        match err {
            Skipped::TooDeep { depth, limit } => {
                assert_eq!(limit, DEFAULT_MAX_DEPTH);
                assert!(depth > limit);
            }
            other => panic!("expected TooDeep, got {other:?}"),
        }
    }

    #[test]
    fn nesting_within_the_limit_still_extracts() {
        // The guard must refuse pathological files, not ordinary ones: a file
        // nested to just under the limit is extracted as usual.
        let source = nested(DEFAULT_MAX_DEPTH / 4);
        let facts = extract(
            &SourceFile {
                path: "src/ok.rs",
                source: &source,
            },
            Limits::default(),
        )
        .expect("a file inside the limit extracts");
        assert!(facts.symbols.iter().any(|s| s.name == "f"));
    }

    #[test]
    fn a_file_past_the_byte_limit_is_refused_before_it_is_parsed() {
        let source = format!("// {}\npub fn f() {{}}", "x".repeat(4096));
        let limits = Limits {
            max_file_bytes: 1024,
            ..Limits::default()
        };
        let err = extract(
            &SourceFile {
                path: "src/big.rs",
                source: &source,
            },
            limits,
        )
        .expect_err("an oversized file must be refused");
        assert!(matches!(err, Skipped::TooLarge { limit: 1024, .. }));
    }

    #[test]
    fn coverage_accounts_for_every_category_and_defers_symbol_identity() {
        let rust = coverage("rust").expect("rust is built in");
        assert!(rust.detects.contains(&"http_calls".to_string()));
        assert!(rust.libraries.contains(&"reqwest".to_string()));

        // Every category is either claimed or disclaimed — a category that
        // appeared in neither list would be the silence this table exists to
        // remove.
        let mut accounted: Vec<&String> = rust.detects.iter().chain(rust.missing.iter()).collect();
        accounted.sort();
        let mut all: Vec<String> = CATEGORIES.iter().map(|s| s.to_string()).collect();
        all.sort();
        assert_eq!(accounted, all.iter().collect::<Vec<_>>());

        // Symbol identity is not a property of the language: it depends on what
        // the scanned repository publishes, so this table must not claim it. The
        // engine fills it in per repo, and the engine's tests hold it to that.
        assert!(!rust.namespaced_symbols);
        assert!(coverage("cobol").is_none());
    }
}
