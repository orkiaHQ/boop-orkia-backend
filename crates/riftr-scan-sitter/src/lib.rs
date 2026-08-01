//! Shared tree-sitter base for riftr-scan.
//!
//! Owns the tree-sitter runtime and every language grammar behind a cargo
//! feature, so consumers enable only the languages they need and the single
//! `links = "tree-sitter"` native library can never conflict across the graph.
//! Parse failures and non-UTF-8 never panic — they return `None`/`""`.
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

pub use tree_sitter::{self, Language, Node, Parser, Point, Tree};

/// A source language riftr-scan can parse. Each variant is gated on the cargo
/// feature that pulls in its grammar.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Lang {
    #[cfg(feature = "rust")]
    Rust,
    #[cfg(feature = "typescript")]
    TypeScript,
    #[cfg(feature = "typescript")]
    Tsx,
    #[cfg(feature = "javascript")]
    JavaScript,
    #[cfg(feature = "python")]
    Python,
    #[cfg(feature = "go")]
    Go,
}

impl Lang {
    /// Pick a language from a file path by extension, or `None` if the extension
    /// maps to no enabled grammar.
    pub fn from_path(path: &str) -> Option<Lang> {
        let ext = path.rsplit('.').next()?;
        match ext {
            #[cfg(feature = "rust")]
            "rs" => Some(Lang::Rust),
            #[cfg(feature = "typescript")]
            "tsx" => Some(Lang::Tsx),
            #[cfg(feature = "typescript")]
            "ts" | "mts" | "cts" => Some(Lang::TypeScript),
            #[cfg(feature = "javascript")]
            "js" | "jsx" | "mjs" | "cjs" => Some(Lang::JavaScript),
            #[cfg(feature = "python")]
            "py" | "pyi" => Some(Lang::Python),
            #[cfg(feature = "go")]
            "go" => Some(Lang::Go),
            _ => None,
        }
    }

    /// The tree-sitter grammar backing this language.
    pub fn grammar(self) -> Language {
        match self {
            #[cfg(feature = "rust")]
            Lang::Rust => tree_sitter_rust::LANGUAGE.into(),
            #[cfg(feature = "typescript")]
            Lang::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            #[cfg(feature = "typescript")]
            Lang::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            #[cfg(feature = "javascript")]
            Lang::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            #[cfg(feature = "python")]
            Lang::Python => tree_sitter_python::LANGUAGE.into(),
            #[cfg(feature = "go")]
            Lang::Go => tree_sitter_go::LANGUAGE.into(),
        }
    }

    /// A short, stable tag for this language (used in graph node metadata).
    pub fn tag(self) -> &'static str {
        match self {
            #[cfg(feature = "rust")]
            Lang::Rust => "rust",
            #[cfg(feature = "typescript")]
            Lang::TypeScript => "typescript",
            #[cfg(feature = "typescript")]
            Lang::Tsx => "tsx",
            #[cfg(feature = "javascript")]
            Lang::JavaScript => "javascript",
            #[cfg(feature = "python")]
            Lang::Python => "python",
            #[cfg(feature = "go")]
            Lang::Go => "go",
        }
    }
}

/// Parse `source` with `lang`'s grammar. Returns `None` if the grammar fails to
/// load or the parse yields no tree.
pub fn parse(source: &str, lang: Lang) -> Option<Tree> {
    let mut parser = Parser::new();
    parser.set_language(&lang.grammar()).ok()?;
    parser.parse(source, None)
}

/// The deepest nesting under `root`, measured **iteratively** with a cursor and
/// abandoned as soon as it passes `cap` (so the answer is `cap + 1` for anything
/// deeper, and a pathological file costs `O(cap)` rather than `O(nodes)`).
///
/// tree-sitter builds its tree without recursing, so it survives nesting the
/// extractors cannot: those are hand-written recursive descent, and in Rust a
/// blown stack is not catchable — the runtime aborts the whole process, taking
/// every other repository in a parallel scan with it. Every extractor walks
/// children of the tree, so its recursion is bounded by this depth; measuring it
/// once up front is what lets a file be refused instead of fatal.
pub fn max_depth(root: Node, cap: usize) -> usize {
    let mut cursor = root.walk();
    let mut depth = 0usize;
    let mut deepest = 0usize;
    loop {
        if depth > deepest {
            deepest = depth;
            if deepest > cap {
                return deepest;
            }
        }
        if cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        // A leaf: climb to the nearest ancestor that still has a sibling left.
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if depth == 0 || !cursor.goto_parent() {
                return deepest;
            }
            depth -= 1;
        }
    }
}

/// The UTF-8 source text a node spans, or `""` if it isn't valid UTF-8.
pub fn node_text<'a>(node: Node, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

/// The text of a named field on `node`, owned, or `None` if the field is absent.
pub fn field_text(node: Node, field: &str, src: &[u8]) -> Option<String> {
    node.child_by_field_name(field)
        .map(|n| node_text(n, src).to_string())
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn from_path_maps_enabled_extensions() {
        #[cfg(feature = "rust")]
        assert_eq!(Lang::from_path("src/lib.rs"), Some(Lang::Rust));
        assert_eq!(Lang::from_path("README.md"), None);
        assert_eq!(Lang::from_path("no_extension"), None);
    }

    #[cfg(feature = "rust")]
    #[test]
    fn parse_rust_yields_a_tree() {
        let tree = parse("fn main() {}", Lang::Rust).expect("parses");
        assert_eq!(tree.root_node().kind(), "source_file");
    }

    #[cfg(feature = "rust")]
    #[test]
    fn max_depth_measures_nesting_without_recursing() {
        let shallow = parse("fn main() {}", Lang::Rust).expect("parses");
        let flat = max_depth(shallow.root_node(), 1000);
        assert!(
            flat > 0 && flat < 20,
            "hand-written code is shallow: {flat}"
        );

        // 10 000 nested parentheses: the very shape that aborts the process when
        // walked recursively. Measuring it must merely return a number.
        let src = format!(
            "fn f() {{ let _ = {}1{}; }}",
            "(".repeat(10_000),
            ")".repeat(10_000)
        );
        let deep = parse(&src, Lang::Rust).expect("parses");
        assert_eq!(
            max_depth(deep.root_node(), 500),
            501,
            "stops one past the cap"
        );
        assert!(max_depth(deep.root_node(), 100_000) > 9_000);
    }
}
