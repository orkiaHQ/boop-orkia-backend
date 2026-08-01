//! Source-visible link extraction from a pull request's title, body, and branch
//! names. Everything here is textual and deterministic — no network, no LLM. A
//! reference is only trusted downstream when it resolves to exactly one target,
//! so this module just surfaces candidates; disambiguation lives in the engine.

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

/// An `owner/repo#number` reference parsed out of free text or a URL.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ref {
    pub full_name: String,
    pub number: u64,
}

impl Ref {
    pub fn external_id(&self) -> String {
        format!("{}#{}", self.full_name, self.number)
    }
}

/// Lazily compile a pattern, caching either the regex or `None` if it is invalid
/// (never, for our literals — but the crate forbids `unwrap`/`expect`).
fn compiled<'a>(cell: &'a OnceLock<Option<Regex>>, pattern: &str) -> Option<&'a Regex> {
    cell.get_or_init(|| Regex::new(pattern).ok()).as_ref()
}

/// GitHub pull-request URLs in `text` (`github.com/owner/repo/pull/123`).
pub fn pull_urls(text: &str) -> HashSet<Ref> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = compiled(
        &RE,
        r"(?i)https?://github\.com/([a-z0-9_.-]+)/([a-z0-9_.-]+)/pull/(\d+)",
    ) else {
        return HashSet::new();
    };
    captures_to_refs(re, text)
}

/// GitHub issue URLs in `text` (`github.com/owner/repo/issues/123`).
pub fn issue_urls(text: &str) -> HashSet<Ref> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = compiled(
        &RE,
        r"(?i)https?://github\.com/([a-z0-9_.-]+)/([a-z0-9_.-]+)/issues/(\d+)",
    ) else {
        return HashSet::new();
    };
    captures_to_refs(re, text)
}

/// Cross-repo `owner/repo#123` shorthand references.
pub fn qualified_refs(text: &str) -> HashSet<Ref> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = compiled(&RE, r"(?i)\b([a-z0-9_.-]+)/([a-z0-9_.-]+)#(\d+)\b") else {
        return HashSet::new();
    };
    captures_to_refs(re, text)
}

/// Same-repo issue/PR numbers introduced by a relation keyword (`closes #12`,
/// `depends on #7`). Lines without such a keyword are ignored so that stray
/// `#123` mentions in prose don't manufacture links.
pub fn related_local_numbers(text: &str) -> HashSet<u64> {
    static RELATION: OnceLock<Option<Regex>> = OnceLock::new();
    static NUMBER: OnceLock<Option<Regex>> = OnceLock::new();
    let relation = compiled(
        &RELATION,
        r"(?i)\b(close[sd]?|fix(e[sd])?|resolve[sd]?|relates?|refs?|references?|issue|depends?\s+on|blocked\s+by|part\s+of|stacked\s+on|after)\b",
    );
    let number = compiled(&NUMBER, r"#(\d+)");
    let (Some(relation), Some(number)) = (relation, number) else {
        return HashSet::new();
    };
    text.lines()
        .filter(|line| relation.is_match(line))
        .flat_map(|line| number.captures_iter(line))
        .filter_map(|c| c.get(1)?.as_str().parse().ok())
        .collect()
}

/// Same-repo numbers a PR declares itself *downstream* of (`depends on #7`,
/// `blocked by #7`, `stacked on #7`, `after #7`). The referenced artifact is a
/// prerequisite, which orients the dependency edge for the review order.
pub fn directional_upstream_numbers(text: &str) -> HashSet<u64> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = compiled(
        &RE,
        r"(?i)\b(?:depends?\s+on|blocked\s+by|stacked\s+on|after)\b[^\n#]*#(\d+)",
    ) else {
        return HashSet::new();
    };
    re.captures_iter(text)
        .filter_map(|c| c.get(1)?.as_str().parse().ok())
        .collect()
}

/// Qualified or URL-form PR references on a line that explicitly declares the
/// current PR downstream of them.
pub fn directional_upstream_refs(text: &str) -> HashSet<Ref> {
    static RELATION: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(relation) = compiled(
        &RELATION,
        r"(?i)\b(?:depends?\s+on|blocked\s+by|stacked\s+on|after)\b",
    ) else {
        return HashSet::new();
    };
    text.lines()
        .filter(|line| relation.is_match(line))
        .flat_map(|line| pull_urls(line).into_iter().chain(qualified_refs(line)))
        .collect()
}

/// Same-repository references that are explicitly labelled as a pull request.
/// Bare `#12` remains ambiguous and is left to issue/dependency extractors.
pub fn local_pull_numbers(text: &str) -> HashSet<u64> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = compiled(&RE, r"(?i)\b(?:pr|pull\s+request)\s*#(\d+)\b") else {
        return HashSet::new();
    };
    re.captures_iter(text)
        .filter_map(|capture| capture.get(1)?.as_str().parse().ok())
        .collect()
}

/// Numeric tokens embedded in a branch name (`4647_survey-building`), used as a
/// last-resort issue link when the number resolves uniquely.
pub fn branch_numbers(branch: &str) -> HashSet<u64> {
    branch
        .split(['/', '_', '-', '.'])
        .filter(|token| token.len() >= 3 && token.bytes().all(|b| b.is_ascii_digit()))
        .filter_map(|token| token.parse().ok())
        .collect()
}

/// Source-file paths mentioned in `text` (`crates/guardian/src/tokens.rs`). Only
/// path-like tokens (a directory separator plus a short extension) are returned,
/// so downstream code can intersect them with another PR's touched files.
pub fn source_paths(text: &str) -> HashSet<String> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = compiled(&RE, r"(?i)\b([a-z0-9_.-]+/[a-z0-9_./-]+\.[a-z0-9]{1,5})\b") else {
        return HashSet::new();
    };
    re.captures_iter(text)
        .filter_map(|c| c.get(1).map(|m| m.as_str().to_owned()))
        .collect()
}

fn captures_to_refs(re: &Regex, text: &str) -> HashSet<Ref> {
    re.captures_iter(text)
        .filter_map(|c| {
            Some(Ref {
                full_name: format!("{}/{}", c.get(1)?.as_str(), c.get(2)?.as_str()),
                number: c.get(3)?.as_str().parse().ok()?,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_pull_and_issue_urls() {
        let text = "impl in https://github.com/acme/api/pull/12, task https://github.com/acme/tasks/issues/9";
        assert!(pull_urls(text).contains(&Ref {
            full_name: "acme/api".into(),
            number: 12
        }));
        assert!(issue_urls(text).contains(&Ref {
            full_name: "acme/tasks".into(),
            number: 9
        }));
    }

    #[test]
    fn related_numbers_require_a_keyword() {
        assert!(related_local_numbers("Closes #42").contains(&42));
        assert!(related_local_numbers("depends on #7").contains(&7));
        assert!(related_local_numbers("see line #99 for context").is_empty());
    }

    #[test]
    fn branch_numbers_need_three_digits() {
        assert!(branch_numbers("4647_survey-building").contains(&4647));
        assert!(branch_numbers("feature/api").is_empty());
    }

    #[test]
    fn source_paths_need_a_separator_and_extension() {
        let paths = source_paths("touches crates/guardian/src/tokens.rs and README");
        assert!(paths.contains("crates/guardian/src/tokens.rs"));
        assert_eq!(paths.len(), 1);
    }

    #[test]
    fn explicit_local_pull_references_are_not_confused_with_bare_issues() {
        assert_eq!(local_pull_numbers("See PR #42"), HashSet::from([42]));
        assert_eq!(
            local_pull_numbers("Follow pull request #7"),
            HashSet::from([7])
        );
        assert!(local_pull_numbers("Closes #42").is_empty());
    }

    #[test]
    fn qualified_dependencies_keep_their_repository() {
        assert!(
            directional_upstream_refs(
                "Depends on https://github.com/acme/api/pull/12 and acme/web#9"
            )
            .contains(&Ref {
                full_name: "acme/api".into(),
                number: 12,
            })
        );
        assert!(
            directional_upstream_refs("Depends on acme/web#9").contains(&Ref {
                full_name: "acme/web".into(),
                number: 9,
            })
        );
    }
}
