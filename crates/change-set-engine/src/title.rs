//! Deriving a change set's title, and being honest about how weak that guess is.
//!
//! A branch slug shown raw (`Feat/rbac abac`, `Dev`) makes the list read like a
//! scraper's output. The cascade below takes the first match, strongest first,
//! and records which level produced the title so the UI can flag a weak one:
//!
//! 1. **Issue** — a single shared issue/epic anchors the group; its title wins.
//! 2. **Common prefix** — a shared leading phrase across the PR titles, at least
//!    three significant tokens after dropping a conventional-commit prefix.
//! 3. **Dominant PR** — the title of the group's largest PR (most files touched,
//!    a stand-in for `volume` until the shape signal is wired in here).
//! 4. **Branch** — the dominant PR's head branch, humanised. The weakest guess,
//!    marked as such in the UI.
//!
//! A manual override (rank 0 of the spec's cascade) is not decided here: it lives
//! in the persisted row and is reconciled by the write path, so this function
//! stays pure and only ever produces the four derived sources.

use std::collections::HashMap;

use super::Artifact;

/// Which cascade level produced a change set's title.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TitleSource {
    Issue,
    CommonPrefix,
    DominantPr,
    Branch,
    /// A human edit, applied by the write path, never by [`derive_title`].
    Manual,
}

impl TitleSource {
    pub fn as_str(self) -> &'static str {
        match self {
            TitleSource::Issue => "ISSUE",
            TitleSource::CommonPrefix => "COMMON_PREFIX",
            TitleSource::DominantPr => "DOMINANT_PR",
            TitleSource::Branch => "BRANCH",
            TitleSource::Manual => "MANUAL",
        }
    }
}

/// The minimum number of shared leading tokens for a common prefix to be a title.
const MIN_PREFIX_TOKENS: usize = 3;

/// Branch-name type segments dropped when humanising a slug.
const BRANCH_TYPES: &[&str] = &[
    "feat", "feature", "fix", "bugfix", "hotfix", "chore", "refactor", "docs", "test", "ci",
];

/// Run the cascade over a group's issues and its PRs in review order.
pub fn derive_title(
    issues: &[&Artifact],
    order: &[String],
    by_key: &HashMap<String, &Artifact>,
) -> (String, TitleSource) {
    if issues.len() == 1 {
        return (issues[0].title.clone(), TitleSource::Issue);
    }

    let pulls: Vec<&Artifact> = order
        .iter()
        .filter_map(|k| by_key.get(k).copied())
        .collect();

    if let Some(prefix) = common_title_prefix(&pulls) {
        return (prefix, TitleSource::CommonPrefix);
    }

    if let Some(dominant) = dominant_pull(&pulls) {
        if !dominant.title.trim().is_empty() {
            return (dominant.title.clone(), TitleSource::DominantPr);
        }
        if let Some(head) = dominant.head_ref.as_deref() {
            let humanised = humanize_branch(head);
            if !humanised.is_empty() {
                return (humanised, TitleSource::Branch);
            }
        }
    }

    (String::new(), TitleSource::Branch)
}

/// Drop a leading `type:`/`type(scope):` conventional-commit prefix, preserving
/// the original case of the rest (the colon form only — `feat/x` is a slug).
fn strip_cc_prefix(s: &str) -> &str {
    let s = s.trim();
    let Some((head, rest)) = s.split_once(':') else {
        return s;
    };
    let type_token = head.split_once('(').map(|(t, _)| t).unwrap_or(head);
    if !type_token.is_empty()
        && type_token
            .chars()
            .all(|c| c.is_ascii_alphabetic() || c == '!')
    {
        rest.trim()
    } else {
        s
    }
}

/// The shared leading phrase across every PR title, if it runs at least
/// [`MIN_PREFIX_TOKENS`] tokens. Compared case-insensitively, displayed in the
/// first PR's original case.
fn common_title_prefix(pulls: &[&Artifact]) -> Option<String> {
    if pulls.len() < 2 {
        return None;
    }
    let token_lists: Vec<Vec<String>> = pulls
        .iter()
        .map(|p| {
            strip_cc_prefix(&p.title)
                .split_whitespace()
                .map(|t| t.to_ascii_lowercase())
                .collect()
        })
        .collect();

    let mut shared = 0;
    // `while let`, not `loop` + `let ... else`: the second trips
    // `clippy::while_let_loop` from 1.97 on, and this crate denies warnings.
    'depth: while let Some(head) = token_lists[0].get(shared) {
        for list in &token_lists {
            if list.get(shared) != Some(head) {
                break 'depth;
            }
        }
        shared += 1;
    }

    if shared < MIN_PREFIX_TOKENS {
        return None;
    }
    let display: Vec<&str> = strip_cc_prefix(&pulls[0].title)
        .split_whitespace()
        .take(shared)
        .collect();
    Some(display.join(" "))
}

/// The group's largest PR — most files touched — as a stand-in for `volume`.
/// Deterministic: ties keep the earlier PR in review order.
fn dominant_pull<'a>(pulls: &[&'a Artifact]) -> Option<&'a Artifact> {
    pulls
        .iter()
        .copied()
        .enumerate()
        .max_by(|(ia, a), (ib, b)| {
            a.files.len().cmp(&b.files.len()).then(ib.cmp(ia)) // earlier index wins the tie
        })
        .map(|(_, a)| a)
}

/// Humanise a branch slug: drop a leading type segment, turn `/-_` into spaces,
/// collapse, and sentence-case.
fn humanize_branch(head: &str) -> String {
    let spaced: String = head
        .trim()
        .chars()
        .map(|c| if matches!(c, '/' | '-' | '_') { ' ' } else { c })
        .collect();
    let mut tokens: Vec<&str> = spaced.split_whitespace().collect();
    if tokens.len() > 1 && BRANCH_TYPES.contains(&tokens[0].to_ascii_lowercase().as_str()) {
        tokens.remove(0);
    }
    sentence_case(&tokens.join(" "))
}

fn sentence_case(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cc_prefix(s: &str) -> &str {
        strip_cc_prefix(s)
    }

    #[test]
    fn strips_only_the_colon_commit_prefix() {
        assert_eq!(cc_prefix("feat(api): add rbac guard"), "add rbac guard");
        assert_eq!(cc_prefix("fix!: null deref"), "null deref");
        assert_eq!(cc_prefix("Feat/rbac abac"), "Feat/rbac abac"); // slug, not a prefix
    }

    #[test]
    fn a_colon_that_is_not_a_commit_type_is_left_alone() {
        // The "only" half of the test above. Every case there has a colon that
        // *should* be stripped, so making `strip_cc_prefix` strip on any head
        // before a colon keeps it green — and quietly amputates every title that
        // happens to contain one. The head has to be a single alphabetic token
        // (optionally `!`-suffixed, optionally `(scope)`-qualified) to qualify.
        assert_eq!(
            cc_prefix("See http://x/y for context"),
            "See http://x/y for context"
        );
        assert_eq!(
            cc_prefix("Rework the exporter: phase two"),
            "Rework the exporter: phase two"
        );
        assert_eq!(
            cc_prefix("TODO 4647: land the migration"),
            "TODO 4647: land the migration"
        );
        assert_eq!(cc_prefix(": leading colon"), ": leading colon");
    }

    #[test]
    fn humanises_a_branch_slug() {
        assert_eq!(humanize_branch("feat/rbac-abac-guard"), "Rbac abac guard");
        assert_eq!(humanize_branch("dev"), "Dev");
        assert_eq!(humanize_branch("feature/user_flow"), "User flow");
    }

    #[test]
    fn a_three_token_common_prefix_wins() {
        assert_eq!(
            common_title_prefix(&[
                &pull("acme/api#1", "Roll out billing pipeline v2"),
                &pull("acme/api#2", "Roll out billing pipeline worker"),
            ]),
            Some("Roll out billing pipeline".to_string())
        );
    }

    #[test]
    fn a_short_common_prefix_is_not_a_title() {
        assert_eq!(
            common_title_prefix(&[
                &pull("acme/api#1", "Fix outbox retry"),
                &pull("acme/api#2", "Fix inbox sync"),
            ]),
            None // only "fix" is shared, one token
        );
    }

    fn pull(external_id: &str, title: &str) -> Artifact {
        use super::super::ArtifactKind;
        Artifact {
            id: None,
            repository_id: None,
            baseline_only: false,
            kind: ArtifactKind::PullRequest,
            external_id: external_id.into(),
            title: title.into(),
            body: String::new(),
            head_ref: Some("feature/x".into()),
            base_ref: Some("main".into()),
            created_at: chrono::Utc::now(),
            closed_at: None,
            files: Vec::new(),
        }
    }
}
