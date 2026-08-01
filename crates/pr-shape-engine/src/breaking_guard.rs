use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::model::FileEvidence;

pub const BREAKING_GUARD_CONTRACT: &str = "pr-shape-breaking-guard-v1";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct BreakingGuardDecision {
    pub contract_version: &'static str,
    pub triggered: bool,
    pub rule_ids: Vec<&'static str>,
    pub evidence_paths: Vec<String>,
}

/// Detect only explicit, compatibility-shaped patch operations.
///
/// The result is a replayable provenance fact. It does not override the
/// semantic classifier: the promotion variant was tested and did not improve
/// the frozen reviewer-quality contract.
pub fn detect_explicit_breaking(files: &[FileEvidence]) -> BreakingGuardDecision {
    let mut rules = BTreeSet::new();
    let mut paths = BTreeSet::new();
    for file in files {
        let path = file.path.to_ascii_lowercase();
        if excluded_path(&path) {
            continue;
        }
        let (removed, added) = changed_lines(file.patch.as_deref().unwrap_or_default());
        let removed = removed.join("\n").to_ascii_lowercase();
        let added = added.join("\n").to_ascii_lowercase();
        let mut file_triggered = false;
        for (rule, triggered) in [
            (
                "destructive_database",
                contains_any(
                    &added,
                    &["drop column", "drop table", "rename column", "rename table"],
                ),
            ),
            (
                "newly_required",
                contains_any(
                    &added,
                    &[
                        "required: true",
                        "\"required\": true",
                        "nullable: false",
                        "not null",
                        "graphqlnonnull",
                    ],
                ),
            ),
            (
                "removed_route_or_flag",
                contains_any(
                    &removed,
                    &[
                        "#[get(",
                        "#[post(",
                        "#[put(",
                        "#[delete(",
                        "router.get(",
                        "router.post(",
                        ".long(",
                        "arg::new",
                    ],
                ),
            ),
            (
                "removed_schema_member",
                contains_any(&path, &["openapi", "swagger", ".graphql", ".proto"])
                    && contains_any(&removed, &["required", "type ", "field", "enum "]),
            ),
        ] {
            if triggered {
                rules.insert(rule);
                file_triggered = true;
            }
        }
        if file_triggered {
            paths.insert(file.path.clone());
        }
    }
    BreakingGuardDecision {
        contract_version: BREAKING_GUARD_CONTRACT,
        triggered: !rules.is_empty(),
        rule_ids: rules.into_iter().collect(),
        evidence_paths: paths.into_iter().collect(),
    }
}

fn changed_lines(patch: &str) -> (Vec<&str>, Vec<&str>) {
    let mut removed = Vec::new();
    let mut added = Vec::new();
    for line in patch.lines() {
        if let Some(value) = line.strip_prefix('-').filter(|_| !line.starts_with("---")) {
            removed.push(value.trim());
        } else if let Some(value) = line.strip_prefix('+').filter(|_| !line.starts_with("+++")) {
            added.push(value.trim());
        }
    }
    (removed, added)
}

fn excluded_path(path: &str) -> bool {
    path.split('/').any(|segment| {
        matches!(
            segment,
            "test"
                | "tests"
                | "testing"
                | "spec"
                | "specs"
                | "fixtures"
                | "examples"
                | "doc"
                | "docs"
        )
    })
}

fn contains_any(value: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|pattern| value.contains(pattern))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, patch: &str) -> FileEvidence {
        FileEvidence {
            path: path.into(),
            additions: None,
            deletions: None,
            change_type: None,
            patch: Some(patch.into()),
        }
    }

    #[test]
    fn detects_explicit_breaking_operations_in_shipped_files() {
        let decision = detect_explicit_breaking(&[
            file(
                "migrations/42.sql",
                "+ALTER TABLE users DROP COLUMN legacy;",
            ),
            file("src/routes.rs", "-#[get(\"/legacy\")]\n-fn legacy() {}"),
        ]);
        assert!(decision.triggered);
        assert_eq!(
            decision.rule_ids,
            vec!["destructive_database", "removed_route_or_flag"]
        );
        assert_eq!(decision.evidence_paths.len(), 2);
    }

    #[test]
    fn ignores_test_and_documentation_examples() {
        let decision = detect_explicit_breaking(&[
            file("tests/schema.sql", "+DROP TABLE users"),
            file("docs/example.rs", "-router.get(\"/legacy\")"),
        ]);
        assert!(!decision.triggered);
        assert!(decision.rule_ids.is_empty());
    }
}
