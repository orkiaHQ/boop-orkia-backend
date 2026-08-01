use std::collections::BTreeMap;

use crate::error::{EngineError, EngineResult};
use crate::file_role::{FileRole, classify_file_role};
use crate::model::{FEATURE_CONTRACT, FileEvidence, PullRequestEvidence, RawFeatures};

#[derive(Clone, Copy, Debug, Default)]
pub struct FeatureExtractor;

impl FeatureExtractor {
    pub fn extract(&self, evidence: &PullRequestEvidence) -> EngineResult<RawFeatures> {
        validate(evidence)?;
        let modules = module_counts(&evidence.files);
        let (production_files, test_files, production_churn, test_churn) =
            file_evidence_features(&evidence.files);
        let role_features = role_aware_file_features(&evidence.files);
        let (checks_passed, checks_total) = check_features(evidence);
        let mut missing = Vec::new();
        record_missing_stats(evidence, &mut missing);
        Ok(RawFeatures {
            contract_version: FEATURE_CONTRACT.into(),
            churn: sum_options(evidence.stats.additions, evidence.stats.deletions),
            changed_files: evidence.stats.changed_files,
            commits: evidence.stats.commits,
            module_count: modules.len() as u64,
            normalized_file_entropy: normalized_entropy(&modules),
            production_file_count: production_files,
            changed_test_file_count: test_files,
            production_churn,
            test_churn,
            implementation_file_count: role_features.implementation_files,
            role_aware_test_file_count: role_features.test_files,
            non_runtime_file_count: role_features.non_runtime_files,
            checks_passed,
            checks_total,
            modules,
            missing,
        })
    }
}

#[derive(Default)]
struct RoleAwareFileFeatures {
    implementation_files: u64,
    test_files: u64,
    non_runtime_files: u64,
}

fn role_aware_file_features(files: &[FileEvidence]) -> RoleAwareFileFeatures {
    let mut features = RoleAwareFileFeatures::default();
    for file in files {
        match classify_file_role(&file.path) {
            FileRole::Implementation => {
                features.implementation_files += 1;
            }
            FileRole::Test => {
                features.test_files += 1;
            }
            FileRole::NonRuntime => features.non_runtime_files += 1,
        }
    }
    features
}

fn validate(evidence: &PullRequestEvidence) -> EngineResult<()> {
    if evidence.id.trim().is_empty() || evidence.repository.trim().is_empty() {
        return Err(EngineError::InvalidEvidence(
            "id and repository are required".into(),
        ));
    }
    if evidence.head_sha.trim().is_empty() {
        return Err(EngineError::InvalidEvidence("head_sha is required".into()));
    }
    Ok(())
}

fn record_missing_stats(evidence: &PullRequestEvidence, missing: &mut Vec<String>) {
    for (name, value) in [
        ("stats.additions", evidence.stats.additions),
        ("stats.deletions", evidence.stats.deletions),
        ("stats.changed_files", evidence.stats.changed_files),
        ("stats.commits", evidence.stats.commits),
    ] {
        if value.is_none() {
            missing.push(name.into());
        }
    }
}

fn module_counts(files: &[FileEvidence]) -> BTreeMap<String, u64> {
    let mut modules = BTreeMap::new();
    for file in files {
        *modules.entry(module_key(&file.path)).or_default() += 1;
    }
    modules
}

pub fn module_key(path: &str) -> String {
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    match parts.as_slice() {
        [] => "<root>".into(),
        [file] => format!("<root>/{file}"),
        [root, package, ..] if is_package_root(root) => format!("{root}/{package}"),
        [root, ..] => (*root).into(),
    }
}

fn is_package_root(part: &str) -> bool {
    matches!(
        part,
        "apps" | "crates" | "packages" | "services" | "modules"
    )
}

fn file_evidence_features(files: &[FileEvidence]) -> (u64, u64, Option<u64>, Option<u64>) {
    let mut production_files = 0;
    let mut test_files = 0;
    let mut production_churn = Some(0_u64);
    let mut test_churn = Some(0_u64);
    for file in files {
        let churn = sum_options(file.additions, file.deletions);
        if is_test(&file.path) {
            test_files += 1;
            test_churn = add_known(test_churn, churn);
        } else {
            production_files += 1;
            production_churn = add_known(production_churn, churn);
        }
    }
    (production_files, test_files, production_churn, test_churn)
}

fn is_test(path: &str) -> bool {
    path.to_ascii_lowercase().split('/').any(|part| {
        matches!(part, "test" | "tests" | "spec" | "specs" | "__tests__")
            || part.contains(".test.")
            || part.contains(".spec.")
            || part.ends_with("_test.rs")
            || part.ends_with("_test.py")
    })
}

fn check_features(evidence: &PullRequestEvidence) -> (Option<u64>, Option<u64>) {
    if !evidence.completeness.checks_complete {
        return (None, None);
    }
    if evidence.checks.is_empty() {
        return (Some(0), Some(0));
    }
    let total = evidence
        .checks
        .iter()
        .map(|check| check.context_count)
        .sum();
    let passed = evidence
        .checks
        .iter()
        .flat_map(|check| &check.contexts)
        .filter(|context| {
            matches!(
                context.conclusion.as_str(),
                "SUCCESS" | "NEUTRAL" | "SKIPPED"
            )
        })
        .count() as u64;
    (Some(passed), Some(total))
}

fn sum_options(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    left.zip(right).map(|(left, right)| left + right)
}

fn add_known(total: Option<u64>, value: Option<u64>) -> Option<u64> {
    total.zip(value).map(|(total, value)| total + value)
}

fn normalized_entropy(counts: &BTreeMap<String, u64>) -> Option<f64> {
    let total: u64 = counts.values().sum();
    if total == 0 {
        return None;
    }
    if counts.len() == 1 {
        return Some(0.0);
    }
    let entropy = counts.values().fold(0.0, |sum, count| {
        let probability = *count as f64 / total as f64;
        sum - probability * probability.ln()
    });
    Some(entropy / (counts.len() as f64).ln())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EVIDENCE_CONTRACT, EvidenceCompleteness, PullRequestStats};

    fn evidence(files: Vec<FileEvidence>) -> PullRequestEvidence {
        PullRequestEvidence {
            contract_version: EVIDENCE_CONTRACT.into(),
            id: "acme/api#1".into(),
            repository: "acme/api".into(),
            number: 1,
            head_sha: "abc".into(),
            title: "change".into(),
            body: String::new(),
            author_is_bot: Some(false),
            stats: PullRequestStats {
                additions: Some(12),
                deletions: Some(3),
                changed_files: Some(files.len() as u64),
                commits: Some(2),
            },
            files,
            commits: Vec::new(),
            checks: Vec::new(),
            linked_issues: Vec::new(),
            coordination: Default::default(),
            reach: Default::default(),
            completeness: EvidenceCompleteness {
                stats_complete: true,
                files_complete: true,
                patches_complete: true,
                commits_complete: true,
                checks_complete: false,
                linked_issues_complete: false,
            },
        }
    }

    fn file(path: &str, additions: u64, deletions: u64) -> FileEvidence {
        FileEvidence {
            path: path.into(),
            additions: Some(additions),
            deletions: Some(deletions),
            change_type: Some("MODIFIED".into()),
            patch: Some("@@".into()),
        }
    }

    #[test]
    fn package_roots_preserve_workspace_module_identity() {
        assert_eq!(module_key("crates/domain/src/lib.rs"), "crates/domain");
        assert_eq!(module_key("src/lib.rs"), "src");
        assert_eq!(module_key("Cargo.toml"), "<root>/Cargo.toml");
    }

    #[test]
    fn extracts_replayable_raw_features_without_scoring() {
        let input = evidence(vec![
            file("crates/domain/src/lib.rs", 10, 2),
            file("crates/domain/tests/api_test.rs", 2, 1),
        ]);
        let features = FeatureExtractor
            .extract(&input)
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(features.churn, Some(15));
        assert_eq!(features.module_count, 1);
        assert_eq!(features.production_file_count, 1);
        assert_eq!(features.changed_test_file_count, 1);
        assert_eq!(features.implementation_file_count, 1);
        assert_eq!(features.role_aware_test_file_count, 1);
        assert_eq!(features.non_runtime_file_count, 0);
        assert_eq!(features.production_churn, Some(12));
        assert_eq!(features.test_churn, Some(3));
        assert_eq!(features.checks_total, None);
    }
}
