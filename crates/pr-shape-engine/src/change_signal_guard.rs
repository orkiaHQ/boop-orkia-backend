//! Deterministic admission proof for the conservative change-signal lane.
//!
//! V8 remains the accuracy-backed decision. A V11-only positive may override a
//! complete V8 negative only when the supplied patch contains a product-bearing
//! delta. This module never decides externality by itself; it constrains where
//! the semantic challenger is allowed to add recall.

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{AssessmentStatus, EngineError, EngineResult, PullRequestEvidence, SemanticAssessment};

pub const CHANGE_SIGNAL_ADMISSION_CONTRACT: &str = "pr-shape-change-signal-admission-v1";
pub const CHANGE_SIGNAL_CHALLENGE_POLICY_CONTRACT: &str =
    "pr-shape-change-signal-conservative-challenge-v1";

#[derive(
    Clone, Copy, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum ChangeSignalAdmissionReason {
    ProductionBehaviorDelta,
    PersistedOrSerializedSchemaDelta,
    RuntimeConfigurationDelta,
    DeliveredArtifactDelta,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
pub struct ChangeSignalAdmission {
    pub contract_version: String,
    pub reasons: Vec<ChangeSignalAdmissionReason>,
    pub files: Vec<String>,
    pub basis: String,
}

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChangeSignalDecisionSource {
    BaselinePreservedPositive,
    BaselinePreservedNegative,
    BaselineFallbackIneligibleChallenger,
    BaselineFallbackNoProductBearingAdmission,
    BaselineFallbackBehaviorPreservationClaim,
    ChallengerAdmitted,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ChangeSignalChallengeDecision {
    pub contract_version: String,
    pub source: ChangeSignalDecisionSource,
    pub admission: Option<ChangeSignalAdmission>,
    pub assessment: SemanticAssessment,
}

/// Composes the conservative policy used by the Shape. V8 positives are
/// immutable; repaired/incomplete V11 rows fail closed; and a V11-only positive
/// must carry a deterministic product-bearing admission proof.
pub fn compose_change_signal_challenge(
    evidence: &PullRequestEvidence,
    baseline: &SemanticAssessment,
    challenger: &SemanticAssessment,
    challenger_eligible: bool,
) -> EngineResult<ChangeSignalChallengeDecision> {
    if evidence.id != baseline.id || evidence.id != challenger.id {
        return Err(EngineError::InvalidEvidence(
            "evidence, baseline, and challenger ids must match".into(),
        ));
    }
    let baseline_prediction = complete_prediction(baseline);
    let challenger_prediction = complete_prediction(challenger);
    let (source, admission, assessment) = match baseline_prediction {
        Some(true) => (
            ChangeSignalDecisionSource::BaselinePreservedPositive,
            None,
            baseline.clone(),
        ),
        Some(false) if !challenger_eligible || challenger_prediction != Some(true) => (
            if challenger_eligible {
                ChangeSignalDecisionSource::BaselinePreservedNegative
            } else {
                ChangeSignalDecisionSource::BaselineFallbackIneligibleChallenger
            },
            None,
            baseline.clone(),
        ),
        Some(false) if behavior_preserving_claim(evidence) => (
            ChangeSignalDecisionSource::BaselineFallbackBehaviorPreservationClaim,
            None,
            baseline.clone(),
        ),
        Some(false) => match detect_change_signal_admission(evidence) {
            Some(admission) => (
                ChangeSignalDecisionSource::ChallengerAdmitted,
                Some(admission),
                challenger.clone(),
            ),
            None => (
                ChangeSignalDecisionSource::BaselineFallbackNoProductBearingAdmission,
                None,
                baseline.clone(),
            ),
        },
        None => (
            ChangeSignalDecisionSource::BaselinePreservedNegative,
            None,
            baseline.clone(),
        ),
    };
    Ok(ChangeSignalChallengeDecision {
        contract_version: CHANGE_SIGNAL_CHALLENGE_POLICY_CONTRACT.into(),
        source,
        admission,
        assessment,
    })
}

fn complete_prediction(assessment: &SemanticAssessment) -> Option<bool> {
    (assessment.status == AssessmentStatus::Complete)
        .then_some(assessment.external_contract_change)
        .flatten()
}

fn behavior_preserving_claim(evidence: &PullRequestEvidence) -> bool {
    let text = format!("{}\n{}", evidence.title, evidence.body).to_ascii_lowercase();
    [
        "behavior unchanged",
        "behaviour unchanged",
        "without changing behavior",
        "without changing behaviour",
        "no behavior change",
        "no behaviour change",
        "no change in behavior",
        "no change in behaviour",
        "no change to behavior",
        "no change to behaviour",
    ]
    .iter()
    .any(|phrase| text.contains(phrase))
}

/// Proves that the patch contains at least one product-bearing delta that can
/// support a semantic challenger. Metadata, dependency resolution, repository
/// automation, docs, tests, and unwired scripts cannot establish admission on
/// their own.
pub fn detect_change_signal_admission(
    evidence: &PullRequestEvidence,
) -> Option<ChangeSignalAdmission> {
    let mut reasons = BTreeSet::new();
    let mut files = BTreeSet::new();
    for file in &evidence.files {
        let Some(patch) = file
            .patch
            .as_deref()
            .filter(|patch| !patch.trim().is_empty())
        else {
            continue;
        };
        let path = file.path.to_ascii_lowercase();
        if test_path(&path)
            || documentation_path(&path)
            || dependency_metadata_path(&path)
            || repository_automation_path(&path)
            || unwired_script_path(&path)
        {
            continue;
        }
        let reason = if persisted_or_serialized_schema_path(&path) {
            substantive_delta(patch)
                .then_some(ChangeSignalAdmissionReason::PersistedOrSerializedSchemaDelta)
        } else if runtime_configuration_path(&path) {
            substantive_delta(patch)
                .then_some(ChangeSignalAdmissionReason::RuntimeConfigurationDelta)
        } else if delivered_artifact_path(&path) {
            substantive_delta(patch).then_some(ChangeSignalAdmissionReason::DeliveredArtifactDelta)
        } else if source_path(&path) {
            production_behavior_delta(&path, patch)
                .then_some(ChangeSignalAdmissionReason::ProductionBehaviorDelta)
        } else {
            None
        };
        if let Some(reason) = reason {
            reasons.insert(reason);
            files.insert(file.path.clone());
        }
    }
    if reasons.is_empty() {
        return None;
    }
    Some(ChangeSignalAdmission {
        contract_version: CHANGE_SIGNAL_ADMISSION_CONTRACT.into(),
        reasons: reasons.into_iter().collect(),
        files: files.into_iter().collect(),
        basis: "The semantic challenger is admitted only because exact changed characters touch product-bearing executable code, a persisted/serialized schema, runtime configuration, or a delivered artifact; metadata-only evidence is insufficient.".into(),
    })
}

fn production_behavior_delta(path: &str, patch: &str) -> bool {
    substantive_delta(patch)
        && !logging_delta_only(patch)
        && !runtime_preserving_controller_type_metadata(path, patch)
}

fn substantive_delta(patch: &str) -> bool {
    raw_changed_lines(patch)
        .0
        .into_iter()
        .chain(raw_changed_lines(patch).1)
        .map(|line| line.trim().to_owned())
        .any(|line| !line.is_empty() && !comment_line(&line))
}

fn logging_delta_only(patch: &str) -> bool {
    let (removed, added) = raw_changed_lines(patch);
    match (removed.is_empty(), added.is_empty()) {
        (true, false) => logging_sequence(&added),
        (false, true) => logging_sequence(&removed),
        (false, false) => logging_sequence(&removed) && logging_sequence(&added),
        (true, true) => false,
    }
}

fn logging_sequence(lines: &[String]) -> bool {
    let lines = lines
        .iter()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty() && !comment_line(line))
        .collect::<Vec<_>>();
    if lines.is_empty() {
        return false;
    }
    let mut in_call = false;
    let mut saw_start = false;
    for line in lines {
        if in_call {
            if call_closed(line) {
                in_call = false;
            }
            continue;
        }
        if !logging_call_start(line) {
            return false;
        }
        saw_start = true;
        in_call = !call_closed(line);
    }
    saw_start && !in_call
}

fn logging_call_start(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    [
        "println!(",
        "eprintln!(",
        "console.log(",
        "console.debug(",
        "console.info(",
        "debug!(",
        "trace!(",
        "log::debug!(",
        "log::trace!(",
        "logger.debug(",
        "logger.trace(",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn call_closed(line: &str) -> bool {
    let compact = remove_ascii_whitespace(line);
    compact.ends_with(");") || compact.ends_with(");,") || compact.ends_with(')')
}

fn runtime_preserving_controller_type_metadata(path: &str, patch: &str) -> bool {
    if !(path.contains("/controller") || path.contains("/routes/"))
        || path.contains("/interfaces")
        || path.contains("/types/")
    {
        return false;
    }
    let (removed, added) = raw_changed_lines(patch);
    let removed = runtime_token_stream(&removed);
    let added = runtime_token_stream(&added);
    let saw_optionality_delta = added.contains("?:") || removed.contains("?:");
    saw_optionality_delta
        && normalize_controller_type_metadata(&removed)
            == normalize_controller_type_metadata(&added)
}

fn runtime_token_stream(lines: &[String]) -> String {
    let mut block_comment = false;
    lines
        .iter()
        .filter_map(|line| {
            let line = line.trim();
            if line.starts_with("/*") {
                block_comment = true;
            }
            let ignored = block_comment || comment_line(line);
            if line.ends_with("*/") {
                block_comment = false;
            }
            (!ignored && !line.is_empty()).then(|| remove_ascii_whitespace(line))
        })
        .collect()
}

fn normalize_controller_type_metadata(value: &str) -> String {
    value.replace("?:", ":")
}

fn raw_changed_lines(patch: &str) -> (Vec<String>, Vec<String>) {
    let mut removed = Vec::new();
    let mut added = Vec::new();
    for line in patch.lines() {
        if let Some(value) = line.strip_prefix('-').filter(|_| !line.starts_with("---")) {
            removed.push(value.into());
        } else if let Some(value) = line.strip_prefix('+').filter(|_| !line.starts_with("+++")) {
            added.push(value.into());
        }
    }
    (removed, added)
}

fn remove_ascii_whitespace(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect()
}

fn comment_line(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with("//")
        || line.starts_with("/*")
        || line.starts_with('*')
        || line.starts_with("*/")
        || line.starts_with('#')
}

fn source_path(path: &str) -> bool {
    [
        ".rs", ".go", ".py", ".rb", ".java", ".kt", ".scala", ".cs", ".php", ".c", ".cc", ".cpp",
        ".h", ".hpp", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".swift",
    ]
    .iter()
    .any(|extension| path.ends_with(extension))
}

fn test_path(path: &str) -> bool {
    path.split('/').any(|segment| {
        matches!(
            segment,
            "test"
                | "tests"
                | "testing"
                | "spec"
                | "specs"
                | "__tests__"
                | "fixtures"
                | "testdata"
                | "golden"
                | "goldens"
        )
    }) || [
        ".spec.ts",
        ".test.ts",
        ".spec.tsx",
        ".test.tsx",
        "_test.rs",
        "_test.go",
    ]
    .iter()
    .any(|suffix| path.ends_with(suffix))
}

fn documentation_path(path: &str) -> bool {
    path.split('/')
        .any(|segment| matches!(segment, "doc" | "docs" | "documentation"))
        || [".md", ".mdx", ".rst", ".adoc", ".asciidoc"]
            .iter()
            .any(|extension| path.ends_with(extension))
}

fn dependency_metadata_path(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    matches!(
        file,
        "cargo.lock"
            | "cargo.toml"
            | "package.json"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "pyproject.toml"
            | "requirements.txt"
            | "poetry.lock"
            | "uv.lock"
            | "gemfile"
            | "gemfile.lock"
            | "go.mod"
            | "go.sum"
            | "composer.json"
            | "composer.lock"
            | "mix.exs"
            | "mix.lock"
            | "lerna.json"
    )
}

fn repository_automation_path(path: &str) -> bool {
    path.starts_with(".github/")
        || path.contains("/.github/")
        || path.starts_with(".circleci/")
        || path.contains("/.circleci/")
        || path.ends_with("bors.toml")
}

fn unwired_script_path(path: &str) -> bool {
    path.starts_with("scripts/")
        || path.contains("/scripts/")
        || path.starts_with("script/")
        || path.contains("/script/")
}

fn persisted_or_serialized_schema_path(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    path.contains("/migrations/")
        || path.starts_with("migrations/")
        || path.contains("/schema/")
        || path.starts_with("schema/")
        || path.contains("openapi")
        || path.contains("swagger")
        || path.ends_with(".proto")
        || path.ends_with(".graphql")
        || path.ends_with(".graphqls")
        || path.ends_with(".sql")
        || file.contains("forestadmin-schema")
}

fn runtime_configuration_path(path: &str) -> bool {
    path.contains("/config/")
        || path.starts_with("config/")
        || path.ends_with("dockerfile")
        || path.ends_with("entrypoint.sh")
        || path.ends_with(".env.example")
}

fn delivered_artifact_path(path: &str) -> bool {
    path.contains("/k8s/")
        || path.starts_with("k8s/")
        || path.contains("/helm/")
        || path.starts_with("helm/")
        || path.ends_with(".wxs")
        || path.ends_with("info.plist")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CoordinationEvidence, EvidenceCompleteness, FileEvidence, PullRequestStats};

    #[test]
    fn admits_substantive_product_code() {
        assert_eq!(
            reasons(vec![file(
                "src/http/routes.rs",
                "-return old_response;\n+return new_response;"
            )]),
            vec![ChangeSignalAdmissionReason::ProductionBehaviorDelta]
        );
    }

    #[test]
    fn rejects_debug_logging_without_a_behavior_delta() {
        assert!(
            admission(vec![file(
                "src/http/forwarder.rs",
                "+println!(\"request: {:?}\", request);"
            )])
            .is_none()
        );
        assert!(
            admission(vec![file(
                "scripts/save-artifacts.ts",
                "+console.log(\n+  'preparing artifacts'\n+);"
            )])
            .is_none()
        );
    }

    #[test]
    fn admits_a_return_value_changed_next_to_logging() {
        assert!(
            admission(vec![file(
                "src/http/forwarder.rs",
                "+println!(\"request\");\n-return old;\n+return new;"
            )])
            .is_some()
        );
    }

    #[test]
    fn rejects_repository_automation_dependency_metadata_and_unwired_scripts() {
        assert!(
            admission(vec![
                file(".github/workflows/ci.yml", "-run: test\n+run: test --all"),
                file("package.json", "-\"version\": \"1\"\n+\"version\": \"2\""),
                file("src/scripts/migrate.ts", "+db('groups').insert(row)"),
            ])
            .is_none()
        );
    }

    #[test]
    fn rejects_controller_local_type_metadata_with_identical_runtime_tokens() {
        assert!(admission(vec![file(
            "src/controllers/PlanController.ts",
            "-startDate: string\n+startDate?: string\n-const end = value ? old() : fallback()\n+const end = value\n+  ? old()\n+  : fallback()"
        )])
        .is_none());
    }

    #[test]
    fn admits_schema_runtime_configuration_and_delivered_artifacts() {
        assert_eq!(
            reasons(vec![
                file(
                    "src/migrations/add_column.sql",
                    "+ALTER TABLE plans ADD name TEXT;"
                ),
                file("src/config/default.ts", "-port: 80\n+port: 8080"),
                file("windows/app.wxs", "-Version=\"1\"\n+Version=\"2\""),
            ]),
            vec![
                ChangeSignalAdmissionReason::PersistedOrSerializedSchemaDelta,
                ChangeSignalAdmissionReason::RuntimeConfigurationDelta,
                ChangeSignalAdmissionReason::DeliveredArtifactDelta,
            ]
        );
    }

    #[test]
    fn conservative_composition_preserves_baseline_positives() {
        let evidence = evidence(vec![file(
            "src/http/routes.rs",
            "-return old;\n+return new;",
        )]);
        let Ok(decision) =
            compose_change_signal_challenge(&evidence, &assessment(true), &assessment(false), true)
        else {
            panic!("a well-formed challenge composes");
        };
        assert_eq!(
            decision.source,
            ChangeSignalDecisionSource::BaselinePreservedPositive
        );
        assert_eq!(decision.assessment.external_contract_change, Some(true));
    }

    #[test]
    fn conservative_composition_requires_an_eligible_product_bearing_challenge() {
        let product = evidence(vec![file(
            "src/http/routes.rs",
            "-return old;\n+return new;",
        )]);
        let Ok(admitted) =
            compose_change_signal_challenge(&product, &assessment(false), &assessment(true), true)
        else {
            panic!("a well-formed challenge composes");
        };
        assert_eq!(
            admitted.source,
            ChangeSignalDecisionSource::ChallengerAdmitted
        );

        let metadata = evidence(vec![file("package.json", "-\"v\": 1\n+\"v\": 2")]);
        let Ok(rejected) =
            compose_change_signal_challenge(&metadata, &assessment(false), &assessment(true), true)
        else {
            panic!("a well-formed challenge composes");
        };
        assert_eq!(
            rejected.source,
            ChangeSignalDecisionSource::BaselineFallbackNoProductBearingAdmission
        );

        let Ok(ineligible) =
            compose_change_signal_challenge(&product, &assessment(false), &assessment(true), false)
        else {
            panic!("a well-formed challenge composes");
        };
        assert_eq!(
            ineligible.source,
            ChangeSignalDecisionSource::BaselineFallbackIneligibleChallenger
        );
    }

    fn reasons(files: Vec<FileEvidence>) -> Vec<ChangeSignalAdmissionReason> {
        let Some(admitted) = admission(files) else {
            panic!("these files admit a change signal");
        };
        admitted.reasons
    }

    fn admission(files: Vec<FileEvidence>) -> Option<ChangeSignalAdmission> {
        detect_change_signal_admission(&evidence(files))
    }

    fn evidence(files: Vec<FileEvidence>) -> PullRequestEvidence {
        PullRequestEvidence {
            contract_version: "test".into(),
            id: "repo#1".into(),
            repository: "repo".into(),
            number: 1,
            head_sha: "sha".into(),
            title: "title".into(),
            body: String::new(),
            author_is_bot: Some(false),
            stats: PullRequestStats::default(),
            files,
            commits: Vec::new(),
            checks: Vec::new(),
            linked_issues: Vec::new(),
            coordination: CoordinationEvidence::default(),
            reach: Default::default(),
            completeness: EvidenceCompleteness::default(),
        }
    }

    fn file(path: &str, patch: &str) -> FileEvidence {
        FileEvidence {
            path: path.into(),
            additions: None,
            deletions: None,
            change_type: None,
            patch: Some(patch.into()),
        }
    }

    fn assessment(external: bool) -> SemanticAssessment {
        SemanticAssessment {
            contract_version: "test".into(),
            id: "repo#1".into(),
            status: AssessmentStatus::Complete,
            external_contract_change: Some(external),
            breaking_plausibility: Some(false),
            surfaces: Vec::new(),
            accepted_delta_ids: Vec::new(),
            rejected_delta_ids: Vec::new(),
            adjudication_reasons: Vec::new(),
        }
    }
}
