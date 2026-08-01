use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const EVIDENCE_CONTRACT: &str = "pr-shape-evidence-v2-dev3";
pub const FEATURE_CONTRACT: &str = "pr-shape-features-v2-dev4";
pub const BASELINE_CONTRACT: &str = "pr-shape-baseline-v2-dev1";
pub const FORMULA_CONTRACT: &str = "pr-shape-formulas-v2-dev9";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PullRequestEvidence {
    #[serde(default = "default_evidence_contract")]
    pub contract_version: String,
    pub id: String,
    pub repository: String,
    pub number: i64,
    pub head_sha: String,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub author_is_bot: Option<bool>,
    pub stats: PullRequestStats,
    pub files: Vec<FileEvidence>,
    pub commits: Vec<CommitEvidence>,
    pub checks: Vec<CheckEvidence>,
    pub linked_issues: Vec<LinkedIssueEvidence>,
    #[serde(default)]
    pub coordination: CoordinationEvidence,
    #[serde(default)]
    pub reach: ReachEvidence,
    #[serde(default)]
    pub completeness: EvidenceCompleteness,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct CoordinationEvidence {
    pub related_pull_count: Option<u64>,
    pub collision_peer_count: Option<u64>,
    pub dependency_peer_count: Option<u64>,
}

/// Measured downstream reach for a PR, derived from the repository's resolved
/// import graph (who imports the files this PR changes) plus its cross-repo
/// consumers. Computed by the domain against the scan graph — the engine only
/// formats it — so the axis is deterministic, not an LLM proxy. `status`
/// distinguishes a real measurement from an unavailable/partial graph; nothing
/// here is ever fabricated when the scan is missing.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ReachEvidence {
    pub status: ReachStatus,
    /// Files this PR changes that the scan graph actually contains.
    pub covered_files: u64,
    /// Files this PR changes (total), so coverage is legible.
    pub changed_files: u64,
    /// Distinct files that import a changed file directly (depth 1).
    pub direct_importers: u64,
    /// Distinct files reaching a changed file within [`max_depth`] hops,
    /// excluding the changed files themselves (depth 1..=max_depth).
    pub transitive_importers: u64,
    pub max_depth: u8,
    /// Other repositories that depend on this repository (cross-repo, coarse).
    pub cross_repo_consumers: u64,
    /// Where this PR's inbound fan-in sits in the repository's own distribution
    /// of per-file fan-in — a percentile against a sufficient baseline, or
    /// `None` when the repo has too few files to form one.
    pub fanin_percentile: Option<f64>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReachStatus {
    /// No usable scan graph for the repo at this revision — the axis is unknown.
    #[default]
    GraphUnavailable,
    /// Every changed file was found in the scan graph.
    Measured,
    /// Some changed files were absent from the scan graph (partial coverage).
    PartialCoverage,
}

fn default_evidence_contract() -> String {
    EVIDENCE_CONTRACT.into()
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct EvidenceCompleteness {
    pub stats_complete: bool,
    pub files_complete: bool,
    pub patches_complete: bool,
    pub commits_complete: bool,
    pub checks_complete: bool,
    pub linked_issues_complete: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct PullRequestStats {
    pub additions: Option<u64>,
    pub deletions: Option<u64>,
    pub changed_files: Option<u64>,
    pub commits: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FileEvidence {
    pub path: String,
    pub additions: Option<u64>,
    pub deletions: Option<u64>,
    pub change_type: Option<String>,
    pub patch: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CommitEvidence {
    pub oid: String,
    pub message: String,
    pub authored_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CheckEvidence {
    pub commit_oid: String,
    pub state: String,
    pub context_count: u64,
    pub contexts: Vec<CheckContextEvidence>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CheckContextEvidence {
    pub name: String,
    pub kind: String,
    pub conclusion: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct LinkedIssueEvidence {
    pub repository: String,
    pub number: i64,
    pub title: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct RawFeatures {
    pub contract_version: String,
    pub churn: Option<u64>,
    pub changed_files: Option<u64>,
    pub commits: Option<u64>,
    pub module_count: u64,
    pub normalized_file_entropy: Option<f64>,
    pub production_file_count: u64,
    pub changed_test_file_count: u64,
    pub production_churn: Option<u64>,
    pub test_churn: Option<u64>,
    pub implementation_file_count: u64,
    pub role_aware_test_file_count: u64,
    pub non_runtime_file_count: u64,
    pub checks_passed: Option<u64>,
    pub checks_total: Option<u64>,
    pub modules: BTreeMap<String, u64>,
    pub missing: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RepositoryBaseline {
    pub contract_version: String,
    pub repository: String,
    pub population: BaselinePopulation,
    pub distributions: FeatureDistributions,
    pub source_evidence_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BaselinePopulation {
    pub pull_request_count: u64,
    pub observed_from: Option<String>,
    pub observed_until: Option<String>,
    pub selection: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct FeatureDistributions {
    pub churn: Vec<u64>,
    pub changed_files: Vec<u64>,
    pub commits: Vec<u64>,
    pub module_count: Vec<u64>,
    pub normalized_file_entropy: Vec<f64>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AxisStatus {
    Observed,
    Estimated,
    Partial,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Axis {
    pub value: Option<f64>,
    pub status: AxisStatus,
    pub basis: String,
    pub facts: BTreeMap<String, Value>,
    pub missing: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ShapeAxes {
    pub volume: Axis,
    pub dispersion: Axis,
    pub boundary_exposure: Axis,
    pub downstream_reach: Axis,
    pub evidence_gap: Axis,
    pub coordination: Axis,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ShapeProvenance {
    pub evidence_contract: String,
    pub feature_contract: String,
    pub baseline_contract: String,
    pub formula_contract: String,
    pub evidence_sha256: String,
    pub baseline_sha256: Option<String>,
    pub semantic_contract: Option<String>,
    pub semantic_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_policy_contract: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_policy_sha256: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PullRequestShape {
    pub id: String,
    pub head_sha: String,
    pub axes: ShapeAxes,
    pub provenance: ShapeProvenance,
}
