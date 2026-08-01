use std::collections::{BTreeMap, BTreeSet, HashMap};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::{EngineError, EngineResult};
use crate::model::PullRequestEvidence;

pub const SEMANTIC_CONTRACT: &str = "pr-shape-semantic-v2-dev1";

#[derive(
    Clone, Copy, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum Surface {
    PublicApi,
    Database,
    Cli,
    Configuration,
    Environment,
    Dependency,
    AuthSecurity,
    Deployment,
    EventContract,
    PlatformToolchainCompatibility,
}

impl Surface {
    pub const ALL: [Self; 10] = [
        Self::PublicApi,
        Self::Database,
        Self::Cli,
        Self::Configuration,
        Self::Environment,
        Self::Dependency,
        Self::AuthSecurity,
        Self::Deployment,
        Self::EventContract,
        Self::PlatformToolchainCompatibility,
    ];
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CandidateHint {
    pub surface: Surface,
    pub files: Vec<String>,
    pub reasons: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CandidateDetector;

impl CandidateDetector {
    pub fn detect(&self, evidence: &PullRequestEvidence) -> Vec<CandidateHint> {
        let mut hints: BTreeMap<Surface, HintAccumulator> = BTreeMap::new();
        for file in &evidence.files {
            let text = format!(
                "{}\n{}",
                file.path.to_ascii_lowercase(),
                file.patch
                    .as_deref()
                    .unwrap_or_default()
                    .to_ascii_lowercase()
            );
            for (surface, pattern, reason) in SIGNALS {
                if text.contains(pattern) {
                    let hint = hints.entry(*surface).or_default();
                    hint.files.insert(file.path.clone());
                    hint.reasons.insert((*reason).into());
                }
            }
        }
        hints
            .into_iter()
            .map(|(surface, hint)| CandidateHint {
                surface,
                files: hint.files.into_iter().collect(),
                reasons: hint.reasons.into_iter().collect(),
            })
            .collect()
    }
}

#[derive(Default)]
struct HintAccumulator {
    files: BTreeSet<String>,
    reasons: BTreeSet<String>,
}

const SIGNALS: &[(Surface, &str, &str)] = &[
    (Surface::PublicApi, "controller", "controller_or_route_file"),
    (Surface::PublicApi, "route", "controller_or_route_file"),
    (Surface::PublicApi, "openapi", "declared_api_schema"),
    (Surface::PublicApi, "graphql", "declared_api_schema"),
    (Surface::PublicApi, "pub fn", "exported_symbol"),
    (Surface::PublicApi, "export ", "exported_symbol"),
    (Surface::Database, "migration", "migration_or_schema"),
    (Surface::Database, ".sql", "migration_or_schema"),
    (Surface::Database, "alter table", "migration_or_schema"),
    (Surface::Database, "create table", "migration_or_schema"),
    (Surface::Cli, "clap", "cli_definition_or_output"),
    (Surface::Cli, "commander", "cli_definition_or_output"),
    (Surface::Cli, "stderr", "cli_definition_or_output"),
    (Surface::Cli, "stdout", "cli_definition_or_output"),
    (Surface::Configuration, "config", "configuration_artifact"),
    (Surface::Configuration, ".toml", "configuration_artifact"),
    (Surface::Configuration, ".yaml", "configuration_artifact"),
    (Surface::Environment, "process.env", "environment_variable"),
    (Surface::Environment, "std::env", "environment_variable"),
    (Surface::Environment, "env::var", "environment_variable"),
    (Surface::Environment, ".env", "environment_variable"),
    (Surface::Dependency, "package.json", "dependency_manifest"),
    (Surface::Dependency, "cargo.toml", "dependency_manifest"),
    (Surface::Dependency, "requirements", "dependency_manifest"),
    (Surface::Dependency, "go.mod", "dependency_manifest"),
    (Surface::AuthSecurity, "authoriz", "auth_or_security_policy"),
    (
        Surface::AuthSecurity,
        "permission",
        "auth_or_security_policy",
    ),
    (Surface::AuthSecurity, "secret", "auth_or_security_policy"),
    (Surface::AuthSecurity, "token", "auth_or_security_policy"),
    (Surface::Deployment, "dockerfile", "deployment_artifact"),
    (Surface::Deployment, "kubernetes", "deployment_artifact"),
    (Surface::Deployment, "deploy", "deployment_artifact"),
    (Surface::Deployment, "terraform", "deployment_artifact"),
    (Surface::EventContract, "event", "event_or_message_payload"),
    (
        Surface::EventContract,
        "webhook",
        "event_or_message_payload",
    ),
    (
        Surface::EventContract,
        "message",
        "event_or_message_payload",
    ),
    (
        Surface::EventContract,
        "payload",
        "event_or_message_payload",
    ),
    (
        Surface::EventContract,
        "serializ",
        "event_or_message_payload",
    ),
    (
        Surface::PlatformToolchainCompatibility,
        "rust-toolchain",
        "platform_or_toolchain_constraint",
    ),
    (
        Surface::PlatformToolchainCompatibility,
        "node-version",
        "platform_or_toolchain_constraint",
    ),
    (
        Surface::PlatformToolchainCompatibility,
        "runs-on",
        "platform_or_toolchain_constraint",
    ),
    (
        Surface::PlatformToolchainCompatibility,
        "rust-version",
        "platform_or_toolchain_constraint",
    ),
];

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct DeltaExtraction {
    pub contract_version: String,
    pub id: String,
    pub status: SemanticStatus,
    pub reviewed_surfaces: Vec<SurfaceReview>,
    pub deltas: Vec<ContractDelta>,
    pub unknowns: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SemanticStatus {
    Complete,
    InsufficientEvidence,
    InputTooLarge,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct SurfaceReview {
    pub surface: Surface,
    pub outcome: ReviewOutcome,
    pub rationale: String,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReviewOutcome {
    Changed,
    NotChanged,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct ContractDelta {
    pub delta_id: String,
    pub surface: Surface,
    pub subject: String,
    pub before: String,
    pub after: String,
    pub consumer: String,
    pub proposed_visibility: Visibility,
    pub evidence: Vec<EvidenceSpan>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct EvidenceSpan {
    pub file: String,
    pub evidence: String,
}

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    ExternalConsumer,
    CrossService,
    Operator,
    InternalOnly,
    Unknown,
}

impl Visibility {
    pub(crate) fn is_external(self) -> bool {
        matches!(
            self,
            Self::ExternalConsumer | Self::CrossService | Self::Operator
        )
    }
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct DeltaVerification {
    pub contract_version: String,
    pub id: String,
    pub status: SemanticStatus,
    pub verdicts: Vec<DeltaVerdict>,
    pub missed_deltas: Vec<ContractDelta>,
    pub unknowns: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct DeltaVerdict {
    pub delta_id: String,
    pub support: EvidenceSupport,
    pub visibility: Visibility,
    pub compatibility: Compatibility,
    pub rationale: String,
}

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSupport {
    Supported,
    Unsupported,
    Uncertain,
}

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Compatibility {
    BreakingPlausible,
    NonBreaking,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SemanticAssessment {
    pub contract_version: String,
    pub id: String,
    pub status: AssessmentStatus,
    pub external_contract_change: Option<bool>,
    pub breaking_plausibility: Option<bool>,
    pub surfaces: Vec<Surface>,
    pub accepted_delta_ids: Vec<String>,
    pub rejected_delta_ids: Vec<String>,
    pub adjudication_reasons: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct DeltaAdjudication {
    pub contract_version: String,
    pub id: String,
    pub status: SemanticStatus,
    pub verdicts: Vec<DeltaVerdict>,
    pub rationale: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AssessmentStatus {
    Complete,
    NeedsAutomatedAdjudication,
    Abstain,
}

pub fn reconcile_semantics(
    extraction: &DeltaExtraction,
    verification: &DeltaVerification,
) -> EngineResult<SemanticAssessment> {
    validate_pair(extraction, verification)?;
    if extraction.status != SemanticStatus::Complete
        || verification.status != SemanticStatus::Complete
    {
        return Ok(abstention(extraction));
    }
    let verdicts = verdict_index(&verification.verdicts)?;
    let reconciliation = reconcile_deltas(extraction, &verdicts);
    let mut reasons = reconciliation.reasons;
    if !verification.missed_deltas.is_empty() {
        reasons.push("verifier_found_unadjudicated_deltas".into());
    }
    let needs_adjudication = !reasons.is_empty();
    Ok(SemanticAssessment {
        contract_version: SEMANTIC_CONTRACT.into(),
        id: extraction.id.clone(),
        status: if needs_adjudication {
            AssessmentStatus::NeedsAutomatedAdjudication
        } else {
            AssessmentStatus::Complete
        },
        external_contract_change: (!needs_adjudication).then_some(reconciliation.external),
        breaking_plausibility: (!needs_adjudication).then_some(reconciliation.breaking),
        surfaces: reconciliation.surfaces.into_iter().collect(),
        accepted_delta_ids: reconciliation.accepted,
        rejected_delta_ids: reconciliation.rejected,
        adjudication_reasons: reasons,
    })
}

pub fn reconcile_with_adjudication(
    extraction: &DeltaExtraction,
    verification: &DeltaVerification,
    adjudication: &DeltaAdjudication,
) -> EngineResult<SemanticAssessment> {
    validate_pair(extraction, verification)?;
    if adjudication.id != extraction.id {
        return Err(EngineError::InvalidEvidence(
            "semantic adjudication id differs".into(),
        ));
    }
    if adjudication.status != SemanticStatus::Complete {
        return Ok(abstention(extraction));
    }
    let mut combined = extraction.clone();
    combined.deltas.extend(verification.missed_deltas.clone());
    unique_delta_ids(&combined.deltas)?;
    let verdicts = verdict_index(&adjudication.verdicts)?;
    let mut result = reconcile_deltas(&combined, &verdicts);
    result
        .reasons
        .retain(|reason| !reason.starts_with("visibility_disagreement:"));
    if result
        .reasons
        .iter()
        .any(|reason| reason.starts_with("missing_verdict:"))
    {
        return Err(EngineError::InvalidEvidence(format!(
            "adjudication incomplete: {}",
            result.reasons.join(",")
        )));
    }
    if !result.reasons.is_empty() {
        return Ok(SemanticAssessment {
            contract_version: SEMANTIC_CONTRACT.into(),
            id: extraction.id.clone(),
            status: AssessmentStatus::Abstain,
            external_contract_change: None,
            breaking_plausibility: None,
            surfaces: result.surfaces.into_iter().collect(),
            accepted_delta_ids: result.accepted,
            rejected_delta_ids: result.rejected,
            adjudication_reasons: result.reasons,
        });
    }
    Ok(SemanticAssessment {
        contract_version: SEMANTIC_CONTRACT.into(),
        id: extraction.id.clone(),
        status: AssessmentStatus::Complete,
        external_contract_change: Some(result.external),
        breaking_plausibility: Some(result.breaking),
        surfaces: result.surfaces.into_iter().collect(),
        accepted_delta_ids: result.accepted,
        rejected_delta_ids: result.rejected,
        adjudication_reasons: Vec::new(),
    })
}

struct Reconciliation {
    external: bool,
    breaking: bool,
    surfaces: BTreeSet<Surface>,
    accepted: Vec<String>,
    rejected: Vec<String>,
    reasons: Vec<String>,
}

fn reconcile_deltas(
    extraction: &DeltaExtraction,
    verdicts: &HashMap<&str, &DeltaVerdict>,
) -> Reconciliation {
    let mut result = Reconciliation {
        external: false,
        breaking: false,
        surfaces: BTreeSet::new(),
        accepted: Vec::new(),
        rejected: Vec::new(),
        reasons: Vec::new(),
    };
    for delta in &extraction.deltas {
        let Some(verdict) = verdicts.get(delta.delta_id.as_str()) else {
            result
                .reasons
                .push(format!("missing_verdict:{}", delta.delta_id));
            continue;
        };
        apply_verdict(&mut result, delta, verdict);
    }
    result
}

fn apply_verdict(result: &mut Reconciliation, delta: &ContractDelta, verdict: &DeltaVerdict) {
    match verdict.support {
        EvidenceSupport::Supported => {
            result.accepted.push(delta.delta_id.clone());
            result.surfaces.insert(delta.surface);
            if verdict.visibility.is_external() {
                result.external = true;
                result.breaking |= verdict.compatibility == Compatibility::BreakingPlausible;
            }
        }
        EvidenceSupport::Unsupported => result.rejected.push(delta.delta_id.clone()),
        EvidenceSupport::Uncertain => result
            .reasons
            .push(format!("uncertain_support:{}", delta.delta_id)),
    }
    if verdict.support == EvidenceSupport::Supported
        && verdict.visibility != delta.proposed_visibility
    {
        result
            .reasons
            .push(format!("visibility_disagreement:{}", delta.delta_id));
    }
}

fn validate_pair(
    extraction: &DeltaExtraction,
    verification: &DeltaVerification,
) -> EngineResult<()> {
    if extraction.id != verification.id {
        return Err(EngineError::InvalidEvidence(
            "semantic extraction and verification ids differ".into(),
        ));
    }
    let reviewed: BTreeSet<Surface> = extraction
        .reviewed_surfaces
        .iter()
        .map(|review| review.surface)
        .collect();
    if reviewed.len() != Surface::ALL.len()
        || !Surface::ALL
            .iter()
            .all(|surface| reviewed.contains(surface))
    {
        return Err(EngineError::InvalidEvidence(
            "extractor must review every surface exactly once".into(),
        ));
    }
    unique_delta_ids(&extraction.deltas)?;
    unique_delta_ids(&verification.missed_deltas)
}

fn unique_delta_ids(deltas: &[ContractDelta]) -> EngineResult<()> {
    let unique: BTreeSet<&str> = deltas.iter().map(|delta| delta.delta_id.as_str()).collect();
    if unique.len() != deltas.len() {
        return Err(EngineError::InvalidEvidence(
            "semantic delta ids must be unique".into(),
        ));
    }
    Ok(())
}

fn verdict_index(verdicts: &[DeltaVerdict]) -> EngineResult<HashMap<&str, &DeltaVerdict>> {
    let mut index = HashMap::new();
    for verdict in verdicts {
        if index.insert(verdict.delta_id.as_str(), verdict).is_some() {
            return Err(EngineError::InvalidEvidence(format!(
                "duplicate verdict for {}",
                verdict.delta_id
            )));
        }
    }
    Ok(index)
}

fn abstention(extraction: &DeltaExtraction) -> SemanticAssessment {
    SemanticAssessment {
        contract_version: SEMANTIC_CONTRACT.into(),
        id: extraction.id.clone(),
        status: AssessmentStatus::Abstain,
        external_contract_change: None,
        breaking_plausibility: None,
        surfaces: Vec::new(),
        accepted_delta_ids: Vec::new(),
        rejected_delta_ids: Vec::new(),
        adjudication_reasons: vec!["semantic_pass_abstained".into()],
    }
}

#[cfg(test)]
mod tests;
