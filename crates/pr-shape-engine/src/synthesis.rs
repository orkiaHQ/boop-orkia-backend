//! PR-level semantic synthesis for deterministic large-patch reduction.
//!
//! Chunk-local extraction remains the evidence producer. A final semantic pass
//! can reconsider support and consumer effects across all compact chunk
//! candidates, but Rust owns completeness checks and derives the
//! external-contract result.

use std::collections::{BTreeSet, HashMap};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    AssessmentStatus, EngineError, EngineResult, EvidenceSpan, EvidenceSupport, SemanticAssessment,
    SemanticStatus, Surface,
};

pub const SEMANTIC_PR_SYNTHESIS_CONTRACT: &str =
    "pr-shape-semantic-pr-synthesis-consumer-effect-v3-shadow";
pub const SEMANTIC_PR_SYNTHESIS_ASSESSMENT_CONTRACT: &str =
    "pr-shape-semantic-pr-synthesis-assessment-consumer-effect-v3-shadow";
pub const SEMANTIC_PR_SYNTHESIS_RUNTIME_OBSERVATION_ASSESSMENT_CONTRACT: &str =
    "pr-shape-semantic-pr-synthesis-assessment-runtime-observation-v4";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PrSynthesisCandidate {
    pub delta_id: String,
    pub surface: Surface,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct PrDeltaVerdict {
    pub delta_id: String,
    pub support: EvidenceSupport,
    pub consumer_effect: PrConsumerEffect,
    pub rationale: String,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct PrConsumerEffect {
    pub scope: ConsumerEffectScope,
    pub kind: ConsumerEffectKind,
    pub execution: ConsumerEffectExecution,
    pub outcome: ConsumerEffectOutcome,
    #[serde(default)]
    pub boundary: Option<ConsumerEffectBoundary>,
    #[serde(default)]
    pub delivery: Option<ConsumerEffectDelivery>,
    #[serde(default)]
    pub verification: Option<ConsumerEffectVerification>,
    #[serde(default)]
    pub boundary_evidence: Vec<EvidenceSpan>,
    #[serde(default)]
    pub delivery_evidence: Vec<EvidenceSpan>,
    #[serde(default)]
    pub verification_evidence: Vec<EvidenceSpan>,
    pub evidence: Vec<EvidenceSpan>,
    pub rationale: String,
}

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConsumerEffectScope {
    None,
    RepositoryMaintenance,
    DownstreamService,
    EndUser,
    Operator,
    PublishedIntegrator,
    Unknown,
}

impl ConsumerEffectScope {
    fn is_external(self) -> bool {
        matches!(
            self,
            Self::DownstreamService | Self::EndUser | Self::Operator | Self::PublishedIntegrator
        )
    }
}

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConsumerEffectKind {
    None,
    ApiSchema,
    RuntimeBehavior,
    PersistedData,
    DiagnosticOrLog,
    Documentation,
    ReleaseArtifact,
    Automation,
    DependencyRequirement,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConsumerEffectExecution {
    CurrentConsumerEffect,
    DeclarationOnly,
    ScaffoldingOnly,
    BookkeepingOnly,
    ValidationOnly,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConsumerEffectOutcome {
    Added,
    Changed,
    Removed,
    Unchanged,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConsumerEffectBoundary {
    PublicApi,
    CliOrConfiguration,
    WireOrEventSchema,
    PersistedOrSerializedData,
    RenderedOrDiagnosticOutput,
    PublishedArtifact,
    DeploymentOrExternalAutomation,
    RuntimeObservable,
    None,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConsumerEffectDelivery {
    Returned,
    Rendered,
    Persisted,
    LoggedOrDiagnosed,
    Published,
    Deployed,
    ExternalStateMutation,
    ResolvedDependency,
    RuntimeBehavior,
    None,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConsumerEffectVerification {
    DirectChangedCharacters,
    ExecutedTestOrCheck,
    DirectAndExecuted,
    ClaimOnly,
    Unverified,
    None,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PrBreakingDecision {
    Plausible,
    NotDemonstrated,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct PrSemanticSynthesis {
    pub contract_version: String,
    pub id: String,
    pub status: SemanticStatus,
    pub verdicts: Vec<PrDeltaVerdict>,
    pub breaking_plausibility: PrBreakingDecision,
    pub rationale: String,
}

pub fn reconcile_pr_synthesis(
    evidence_id: &str,
    candidates: &[PrSynthesisCandidate],
    synthesis: &PrSemanticSynthesis,
) -> EngineResult<SemanticAssessment> {
    reconcile_pr_synthesis_with_policy(
        evidence_id,
        candidates,
        synthesis,
        false,
        false,
        SEMANTIC_PR_SYNTHESIS_ASSESSMENT_CONTRACT,
    )
}

pub fn reconcile_pr_synthesis_strict_boundary(
    evidence_id: &str,
    candidates: &[PrSynthesisCandidate],
    synthesis: &PrSemanticSynthesis,
) -> EngineResult<SemanticAssessment> {
    reconcile_pr_synthesis_with_policy(
        evidence_id,
        candidates,
        synthesis,
        true,
        false,
        SEMANTIC_PR_SYNTHESIS_ASSESSMENT_CONTRACT,
    )
}

pub fn reconcile_pr_synthesis_strict_runtime_observation(
    evidence_id: &str,
    candidates: &[PrSynthesisCandidate],
    synthesis: &PrSemanticSynthesis,
) -> EngineResult<SemanticAssessment> {
    reconcile_pr_synthesis_with_policy(
        evidence_id,
        candidates,
        synthesis,
        true,
        true,
        SEMANTIC_PR_SYNTHESIS_RUNTIME_OBSERVATION_ASSESSMENT_CONTRACT,
    )
}

fn reconcile_pr_synthesis_with_policy(
    evidence_id: &str,
    candidates: &[PrSynthesisCandidate],
    synthesis: &PrSemanticSynthesis,
    strict_boundary: bool,
    strict_runtime_observation: bool,
    assessment_contract: &str,
) -> EngineResult<SemanticAssessment> {
    if synthesis.contract_version != SEMANTIC_PR_SYNTHESIS_CONTRACT {
        return Err(EngineError::InvalidEvidence(format!(
            "unexpected PR synthesis contract {:?}",
            synthesis.contract_version
        )));
    }
    if synthesis.id != evidence_id {
        return Err(EngineError::InvalidEvidence(
            "PR synthesis id differs from evidence".into(),
        ));
    }

    let candidate_index = candidate_index(candidates)?;
    let verdict_index = verdict_index(&synthesis.verdicts)?;
    if candidate_index.len() != verdict_index.len()
        || candidate_index
            .keys()
            .any(|id| !verdict_index.contains_key(id))
    {
        return Err(EngineError::InvalidEvidence(
            "PR synthesis must return exactly one verdict per candidate".into(),
        ));
    }

    let mut external = false;
    let mut surfaces = BTreeSet::new();
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    let mut reasons = Vec::new();
    for candidate in candidates {
        let verdict = verdict_index
            .get(candidate.delta_id.as_str())
            .ok_or_else(|| {
                EngineError::InvalidEvidence(format!(
                    "missing PR synthesis verdict for {}",
                    candidate.delta_id
                ))
            })?;
        match verdict.support {
            EvidenceSupport::Supported => {
                accepted.push(candidate.delta_id.clone());
                surfaces.insert(candidate.surface);
                external |= reconcile_consumer_effect(
                    &candidate.delta_id,
                    &verdict.consumer_effect,
                    &mut reasons,
                    strict_boundary,
                    strict_runtime_observation,
                )?;
            }
            EvidenceSupport::Unsupported => rejected.push(candidate.delta_id.clone()),
            EvidenceSupport::Uncertain => {
                reasons.push(format!(
                    "pr_synthesis_support_uncertain:{}",
                    candidate.delta_id
                ));
            }
        }
    }

    if synthesis.status != SemanticStatus::Complete {
        reasons.push("pr_synthesis_incomplete".into());
    }
    let breaking = match synthesis.breaking_plausibility {
        PrBreakingDecision::Plausible => {
            if !external {
                if strict_boundary {
                    false
                } else {
                    return Err(EngineError::InvalidEvidence(
                        "breaking PR synthesis requires an external contract change".into(),
                    ));
                }
            } else {
                true
            }
        }
        PrBreakingDecision::NotDemonstrated => false,
        PrBreakingDecision::Unknown => {
            reasons.push("pr_synthesis_breaking_unknown".into());
            false
        }
    };

    accepted.sort();
    rejected.sort();
    reasons.sort();
    Ok(SemanticAssessment {
        contract_version: assessment_contract.into(),
        id: evidence_id.into(),
        status: if reasons.is_empty() {
            AssessmentStatus::Complete
        } else {
            AssessmentStatus::Abstain
        },
        external_contract_change: reasons.is_empty().then_some(external),
        breaking_plausibility: reasons.is_empty().then_some(breaking),
        surfaces: surfaces.into_iter().collect(),
        accepted_delta_ids: accepted,
        rejected_delta_ids: rejected,
        adjudication_reasons: reasons,
    })
}

fn reconcile_consumer_effect(
    delta_id: &str,
    effect: &PrConsumerEffect,
    reasons: &mut Vec<String>,
    strict_boundary: bool,
    strict_runtime_observation: bool,
) -> EngineResult<bool> {
    if effect.scope == ConsumerEffectScope::Unknown {
        reasons.push(format!("pr_synthesis_effect_scope_unknown:{delta_id}"));
        return Ok(false);
    }
    if !effect.scope.is_external() {
        return Ok(false);
    }

    match effect.execution {
        ConsumerEffectExecution::Unknown => {
            reasons.push(format!("pr_synthesis_effect_execution_unknown:{delta_id}"));
            return Ok(false);
        }
        ConsumerEffectExecution::DeclarationOnly
        | ConsumerEffectExecution::ScaffoldingOnly
        | ConsumerEffectExecution::BookkeepingOnly
        | ConsumerEffectExecution::ValidationOnly => return Ok(false),
        ConsumerEffectExecution::CurrentConsumerEffect => {}
    }

    match effect.outcome {
        ConsumerEffectOutcome::Unknown => {
            reasons.push(format!("pr_synthesis_effect_outcome_unknown:{delta_id}"));
            return Ok(false);
        }
        ConsumerEffectOutcome::Unchanged => return Ok(false),
        ConsumerEffectOutcome::Added
        | ConsumerEffectOutcome::Changed
        | ConsumerEffectOutcome::Removed => {}
    }

    match effect.kind {
        ConsumerEffectKind::Unknown => {
            reasons.push(format!("pr_synthesis_effect_kind_unknown:{delta_id}"));
            return Ok(false);
        }
        ConsumerEffectKind::None => {
            return Err(EngineError::InvalidEvidence(format!(
                "current external consumer effect requires a kind for {delta_id}"
            )));
        }
        ConsumerEffectKind::ApiSchema
        | ConsumerEffectKind::RuntimeBehavior
        | ConsumerEffectKind::PersistedData
        | ConsumerEffectKind::DiagnosticOrLog
        | ConsumerEffectKind::Documentation
        | ConsumerEffectKind::ReleaseArtifact
        | ConsumerEffectKind::Automation
        | ConsumerEffectKind::DependencyRequirement => {}
    }

    if effect.evidence.is_empty() {
        reasons.push(format!("pr_synthesis_effect_evidence_missing:{delta_id}"));
        return Ok(false);
    }
    if strict_boundary && !strict_boundary_chain_is_complete(effect, strict_runtime_observation) {
        return Ok(false);
    }
    Ok(true)
}

fn strict_boundary_chain_is_complete(
    effect: &PrConsumerEffect,
    strict_runtime_observation: bool,
) -> bool {
    let (Some(boundary), Some(delivery), Some(verification)) =
        (effect.boundary, effect.delivery, effect.verification)
    else {
        return false;
    };
    if matches!(
        boundary,
        ConsumerEffectBoundary::None | ConsumerEffectBoundary::Unknown
    ) || matches!(
        delivery,
        ConsumerEffectDelivery::None | ConsumerEffectDelivery::Unknown
    ) || matches!(
        verification,
        ConsumerEffectVerification::None
            | ConsumerEffectVerification::Unknown
            | ConsumerEffectVerification::ClaimOnly
            | ConsumerEffectVerification::Unverified
    ) || effect.boundary_evidence.is_empty()
        || effect.delivery_evidence.is_empty()
    {
        return false;
    }
    if effect
        .boundary_evidence
        .iter()
        .all(|span| non_product_evidence_path(&span.file))
    {
        return false;
    }
    if workflow_rooted(effect) && !workflow_delivery_is_external(effect, delivery) {
        return false;
    }

    match effect.kind {
        ConsumerEffectKind::Documentation => false,
        ConsumerEffectKind::Automation => {
            boundary == ConsumerEffectBoundary::DeploymentOrExternalAutomation
                && matches!(
                    delivery,
                    ConsumerEffectDelivery::Published
                        | ConsumerEffectDelivery::Deployed
                        | ConsumerEffectDelivery::ExternalStateMutation
                )
        }
        ConsumerEffectKind::DependencyRequirement => {
            matches!(
                boundary,
                ConsumerEffectBoundary::PublicApi
                    | ConsumerEffectBoundary::PublishedArtifact
                    | ConsumerEffectBoundary::DeploymentOrExternalAutomation
            ) && matches!(
                delivery,
                ConsumerEffectDelivery::Published
                    | ConsumerEffectDelivery::Deployed
                    | ConsumerEffectDelivery::ResolvedDependency
                    | ConsumerEffectDelivery::RuntimeBehavior
            )
        }
        ConsumerEffectKind::RuntimeBehavior => {
            let concrete_delivery = matches!(
                delivery,
                ConsumerEffectDelivery::Returned
                    | ConsumerEffectDelivery::Rendered
                    | ConsumerEffectDelivery::Persisted
                    | ConsumerEffectDelivery::LoggedOrDiagnosed
            );
            let verified_runtime_observation = boundary
                == ConsumerEffectBoundary::RuntimeObservable
                && matches!(
                    verification,
                    ConsumerEffectVerification::ExecutedTestOrCheck
                        | ConsumerEffectVerification::DirectAndExecuted
                )
                && (!strict_runtime_observation
                    || runtime_observation_is_externally_verified(effect));
            if boundary == ConsumerEffectBoundary::RuntimeObservable {
                verified_runtime_observation
            } else {
                concrete_delivery
            }
        }
        ConsumerEffectKind::ApiSchema => matches!(
            boundary,
            ConsumerEffectBoundary::PublicApi
                | ConsumerEffectBoundary::CliOrConfiguration
                | ConsumerEffectBoundary::WireOrEventSchema
                | ConsumerEffectBoundary::PublishedArtifact
        ),
        ConsumerEffectKind::PersistedData => {
            boundary == ConsumerEffectBoundary::PersistedOrSerializedData
                && delivery == ConsumerEffectDelivery::Persisted
        }
        ConsumerEffectKind::DiagnosticOrLog => {
            boundary == ConsumerEffectBoundary::RenderedOrDiagnosticOutput
                && matches!(
                    delivery,
                    ConsumerEffectDelivery::Rendered | ConsumerEffectDelivery::LoggedOrDiagnosed
                )
        }
        ConsumerEffectKind::ReleaseArtifact => {
            boundary == ConsumerEffectBoundary::PublishedArtifact
                && delivery == ConsumerEffectDelivery::Published
        }
        ConsumerEffectKind::None | ConsumerEffectKind::Unknown => false,
    }
}

fn runtime_observation_is_externally_verified(effect: &PrConsumerEffect) -> bool {
    match effect.scope {
        ConsumerEffectScope::DownstreamService => effect
            .boundary_evidence
            .iter()
            .chain(&effect.delivery_evidence)
            .any(|span| external_interaction_signal(&span.evidence)),
        ConsumerEffectScope::EndUser
        | ConsumerEffectScope::Operator
        | ConsumerEffectScope::PublishedIntegrator => effect
            .verification_evidence
            .iter()
            .any(|span| targeted_runtime_observation_signal(&span.evidence)),
        ConsumerEffectScope::None
        | ConsumerEffectScope::RepositoryMaintenance
        | ConsumerEffectScope::Unknown => false,
    }
}

fn external_interaction_signal(evidence: &str) -> bool {
    let evidence = evidence.to_ascii_lowercase();
    [
        "request",
        "query",
        "lookup",
        "remote",
        "network",
        "client",
        "connection",
        "cache.get",
        "cache lookup",
        "cache miss",
    ]
    .iter()
    .any(|signal| evidence.contains(signal))
}

fn targeted_runtime_observation_signal(evidence: &str) -> bool {
    let evidence = evidence.to_ascii_lowercase();
    [
        "benchmark",
        "bench ",
        "asv ",
        "asv_",
        "time_",
        "latency",
        "throughput",
        "memory usage",
        "memory-usage",
        "allocation",
        "allocations",
        "duration",
        "performance",
        "requests/sec",
        "ops/sec",
    ]
    .iter()
    .any(|signal| evidence.contains(signal))
}

fn non_product_evidence_path(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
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
                | "example"
                | "examples"
                | "demo"
                | "demos"
                | "bench"
                | "benches"
                | "benchmark"
                | "benchmarks"
                | "doc"
                | "docs"
                | "documentation"
        )
    }) || [".md", ".mdx", ".rst", ".adoc", ".asciidoc"]
        .iter()
        .any(|extension| path.ends_with(extension))
}

fn workflow_rooted(effect: &PrConsumerEffect) -> bool {
    effect
        .boundary_evidence
        .iter()
        .any(|span| workflow_path(&span.file))
}

fn workflow_path(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    path.starts_with(".github/workflows/") || path.contains("/.github/workflows/")
}

fn workflow_delivery_is_external(
    effect: &PrConsumerEffect,
    delivery: ConsumerEffectDelivery,
) -> bool {
    let evidence = effect
        .boundary_evidence
        .iter()
        .chain(&effect.delivery_evidence)
        .filter(|span| span.file != "pull_request.body")
        .map(|span| span.evidence.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join("\n");
    match delivery {
        ConsumerEffectDelivery::ExternalStateMutation => [
            "git-auto-commit",
            "contents: write",
            "git push",
            "create-pull-request",
            "create_issue",
            "create-issue",
        ]
        .iter()
        .any(|signal| evidence.contains(signal)),
        ConsumerEffectDelivery::Published => [
            "npm publish",
            "cargo publish",
            "docker push",
            "gh release",
            "upload-release-asset",
            "release-action",
            "publish-package",
        ]
        .iter()
        .any(|signal| evidence.contains(signal)),
        ConsumerEffectDelivery::Deployed => {
            ["deploy", "deployment", "kubectl apply", "terraform apply"]
                .iter()
                .any(|signal| evidence.contains(signal))
        }
        _ => false,
    }
}

fn candidate_index(
    candidates: &[PrSynthesisCandidate],
) -> EngineResult<HashMap<&str, &PrSynthesisCandidate>> {
    let mut index = HashMap::new();
    for candidate in candidates {
        if index
            .insert(candidate.delta_id.as_str(), candidate)
            .is_some()
        {
            return Err(EngineError::InvalidEvidence(format!(
                "duplicate PR synthesis candidate {}",
                candidate.delta_id
            )));
        }
    }
    Ok(index)
}

fn verdict_index(verdicts: &[PrDeltaVerdict]) -> EngineResult<HashMap<&str, &PrDeltaVerdict>> {
    let mut index = HashMap::new();
    for verdict in verdicts {
        if index.insert(verdict.delta_id.as_str(), verdict).is_some() {
            return Err(EngineError::InvalidEvidence(format!(
                "duplicate PR synthesis verdict {}",
                verdict.delta_id
            )));
        }
    }
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(id: &str, surface: Surface) -> PrSynthesisCandidate {
        PrSynthesisCandidate {
            delta_id: id.into(),
            surface,
        }
    }

    fn effect(
        scope: ConsumerEffectScope,
        execution: ConsumerEffectExecution,
        outcome: ConsumerEffectOutcome,
    ) -> PrConsumerEffect {
        PrConsumerEffect {
            scope,
            kind: ConsumerEffectKind::RuntimeBehavior,
            execution,
            outcome,
            boundary: None,
            delivery: None,
            verification: None,
            boundary_evidence: Vec::new(),
            delivery_evidence: Vec::new(),
            verification_evidence: Vec::new(),
            evidence: vec![EvidenceSpan {
                file: "src/lib.rs".into(),
                evidence: "exact changed characters".into(),
            }],
            rationale: "test effect".into(),
        }
    }

    fn verdict(
        id: &str,
        support: EvidenceSupport,
        consumer_effect: PrConsumerEffect,
    ) -> PrDeltaVerdict {
        PrDeltaVerdict {
            delta_id: id.into(),
            support,
            consumer_effect,
            rationale: "test".into(),
        }
    }

    fn synthesis(verdicts: Vec<PrDeltaVerdict>) -> PrSemanticSynthesis {
        PrSemanticSynthesis {
            contract_version: SEMANTIC_PR_SYNTHESIS_CONTRACT.into(),
            id: "org/repo#1".into(),
            status: SemanticStatus::Complete,
            verdicts,
            breaking_plausibility: PrBreakingDecision::NotDemonstrated,
            rationale: "test".into(),
        }
    }

    #[test]
    fn derives_external_change_and_surfaces_from_typed_verdicts() {
        let result = reconcile_pr_synthesis(
            "org/repo#1",
            &[
                candidate("C001:D01", Surface::PublicApi),
                candidate("C002:D01", Surface::Dependency),
            ],
            &synthesis(vec![
                verdict(
                    "C001:D01",
                    EvidenceSupport::Supported,
                    effect(
                        ConsumerEffectScope::PublishedIntegrator,
                        ConsumerEffectExecution::CurrentConsumerEffect,
                        ConsumerEffectOutcome::Changed,
                    ),
                ),
                verdict(
                    "C002:D01",
                    EvidenceSupport::Unsupported,
                    effect(
                        ConsumerEffectScope::None,
                        ConsumerEffectExecution::DeclarationOnly,
                        ConsumerEffectOutcome::Unchanged,
                    ),
                ),
            ]),
        )
        .unwrap_or_else(|error| panic!("{error}"));

        assert_eq!(result.status, AssessmentStatus::Complete);
        assert_eq!(result.external_contract_change, Some(true));
        assert_eq!(result.breaking_plausibility, Some(false));
        assert_eq!(result.surfaces, vec![Surface::PublicApi]);
        assert_eq!(result.accepted_delta_ids, vec!["C001:D01"]);
        assert_eq!(result.rejected_delta_ids, vec!["C002:D01"]);
    }

    #[test]
    fn abstains_on_uncertain_support_or_global_breaking() {
        let mut input = synthesis(vec![verdict(
            "C001:D01",
            EvidenceSupport::Uncertain,
            effect(
                ConsumerEffectScope::Unknown,
                ConsumerEffectExecution::Unknown,
                ConsumerEffectOutcome::Unknown,
            ),
        )]);
        input.breaking_plausibility = PrBreakingDecision::Unknown;
        let result = reconcile_pr_synthesis(
            "org/repo#1",
            &[candidate("C001:D01", Surface::PublicApi)],
            &input,
        )
        .unwrap_or_else(|error| panic!("{error}"));

        assert_eq!(result.status, AssessmentStatus::Abstain);
        assert_eq!(result.external_contract_change, None);
        assert_eq!(result.breaking_plausibility, None);
        assert_eq!(
            result.adjudication_reasons,
            vec![
                "pr_synthesis_breaking_unknown",
                "pr_synthesis_support_uncertain:C001:D01",
            ]
        );
    }

    #[test]
    fn rejects_missing_or_duplicate_verdicts() {
        let candidates = [candidate("C001:D01", Surface::PublicApi)];
        assert!(reconcile_pr_synthesis("org/repo#1", &candidates, &synthesis(vec![])).is_err());
        assert!(
            reconcile_pr_synthesis(
                "org/repo#1",
                &candidates,
                &synthesis(vec![
                    verdict(
                        "C001:D01",
                        EvidenceSupport::Supported,
                        effect(
                            ConsumerEffectScope::PublishedIntegrator,
                            ConsumerEffectExecution::CurrentConsumerEffect,
                            ConsumerEffectOutcome::Changed,
                        ),
                    ),
                    verdict(
                        "C001:D01",
                        EvidenceSupport::Supported,
                        effect(
                            ConsumerEffectScope::PublishedIntegrator,
                            ConsumerEffectExecution::CurrentConsumerEffect,
                            ConsumerEffectOutcome::Changed,
                        ),
                    ),
                ]),
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_breaking_without_an_external_change() {
        let mut input = synthesis(vec![verdict(
            "C001:D01",
            EvidenceSupport::Supported,
            effect(
                ConsumerEffectScope::None,
                ConsumerEffectExecution::CurrentConsumerEffect,
                ConsumerEffectOutcome::Changed,
            ),
        )]);
        input.breaking_plausibility = PrBreakingDecision::Plausible;
        assert!(
            reconcile_pr_synthesis(
                "org/repo#1",
                &[candidate("C001:D01", Surface::PublicApi)],
                &input,
            )
            .is_err()
        );
    }

    #[test]
    fn declaration_scaffolding_bookkeeping_and_validation_do_not_auto_promote() {
        for execution in [
            ConsumerEffectExecution::DeclarationOnly,
            ConsumerEffectExecution::ScaffoldingOnly,
            ConsumerEffectExecution::BookkeepingOnly,
            ConsumerEffectExecution::ValidationOnly,
        ] {
            let result = reconcile_pr_synthesis(
                "org/repo#1",
                &[candidate("C001:D01", Surface::PublicApi)],
                &synthesis(vec![verdict(
                    "C001:D01",
                    EvidenceSupport::Supported,
                    effect(
                        ConsumerEffectScope::PublishedIntegrator,
                        execution,
                        ConsumerEffectOutcome::Changed,
                    ),
                )]),
            )
            .unwrap_or_else(|error| panic!("{error}"));

            assert_eq!(result.status, AssessmentStatus::Complete);
            assert_eq!(result.external_contract_change, Some(false));
        }
    }

    #[test]
    fn current_end_user_behavior_is_external_even_for_internal_implementation() {
        let result = reconcile_pr_synthesis(
            "org/repo#1",
            &[candidate("C001:D01", Surface::EventContract)],
            &synthesis(vec![verdict(
                "C001:D01",
                EvidenceSupport::Supported,
                effect(
                    ConsumerEffectScope::EndUser,
                    ConsumerEffectExecution::CurrentConsumerEffect,
                    ConsumerEffectOutcome::Changed,
                ),
            )]),
        )
        .unwrap_or_else(|error| panic!("{error}"));

        assert_eq!(result.status, AssessmentStatus::Complete);
        assert_eq!(result.external_contract_change, Some(true));
    }

    #[test]
    fn strict_policy_rejects_an_unverified_runtime_observation() {
        let mut consumer_effect = effect(
            ConsumerEffectScope::EndUser,
            ConsumerEffectExecution::CurrentConsumerEffect,
            ConsumerEffectOutcome::Changed,
        );
        consumer_effect.boundary = Some(ConsumerEffectBoundary::RuntimeObservable);
        consumer_effect.delivery = Some(ConsumerEffectDelivery::RuntimeBehavior);
        consumer_effect.verification = Some(ConsumerEffectVerification::ClaimOnly);
        consumer_effect.boundary_evidence = consumer_effect.evidence.clone();
        consumer_effect.delivery_evidence = consumer_effect.evidence.clone();

        let result = reconcile_pr_synthesis_strict_boundary(
            "org/repo#1",
            &[candidate("C001:D01", Surface::PublicApi)],
            &synthesis(vec![verdict(
                "C001:D01",
                EvidenceSupport::Supported,
                consumer_effect,
            )]),
        )
        .unwrap_or_else(|error| panic!("{error}"));

        assert_eq!(result.status, AssessmentStatus::Complete);
        assert_eq!(result.external_contract_change, Some(false));
    }

    #[test]
    fn runtime_observation_v2_rejects_a_generic_check_for_an_internal_optimization() {
        let mut consumer_effect = effect(
            ConsumerEffectScope::EndUser,
            ConsumerEffectExecution::CurrentConsumerEffect,
            ConsumerEffectOutcome::Changed,
        );
        consumer_effect.boundary = Some(ConsumerEffectBoundary::RuntimeObservable);
        consumer_effect.delivery = Some(ConsumerEffectDelivery::RuntimeBehavior);
        consumer_effect.verification = Some(ConsumerEffectVerification::DirectAndExecuted);
        consumer_effect.boundary_evidence = consumer_effect.evidence.clone();
        consumer_effect.delivery_evidence = consumer_effect.evidence.clone();
        consumer_effect.verification_evidence = vec![EvidenceSpan {
            file: "pull_request.checks".into(),
            evidence: "unit: SUCCESS".into(),
        }];
        let synthesis = synthesis(vec![verdict(
            "C001:D01",
            EvidenceSupport::Supported,
            consumer_effect,
        )]);
        let candidates = [candidate("C001:D01", Surface::PublicApi)];

        let v1 = reconcile_pr_synthesis_strict_boundary("org/repo#1", &candidates, &synthesis)
            .unwrap_or_else(|error| panic!("{error}"));
        let v2 = reconcile_pr_synthesis_strict_runtime_observation(
            "org/repo#1",
            &candidates,
            &synthesis,
        )
        .unwrap_or_else(|error| panic!("{error}"));

        assert_eq!(v1.external_contract_change, Some(true));
        assert_eq!(v2.external_contract_change, Some(false));
        assert_eq!(
            v2.contract_version,
            SEMANTIC_PR_SYNTHESIS_RUNTIME_OBSERVATION_ASSESSMENT_CONTRACT
        );
    }

    #[test]
    fn runtime_observation_v2_accepts_a_targeted_end_user_measurement() {
        let mut consumer_effect = effect(
            ConsumerEffectScope::EndUser,
            ConsumerEffectExecution::CurrentConsumerEffect,
            ConsumerEffectOutcome::Changed,
        );
        consumer_effect.boundary = Some(ConsumerEffectBoundary::RuntimeObservable);
        consumer_effect.delivery = Some(ConsumerEffectDelivery::RuntimeBehavior);
        consumer_effect.verification = Some(ConsumerEffectVerification::DirectAndExecuted);
        consumer_effect.boundary_evidence = consumer_effect.evidence.clone();
        consumer_effect.delivery_evidence = consumer_effect.evidence.clone();
        consumer_effect.verification_evidence = vec![EvidenceSpan {
            file: "pull_request.body".into(),
            evidence: "ASV benchmark time_fit: 25.5s -> 23.5s".into(),
        }];

        let result = reconcile_pr_synthesis_strict_runtime_observation(
            "org/repo#1",
            &[candidate("C001:D01", Surface::PublicApi)],
            &synthesis(vec![verdict(
                "C001:D01",
                EvidenceSupport::Supported,
                consumer_effect,
            )]),
        )
        .unwrap_or_else(|error| panic!("{error}"));

        assert_eq!(result.external_contract_change, Some(true));
    }

    #[test]
    fn runtime_observation_v2_accepts_a_changed_downstream_interaction() {
        let mut consumer_effect = effect(
            ConsumerEffectScope::DownstreamService,
            ConsumerEffectExecution::CurrentConsumerEffect,
            ConsumerEffectOutcome::Changed,
        );
        consumer_effect.boundary = Some(ConsumerEffectBoundary::RuntimeObservable);
        consumer_effect.delivery = Some(ConsumerEffectDelivery::RuntimeBehavior);
        consumer_effect.verification = Some(ConsumerEffectVerification::DirectAndExecuted);
        consumer_effect.boundary_evidence = vec![EvidenceSpan {
            file: "pull_request.body".into(),
            evidence: "remote-cache requests fall from repeated lookups to one per hash".into(),
        }];
        consumer_effect.delivery_evidence = vec![EvidenceSpan {
            file: "src/orchestrator.ts".into(),
            evidence: "cache.getBatch(tasksToQuery)".into(),
        }];
        consumer_effect.verification_evidence = vec![EvidenceSpan {
            file: "pull_request.checks".into(),
            evidence: "main-linux: SUCCESS".into(),
        }];

        let result = reconcile_pr_synthesis_strict_runtime_observation(
            "org/repo#1",
            &[candidate("C001:D01", Surface::PublicApi)],
            &synthesis(vec![verdict(
                "C001:D01",
                EvidenceSupport::Supported,
                consumer_effect,
            )]),
        )
        .unwrap_or_else(|error| panic!("{error}"));

        assert_eq!(result.external_contract_change, Some(true));
    }

    #[test]
    fn strict_policy_downgrades_breaking_when_rust_vetoes_externality() {
        let mut consumer_effect = effect(
            ConsumerEffectScope::EndUser,
            ConsumerEffectExecution::CurrentConsumerEffect,
            ConsumerEffectOutcome::Changed,
        );
        consumer_effect.boundary = Some(ConsumerEffectBoundary::RuntimeObservable);
        consumer_effect.delivery = Some(ConsumerEffectDelivery::Returned);
        consumer_effect.verification = Some(ConsumerEffectVerification::DirectChangedCharacters);
        consumer_effect.boundary_evidence = consumer_effect.evidence.clone();
        consumer_effect.delivery_evidence = consumer_effect.evidence.clone();
        let mut synthesis = synthesis(vec![verdict(
            "C001:D01",
            EvidenceSupport::Supported,
            consumer_effect,
        )]);
        synthesis.breaking_plausibility = PrBreakingDecision::Plausible;

        let result = reconcile_pr_synthesis_strict_boundary(
            "org/repo#1",
            &[candidate("C001:D01", Surface::PublicApi)],
            &synthesis,
        )
        .unwrap_or_else(|error| panic!("{error}"));

        assert_eq!(result.external_contract_change, Some(false));
        assert_eq!(result.breaking_plausibility, Some(false));
    }

    #[test]
    fn strict_policy_accepts_a_verified_returned_runtime_effect() {
        let mut consumer_effect = effect(
            ConsumerEffectScope::EndUser,
            ConsumerEffectExecution::CurrentConsumerEffect,
            ConsumerEffectOutcome::Changed,
        );
        consumer_effect.boundary = Some(ConsumerEffectBoundary::PublicApi);
        consumer_effect.delivery = Some(ConsumerEffectDelivery::Returned);
        consumer_effect.verification = Some(ConsumerEffectVerification::DirectChangedCharacters);
        consumer_effect.boundary_evidence = consumer_effect.evidence.clone();
        consumer_effect.delivery_evidence = consumer_effect.evidence.clone();

        let result = reconcile_pr_synthesis_strict_boundary(
            "org/repo#1",
            &[candidate("C001:D01", Surface::PublicApi)],
            &synthesis(vec![verdict(
                "C001:D01",
                EvidenceSupport::Supported,
                consumer_effect,
            )]),
        )
        .unwrap_or_else(|error| panic!("{error}"));

        assert_eq!(result.status, AssessmentStatus::Complete);
        assert_eq!(result.external_contract_change, Some(true));
    }

    #[test]
    fn strict_policy_never_promotes_documentation() {
        let mut consumer_effect = effect(
            ConsumerEffectScope::EndUser,
            ConsumerEffectExecution::CurrentConsumerEffect,
            ConsumerEffectOutcome::Changed,
        );
        consumer_effect.kind = ConsumerEffectKind::Documentation;
        consumer_effect.boundary = Some(ConsumerEffectBoundary::PublishedArtifact);
        consumer_effect.delivery = Some(ConsumerEffectDelivery::Published);
        consumer_effect.verification = Some(ConsumerEffectVerification::DirectChangedCharacters);
        consumer_effect.boundary_evidence = consumer_effect.evidence.clone();
        consumer_effect.delivery_evidence = consumer_effect.evidence.clone();

        let result = reconcile_pr_synthesis_strict_boundary(
            "org/repo#1",
            &[candidate("C001:D01", Surface::PublicApi)],
            &synthesis(vec![verdict(
                "C001:D01",
                EvidenceSupport::Supported,
                consumer_effect,
            )]),
        )
        .unwrap_or_else(|error| panic!("{error}"));

        assert_eq!(result.external_contract_change, Some(false));
    }

    #[test]
    fn strict_policy_rejects_workflow_scheduling_without_external_mutation() {
        let mut consumer_effect = effect(
            ConsumerEffectScope::Operator,
            ConsumerEffectExecution::CurrentConsumerEffect,
            ConsumerEffectOutcome::Changed,
        );
        consumer_effect.kind = ConsumerEffectKind::Automation;
        consumer_effect.boundary = Some(ConsumerEffectBoundary::DeploymentOrExternalAutomation);
        consumer_effect.delivery = Some(ConsumerEffectDelivery::ExternalStateMutation);
        consumer_effect.verification = Some(ConsumerEffectVerification::DirectChangedCharacters);
        consumer_effect.boundary_evidence = vec![EvidenceSpan {
            file: ".github/workflows/ci.yml".into(),
            evidence: "on: pull_request".into(),
        }];
        consumer_effect.delivery_evidence = vec![EvidenceSpan {
            file: ".github/workflows/ci.yml".into(),
            evidence: "if: needs.detect-changes.outputs.should_run == 'true'".into(),
        }];

        let result = reconcile_pr_synthesis_strict_boundary(
            "org/repo#1",
            &[candidate("C001:D01", Surface::Deployment)],
            &synthesis(vec![verdict(
                "C001:D01",
                EvidenceSupport::Supported,
                consumer_effect,
            )]),
        )
        .unwrap_or_else(|error| panic!("{error}"));

        assert_eq!(result.external_contract_change, Some(false));
    }

    #[test]
    fn strict_policy_accepts_workflow_with_durable_repository_mutation() {
        let mut consumer_effect = effect(
            ConsumerEffectScope::Operator,
            ConsumerEffectExecution::CurrentConsumerEffect,
            ConsumerEffectOutcome::Added,
        );
        consumer_effect.kind = ConsumerEffectKind::Automation;
        consumer_effect.boundary = Some(ConsumerEffectBoundary::DeploymentOrExternalAutomation);
        consumer_effect.delivery = Some(ConsumerEffectDelivery::ExternalStateMutation);
        consumer_effect.verification = Some(ConsumerEffectVerification::DirectChangedCharacters);
        consumer_effect.boundary_evidence = vec![EvidenceSpan {
            file: ".github/workflows/examples.yml".into(),
            evidence: "permissions: contents: write".into(),
        }];
        consumer_effect.delivery_evidence = vec![EvidenceSpan {
            file: ".github/workflows/examples.yml".into(),
            evidence: "uses: stefanzweifel/git-auto-commit-action@v4".into(),
        }];

        let result = reconcile_pr_synthesis_strict_boundary(
            "org/repo#1",
            &[candidate("C001:D01", Surface::Deployment)],
            &synthesis(vec![verdict(
                "C001:D01",
                EvidenceSupport::Supported,
                consumer_effect,
            )]),
        )
        .unwrap_or_else(|error| panic!("{error}"));

        assert_eq!(result.external_contract_change, Some(true));
    }

    #[test]
    fn strict_policy_rejects_a_boundary_that_exists_only_in_examples() {
        let mut consumer_effect = effect(
            ConsumerEffectScope::EndUser,
            ConsumerEffectExecution::CurrentConsumerEffect,
            ConsumerEffectOutcome::Changed,
        );
        consumer_effect.kind = ConsumerEffectKind::ApiSchema;
        consumer_effect.boundary = Some(ConsumerEffectBoundary::CliOrConfiguration);
        consumer_effect.delivery = Some(ConsumerEffectDelivery::ResolvedDependency);
        consumer_effect.verification = Some(ConsumerEffectVerification::DirectChangedCharacters);
        consumer_effect.boundary_evidence = vec![EvidenceSpan {
            file: "examples/Cargo.toml".into(),
            evidence: "default = []".into(),
        }];
        consumer_effect.delivery_evidence = consumer_effect.boundary_evidence.clone();

        let result = reconcile_pr_synthesis_strict_boundary(
            "org/repo#1",
            &[candidate("C001:D01", Surface::Configuration)],
            &synthesis(vec![verdict(
                "C001:D01",
                EvidenceSupport::Supported,
                consumer_effect,
            )]),
        )
        .unwrap_or_else(|error| panic!("{error}"));

        assert_eq!(result.external_contract_change, Some(false));
    }

    #[test]
    fn abstains_when_a_current_external_effect_has_no_evidence() {
        let mut consumer_effect = effect(
            ConsumerEffectScope::Operator,
            ConsumerEffectExecution::CurrentConsumerEffect,
            ConsumerEffectOutcome::Changed,
        );
        consumer_effect.evidence.clear();
        let result = reconcile_pr_synthesis(
            "org/repo#1",
            &[candidate("C001:D01", Surface::EventContract)],
            &synthesis(vec![verdict(
                "C001:D01",
                EvidenceSupport::Supported,
                consumer_effect,
            )]),
        )
        .unwrap_or_else(|error| panic!("{error}"));

        assert_eq!(result.status, AssessmentStatus::Abstain);
        assert_eq!(result.external_contract_change, None);
        assert_eq!(
            result.adjudication_reasons,
            vec!["pr_synthesis_effect_evidence_missing:C001:D01"]
        );
    }

    #[test]
    fn abstains_when_consumer_effect_scope_is_unknown() {
        let result = reconcile_pr_synthesis(
            "org/repo#1",
            &[candidate("C001:D01", Surface::PublicApi)],
            &synthesis(vec![verdict(
                "C001:D01",
                EvidenceSupport::Supported,
                effect(
                    ConsumerEffectScope::Unknown,
                    ConsumerEffectExecution::Unknown,
                    ConsumerEffectOutcome::Unknown,
                ),
            )]),
        )
        .unwrap_or_else(|error| panic!("{error}"));

        assert_eq!(result.status, AssessmentStatus::Abstain);
        assert_eq!(
            result.adjudication_reasons,
            vec!["pr_synthesis_effect_scope_unknown:C001:D01"]
        );
    }
}
