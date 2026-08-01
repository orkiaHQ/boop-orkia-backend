use super::*;
use crate::model::{EVIDENCE_CONTRACT, EvidenceCompleteness, FileEvidence, PullRequestStats};

#[test]
fn deterministic_hints_cover_weak_v1_surfaces() {
    let evidence = sample_evidence(vec![FileEvidence {
        path: ".github/workflows/deploy.yaml".into(),
        additions: Some(2),
        deletions: Some(1),
        change_type: Some("MODIFIED".into()),
        patch: Some("+ runs-on: macos\n+ node-version: 24\n+ process.env.NPM_TOKEN".into()),
    }]);
    let surfaces: BTreeSet<Surface> = CandidateDetector
        .detect(&evidence)
        .into_iter()
        .map(|hint| hint.surface)
        .collect();
    assert!(surfaces.contains(&Surface::Deployment));
    assert!(surfaces.contains(&Surface::Environment));
    assert!(surfaces.contains(&Surface::PlatformToolchainCompatibility));
}

#[test]
fn supported_external_delta_produces_complete_assessment() {
    let extraction = extraction(Visibility::CrossService);
    let verification = verification(Visibility::CrossService, EvidenceSupport::Supported);
    let assessment =
        reconcile_semantics(&extraction, &verification).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(assessment.status, AssessmentStatus::Complete);
    assert_eq!(assessment.external_contract_change, Some(true));
    assert_eq!(assessment.breaking_plausibility, Some(false));
}

#[test]
fn disagreement_routes_to_automated_adjudication() {
    let extraction = extraction(Visibility::InternalOnly);
    let verification = verification(Visibility::CrossService, EvidenceSupport::Supported);
    let assessment =
        reconcile_semantics(&extraction, &verification).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        assessment.status,
        AssessmentStatus::NeedsAutomatedAdjudication
    );
    assert_eq!(assessment.external_contract_change, None);
}

#[test]
fn adjudication_resolves_visibility_disagreement() {
    let extraction = extraction(Visibility::InternalOnly);
    let verification = verification(Visibility::CrossService, EvidenceSupport::Supported);
    let adjudication = DeltaAdjudication {
        contract_version: SEMANTIC_CONTRACT.into(),
        id: extraction.id.clone(),
        status: SemanticStatus::Complete,
        verdicts: verification.verdicts.clone(),
        rationale: "cross-service consumer is visible in the patch".into(),
    };
    let assessment = reconcile_with_adjudication(&extraction, &verification, &adjudication)
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(assessment.status, AssessmentStatus::Complete);
    assert_eq!(assessment.external_contract_change, Some(true));
}

#[test]
fn unresolved_adjudication_abstains_instead_of_failing() {
    let extraction = extraction(Visibility::InternalOnly);
    let verification = verification(Visibility::CrossService, EvidenceSupport::Supported);
    let mut verdicts = verification.verdicts.clone();
    verdicts[0].support = EvidenceSupport::Uncertain;
    let adjudication = DeltaAdjudication {
        contract_version: SEMANTIC_CONTRACT.into(),
        id: extraction.id.clone(),
        status: SemanticStatus::Complete,
        verdicts,
        rationale: "evidence cannot resolve the consumer boundary".into(),
    };
    let assessment = reconcile_with_adjudication(&extraction, &verification, &adjudication)
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(assessment.status, AssessmentStatus::Abstain);
    assert_eq!(assessment.external_contract_change, None);
}

fn extraction(visibility: Visibility) -> DeltaExtraction {
    DeltaExtraction {
        contract_version: SEMANTIC_CONTRACT.into(),
        id: "acme/api#1".into(),
        status: SemanticStatus::Complete,
        reviewed_surfaces: Surface::ALL
            .into_iter()
            .map(|surface| SurfaceReview {
                surface,
                outcome: if surface == Surface::EventContract {
                    ReviewOutcome::Changed
                } else {
                    ReviewOutcome::NotChanged
                },
                rationale: "reviewed".into(),
            })
            .collect(),
        deltas: vec![delta(visibility)],
        unknowns: Vec::new(),
    }
}

fn verification(visibility: Visibility, support: EvidenceSupport) -> DeltaVerification {
    DeltaVerification {
        contract_version: SEMANTIC_CONTRACT.into(),
        id: "acme/api#1".into(),
        status: SemanticStatus::Complete,
        verdicts: vec![DeltaVerdict {
            delta_id: "D01".into(),
            support,
            visibility,
            compatibility: Compatibility::NonBreaking,
            rationale: "verified".into(),
        }],
        missed_deltas: Vec::new(),
        unknowns: Vec::new(),
    }
}

fn delta(visibility: Visibility) -> ContractDelta {
    ContractDelta {
        delta_id: "D01".into(),
        surface: Surface::EventContract,
        subject: "notification payload".into(),
        before: "null".into(),
        after: "empty string".into(),
        consumer: "notification service".into(),
        proposed_visibility: visibility,
        evidence: vec![EvidenceSpan {
            file: "src/message.rs".into(),
            evidence: "payload field changed".into(),
        }],
    }
}

fn sample_evidence(files: Vec<FileEvidence>) -> PullRequestEvidence {
    PullRequestEvidence {
        contract_version: EVIDENCE_CONTRACT.into(),
        id: "acme/api#1".into(),
        repository: "acme/api".into(),
        number: 1,
        head_sha: "abc".into(),
        title: "change".into(),
        body: String::new(),
        author_is_bot: Some(false),
        stats: PullRequestStats::default(),
        files,
        commits: Vec::new(),
        checks: Vec::new(),
        linked_issues: Vec::new(),
        coordination: Default::default(),
        reach: Default::default(),
        completeness: EvidenceCompleteness::default(),
    }
}
