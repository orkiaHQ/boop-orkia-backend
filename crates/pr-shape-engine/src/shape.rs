use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::baseline::empirical_percentile;
use crate::canonical::canonical_sha256;
use crate::change_signal_guard::{
    CHANGE_SIGNAL_CHALLENGE_POLICY_CONTRACT, ChangeSignalChallengeDecision,
    compose_change_signal_challenge,
};
use crate::error::{EngineError, EngineResult};
use crate::features::FeatureExtractor;
use crate::model::{
    Axis, AxisStatus, BASELINE_CONTRACT, FORMULA_CONTRACT, PullRequestEvidence, PullRequestShape,
    RepositoryBaseline, ShapeAxes, ShapeProvenance,
};
use crate::semantic::{AssessmentStatus, SemanticAssessment, Surface};

pub const MIN_BASELINE_PULL_REQUESTS: u64 = 20;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ChangeSignalChallengeShape {
    pub shape: PullRequestShape,
    pub decision: ChangeSignalChallengeDecision,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ShapeBuilder;

impl ShapeBuilder {
    pub fn build(
        &self,
        evidence: &PullRequestEvidence,
        baseline: Option<&RepositoryBaseline>,
        semantic: Option<&SemanticAssessment>,
    ) -> EngineResult<PullRequestShape> {
        let features = FeatureExtractor.extract(evidence)?;
        if let Some(baseline) = baseline {
            if !baseline
                .repository
                .eq_ignore_ascii_case(&evidence.repository)
            {
                return Err(EngineError::InvalidEvidence(format!(
                    "baseline {} does not match {}",
                    baseline.repository, evidence.repository
                )));
            }
        }
        let usable_baseline = baseline.filter(|baseline| {
            baseline.population.pull_request_count >= MIN_BASELINE_PULL_REQUESTS
        });
        let axes = ShapeAxes {
            volume: volume_axis(&features, usable_baseline),
            dispersion: dispersion_axis(&features, usable_baseline),
            boundary_exposure: boundary_axis(semantic),
            downstream_reach: downstream_axis(evidence),
            evidence_gap: evidence_gap_axis(evidence, &features),
            coordination: coordination_axis(evidence, &features, usable_baseline),
        };
        Ok(PullRequestShape {
            id: evidence.id.clone(),
            head_sha: evidence.head_sha.clone(),
            axes,
            provenance: ShapeProvenance {
                evidence_contract: evidence.contract_version.clone(),
                feature_contract: features.contract_version,
                baseline_contract: baseline
                    .map(|value| value.contract_version.clone())
                    .unwrap_or_else(|| BASELINE_CONTRACT.into()),
                formula_contract: FORMULA_CONTRACT.into(),
                evidence_sha256: canonical_sha256(evidence)?,
                baseline_sha256: baseline.map(canonical_sha256).transpose()?,
                semantic_contract: semantic.map(|value| value.contract_version.clone()),
                semantic_sha256: semantic.map(canonical_sha256).transpose()?,
                semantic_policy_contract: None,
                semantic_policy_sha256: None,
            },
        })
    }

    pub fn build_with_change_signal_challenge(
        &self,
        evidence: &PullRequestEvidence,
        baseline: Option<&RepositoryBaseline>,
        baseline_semantic: &SemanticAssessment,
        challenger_semantic: &SemanticAssessment,
        challenger_eligible: bool,
    ) -> EngineResult<ChangeSignalChallengeShape> {
        let decision = compose_change_signal_challenge(
            evidence,
            baseline_semantic,
            challenger_semantic,
            challenger_eligible,
        )?;
        let mut shape = self.build(evidence, baseline, Some(&decision.assessment))?;
        shape.provenance.semantic_policy_contract =
            Some(CHANGE_SIGNAL_CHALLENGE_POLICY_CONTRACT.into());
        shape.provenance.semantic_policy_sha256 = Some(canonical_sha256(&decision)?);
        Ok(ChangeSignalChallengeShape { shape, decision })
    }
}

fn volume_axis(
    features: &crate::model::RawFeatures,
    baseline: Option<&RepositoryBaseline>,
) -> Axis {
    let Some(baseline) = baseline else {
        return unknown_axis("repository baseline requires at least 20 historical PRs");
    };
    let samples = [
        percentile_fact("churn", features.churn, &baseline.distributions.churn),
        percentile_fact(
            "changed_files",
            features.changed_files,
            &baseline.distributions.changed_files,
        ),
        percentile_fact("commits", features.commits, &baseline.distributions.commits),
    ];
    percentile_axis(
        samples,
        "mean empirical percentile of churn, changed files and commits",
    )
}

fn dispersion_axis(
    features: &crate::model::RawFeatures,
    baseline: Option<&RepositoryBaseline>,
) -> Axis {
    let Some(baseline) = baseline else {
        return unknown_axis("repository baseline requires at least 20 historical PRs");
    };
    let samples = [percentile_fact(
        "module_count",
        Some(features.module_count),
        &baseline.distributions.module_count,
    )];
    percentile_axis(
        samples,
        "repository-relative percentile of changed module count; file entropy was removed after frozen development-grid selection and out-of-sample confirmation",
    )
}

fn boundary_axis(semantic: Option<&SemanticAssessment>) -> Axis {
    let Some(semantic) = semantic.filter(|value| value.status == AssessmentStatus::Complete) else {
        return unknown_axis("complete semantic assessment unavailable");
    };
    let external = semantic.external_contract_change.unwrap_or(false);
    let surface_fraction = semantic.surfaces.len() as f64 / Surface::ALL.len() as f64;
    let value = if external {
        0.5 + surface_fraction / 2.0
    } else {
        surface_fraction / 2.0
    };
    let mut facts = BTreeMap::new();
    facts.insert("external_contract_change".into(), Value::Bool(external));
    facts.insert(
        "breaking_plausibility".into(),
        json!(semantic.breaking_plausibility),
    );
    facts.insert("surface_count".into(), json!(semantic.surfaces.len()));
    facts.insert("surfaces".into(), json!(semantic.surfaces));
    Axis {
        value: Some(value.clamp(0.0, 1.0)),
        status: AxisStatus::Estimated,
        basis: "external boundary half-plane plus fraction of ten reviewed surfaces; breaking plausibility is retained as an unscored fact".into(),
        facts,
        missing: Vec::new(),
    }
}

/// Downstream reach measured from the repository's resolved import graph: who
/// imports the files this PR changes (depth 1..=n), plus cross-repo consumers.
/// Deterministic — no LLM. The value is a percentile of this PR's inbound fan-in
/// against the repository's own per-file fan-in distribution (a real baseline),
/// or unscored (`None`) when the repo is too small to form one. Unknown when the
/// scan graph is unavailable — never a fabricated reach.
fn downstream_axis(evidence: &PullRequestEvidence) -> Axis {
    let reach = &evidence.reach;
    if reach.status == crate::model::ReachStatus::GraphUnavailable {
        return unknown_axis("repository scan graph unavailable");
    }
    let mut facts = BTreeMap::new();
    facts.insert("direct_importers".into(), json!(reach.direct_importers));
    facts.insert(
        "transitive_importers".into(),
        json!(reach.transitive_importers),
    );
    facts.insert("max_depth".into(), json!(reach.max_depth));
    facts.insert(
        "cross_repository_consumers".into(),
        json!(reach.cross_repo_consumers),
    );
    facts.insert("covered_files".into(), json!(reach.covered_files));
    facts.insert("changed_files".into(), json!(reach.changed_files));
    facts.insert("fanin_percentile".into(), json!(reach.fanin_percentile));
    let partial = reach.status == crate::model::ReachStatus::PartialCoverage;
    let missing = [
        partial.then_some("scan_graph.file_coverage".into()),
        reach
            .fanin_percentile
            .is_none()
            .then_some("baseline.repository_fanin_distribution".into()),
    ]
    .into_iter()
    .flatten()
    .collect();
    Axis {
        // A percentile against the repo's own fan-in distribution when there is
        // one; otherwise the reach is measured but left unscored (facts carry it).
        value: reach.fanin_percentile.map(|value| value.clamp(0.0, 1.0)),
        status: if partial {
            AxisStatus::Partial
        } else {
            AxisStatus::Observed
        },
        basis: "inbound import fan-in percentile against the repository's per-file distribution"
            .into(),
        facts,
        missing,
    }
}

fn evidence_gap_axis(evidence: &PullRequestEvidence, features: &crate::model::RawFeatures) -> Axis {
    let test_gap = evidence.completeness.files_complete.then(|| {
        f64::from(
            features.implementation_file_count > 0 && features.role_aware_test_file_count == 0,
        )
    });
    let ci_gap = match (features.checks_passed, features.checks_total) {
        (Some(passed), Some(total)) if total > 0 => 1.0 - passed as f64 / total as f64,
        (Some(0), Some(0)) => 1.0,
        _ => return evidence_gap_from_available(evidence, features, test_gap, None),
    };
    evidence_gap_from_available(evidence, features, test_gap, Some(ci_gap))
}

fn evidence_gap_from_available(
    evidence: &PullRequestEvidence,
    features: &crate::model::RawFeatures,
    test_gap: Option<f64>,
    ci_gap: Option<f64>,
) -> Axis {
    let components: Vec<f64> = [test_gap, ci_gap].into_iter().flatten().collect();
    if components.is_empty() {
        return unknown_axis("test and CI evidence collection incomplete");
    }
    let mut facts = BTreeMap::new();
    facts.insert("test_gap".into(), json!(test_gap));
    facts.insert("ci_gap".into(), json!(ci_gap));
    facts.insert(
        "file_role_policy".into(),
        json!(crate::file_role::FILE_ROLE_POLICY_VERSION),
    );
    facts.insert(
        "implementation_files".into(),
        json!(features.implementation_file_count),
    );
    facts.insert(
        "role_aware_test_files".into(),
        json!(features.role_aware_test_file_count),
    );
    facts.insert(
        "non_runtime_files".into(),
        json!(features.non_runtime_file_count),
    );
    facts.insert("checks_passed".into(), json!(features.checks_passed));
    facts.insert("checks_total".into(), json!(features.checks_total));
    facts.insert(
        "files_complete".into(),
        json!(evidence.completeness.files_complete),
    );
    facts.insert(
        "checks_complete".into(),
        json!(evidence.completeness.checks_complete),
    );
    let missing = [
        (!evidence.completeness.files_complete).then_some("files.collection".into()),
        (!evidence.completeness.checks_complete).then_some("checks.collection".into()),
    ]
    .into_iter()
    .flatten()
    .collect();
    Axis {
        value: Some((components.iter().sum::<f64>() / components.len() as f64).clamp(0.0, 1.0)),
        status: if components.len() == 2 {
            AxisStatus::Observed
        } else {
            AxisStatus::Partial
        },
        basis:
            "equal mean of available role-aware binary changed-test and collected-CI evidence gaps"
                .into(),
        facts,
        missing,
    }
}

fn coordination_axis(
    evidence: &PullRequestEvidence,
    features: &crate::model::RawFeatures,
    baseline: Option<&RepositoryBaseline>,
) -> Axis {
    let module_percentile = baseline.and_then(|baseline| {
        empirical_percentile(&features.module_count, &baseline.distributions.module_count)
    });
    let linked_repositories: BTreeSet<&str> = evidence
        .linked_issues
        .iter()
        .map(|issue| issue.repository.as_str())
        .filter(|repository| !repository.eq_ignore_ascii_case(&evidence.repository))
        .collect();
    let concurrency_observed = evidence.coordination.related_pull_count.is_some();
    if module_percentile.is_none()
        && !concurrency_observed
        && !evidence.completeness.linked_issues_complete
    {
        return unknown_axis("coordination scope and concurrency evidence unavailable");
    }
    let mut facts = BTreeMap::new();
    facts.insert("module_count_percentile".into(), json!(module_percentile));
    facts.insert(
        "cross_repository_links".into(),
        json!(linked_repositories.len()),
    );
    facts.insert(
        "related_open_pulls".into(),
        json!(evidence.coordination.related_pull_count),
    );
    facts.insert(
        "collision_peers".into(),
        json!(evidence.coordination.collision_peer_count),
    );
    facts.insert(
        "dependency_peers".into(),
        json!(evidence.coordination.dependency_peer_count),
    );
    Axis {
        value: None,
        status: AxisStatus::Partial,
        basis: "unscored observed concurrency and scope facts pending outcome validation and ownership evidence".into(),
        facts,
        missing: [
            (!concurrency_observed).then_some("concurrent_changes.collection".into()),
            module_percentile.is_none().then_some("baseline.module_percentile".into()),
            Some("ownership.changed_teams".into()),
            Some("review.requested_teams".into()),
            Some("coordination.outcome_validation".into()),
        ]
        .into_iter()
        .flatten()
        .collect(),
    }
}

fn percentile_fact(
    name: &'static str,
    value: Option<u64>,
    distribution: &[u64],
) -> (&'static str, Option<f64>) {
    (
        name,
        value.and_then(|value| empirical_percentile(&value, distribution)),
    )
}

fn percentile_axis<const N: usize>(samples: [(&str, Option<f64>); N], basis: &str) -> Axis {
    let observed: Vec<(&str, f64)> = samples
        .iter()
        .filter_map(|(name, value)| value.map(|value| (*name, value)))
        .collect();
    if observed.is_empty() {
        return unknown_axis("required feature distributions unavailable");
    }
    let value = observed.iter().map(|(_, value)| value).sum::<f64>() / observed.len() as f64;
    let facts = observed
        .iter()
        .map(|(name, value)| (format!("{name}_percentile"), json!(value)))
        .collect();
    let missing = samples
        .iter()
        .filter(|(_, value)| value.is_none())
        .map(|(name, _)| format!("{name}_percentile"))
        .collect();
    Axis {
        value: Some(value.clamp(0.0, 1.0)),
        status: if observed.len() == N {
            AxisStatus::Observed
        } else {
            AxisStatus::Partial
        },
        basis: basis.into(),
        facts,
        missing,
    }
}

fn unknown_axis(reason: &str) -> Axis {
    Axis {
        value: None,
        status: AxisStatus::Unknown,
        basis: reason.into(),
        facts: BTreeMap::new(),
        missing: vec![reason.into()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        BaselinePopulation, CheckContextEvidence, CheckEvidence, CommitEvidence, EVIDENCE_CONTRACT,
        EvidenceCompleteness, FeatureDistributions, FileEvidence, PullRequestStats,
    };
    use crate::semantic::SEMANTIC_CONTRACT;

    #[test]
    fn builds_six_bounded_axes_with_explicit_provenance() {
        let evidence = sample_evidence();
        let baseline = sample_baseline(20);
        let semantic = sample_semantic(AssessmentStatus::Complete);
        let shape = ShapeBuilder
            .build(&evidence, Some(&baseline), Some(&semantic))
            .unwrap_or_else(|error| panic!("{error}"));
        let axes = [
            &shape.axes.volume,
            &shape.axes.dispersion,
            &shape.axes.boundary_exposure,
            &shape.axes.downstream_reach,
            &shape.axes.evidence_gap,
            &shape.axes.coordination,
        ];
        assert!(
            axes.iter()
                .filter_map(|axis| axis.value)
                .all(|value| (0.0..=1.0).contains(&value))
        );
        assert_eq!(shape.axes.boundary_exposure.status, AxisStatus::Estimated);
        assert!(
            shape
                .axes
                .dispersion
                .facts
                .contains_key("module_count_percentile")
        );
        assert!(
            !shape
                .axes
                .dispersion
                .facts
                .contains_key("normalized_file_entropy_percentile")
        );
        assert_eq!(
            shape.axes.boundary_exposure.facts["breaking_plausibility"],
            false
        );
        assert_eq!(shape.axes.coordination.status, AxisStatus::Partial);
        assert_eq!(shape.axes.coordination.value, None);
        assert_eq!(shape.axes.coordination.facts["related_open_pulls"], 2);
        assert_eq!(shape.axes.coordination.facts["collision_peers"], 1);
        assert_eq!(shape.axes.evidence_gap.value, Some(0.0));
        assert_eq!(shape.provenance.formula_contract, FORMULA_CONTRACT);
        assert_eq!(
            shape.provenance.semantic_contract.as_deref(),
            Some(SEMANTIC_CONTRACT)
        );
        assert!(shape.provenance.semantic_sha256.is_some());
    }

    #[test]
    fn builds_the_real_shape_from_the_admitted_conservative_policy() {
        let mut evidence = sample_evidence();
        evidence.files[0].patch = Some("-return old_response;\n+return new_response;".into());
        let mut baseline = sample_semantic(AssessmentStatus::Complete);
        baseline.external_contract_change = Some(false);
        baseline.surfaces.clear();
        let challenger = sample_semantic(AssessmentStatus::Complete);
        let result = ShapeBuilder
            .build_with_change_signal_challenge(&evidence, None, &baseline, &challenger, true)
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            result.decision.source,
            crate::ChangeSignalDecisionSource::ChallengerAdmitted
        );
        assert_eq!(
            result.shape.axes.boundary_exposure.facts["external_contract_change"],
            true
        );
        assert_eq!(
            result.shape.provenance.semantic_policy_contract.as_deref(),
            Some(CHANGE_SIGNAL_CHALLENGE_POLICY_CONTRACT)
        );
        assert!(result.shape.provenance.semantic_policy_sha256.is_some());
    }

    #[test]
    fn downstream_reach_is_a_measured_percentile_not_a_semantic_proxy() {
        let mut evidence = sample_evidence();
        evidence.reach = crate::model::ReachEvidence {
            status: crate::model::ReachStatus::Measured,
            covered_files: 2,
            changed_files: 2,
            direct_importers: 9,
            transitive_importers: 21,
            max_depth: 3,
            cross_repo_consumers: 1,
            fanin_percentile: Some(0.82),
        };
        let shape = ShapeBuilder
            .build(&evidence, None, None)
            .unwrap_or_else(|error| panic!("{error}"));
        let axis = &shape.axes.downstream_reach;
        assert_eq!(axis.status, AxisStatus::Observed);
        assert_eq!(axis.value, Some(0.82));
        assert_eq!(axis.facts["direct_importers"], 9);
        assert_eq!(axis.facts["cross_repository_consumers"], 1);
        assert!(axis.missing.is_empty());
    }

    #[test]
    fn downstream_reach_without_a_scan_graph_is_unknown() {
        // Default reach status is GraphUnavailable — no scan, no fabricated reach.
        let shape = ShapeBuilder
            .build(&sample_evidence(), None, None)
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(shape.axes.downstream_reach.status, AxisStatus::Unknown);
        assert_eq!(shape.axes.downstream_reach.value, None);
    }

    #[test]
    fn downstream_reach_measured_but_unscored_when_repo_too_small() {
        let mut evidence = sample_evidence();
        evidence.reach = crate::model::ReachEvidence {
            status: crate::model::ReachStatus::PartialCoverage,
            covered_files: 1,
            changed_files: 2,
            direct_importers: 3,
            transitive_importers: 3,
            max_depth: 1,
            cross_repo_consumers: 0,
            fanin_percentile: None,
        };
        let shape = ShapeBuilder
            .build(&evidence, None, None)
            .unwrap_or_else(|error| panic!("{error}"));
        let axis = &shape.axes.downstream_reach;
        // Measured (facts present) but unscored (no repo baseline) and partial.
        assert_eq!(axis.status, AxisStatus::Partial);
        assert_eq!(axis.value, None);
        assert_eq!(axis.facts["direct_importers"], 3);
        assert!(
            axis.missing
                .contains(&"baseline.repository_fanin_distribution".to_string())
        );
        assert!(
            axis.missing
                .contains(&"scan_graph.file_coverage".to_string())
        );
    }

    #[test]
    fn refuses_to_fabricate_numeric_baseline_axes_from_too_few_prs() {
        let evidence = sample_evidence();
        let baseline = sample_baseline(19);
        let shape = ShapeBuilder
            .build(&evidence, Some(&baseline), None)
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(shape.axes.volume.status, AxisStatus::Unknown);
        assert_eq!(shape.axes.volume.value, None);
        assert_eq!(shape.axes.dispersion.status, AxisStatus::Unknown);
        assert_eq!(shape.axes.coordination.status, AxisStatus::Partial);
        assert_eq!(shape.axes.coordination.value, None);
        assert_eq!(shape.axes.boundary_exposure.status, AxisStatus::Unknown);
        assert_eq!(shape.axes.downstream_reach.status, AxisStatus::Unknown);
    }

    #[test]
    fn incomplete_ci_collection_is_partial_not_a_maximal_gap() {
        let mut evidence = sample_evidence();
        evidence.checks.clear();
        evidence.completeness.checks_complete = false;
        let shape = ShapeBuilder
            .build(&evidence, None, None)
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(shape.axes.evidence_gap.status, AxisStatus::Partial);
        assert_eq!(shape.axes.evidence_gap.value, Some(0.0));
        assert_eq!(shape.axes.evidence_gap.missing, vec!["checks.collection"]);
    }

    #[test]
    fn collected_absence_of_ci_is_an_observed_evidence_gap() {
        let mut evidence = sample_evidence();
        evidence.checks.clear();
        let shape = ShapeBuilder
            .build(&evidence, None, None)
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(shape.axes.evidence_gap.status, AxisStatus::Observed);
        assert_eq!(shape.axes.evidence_gap.value, Some(0.5));
        assert!(shape.axes.evidence_gap.missing.is_empty());
    }

    #[test]
    fn active_role_policy_recognizes_go_tests() {
        let mut evidence = sample_evidence();
        evidence.files[1].path = "pkg/api/api_test.go".into();
        evidence.completeness.checks_complete = false;
        let shape = ShapeBuilder
            .build(&evidence, None, None)
            .unwrap_or_else(|error| panic!("{error}"));
        let axis = &shape.axes.evidence_gap;
        assert_eq!(axis.value, Some(0.0));
        assert_eq!(axis.facts["test_gap"], 0.0);
        assert_eq!(axis.facts["role_aware_test_files"], 1);
        assert!(!axis.facts.contains_key("evidence_gap_shadow_v3"));
    }

    #[test]
    fn active_role_policy_does_not_demand_tests_for_documentation_only_changes() {
        let mut evidence = sample_evidence();
        evidence.files = vec![FileEvidence {
            path: "docs/api.md".into(),
            additions: Some(20),
            deletions: Some(2),
            change_type: Some("MODIFIED".into()),
            patch: Some("@@".into()),
        }];
        evidence.completeness.checks_complete = false;
        let shape = ShapeBuilder
            .build(&evidence, None, None)
            .unwrap_or_else(|error| panic!("{error}"));
        let axis = &shape.axes.evidence_gap;
        assert_eq!(axis.value, Some(0.0));
        assert_eq!(axis.facts["implementation_files"], 0);
        assert_eq!(axis.facts["non_runtime_files"], 1);
        assert_eq!(axis.facts["test_gap"], 0.0);
        assert!(!axis.facts.contains_key("evidence_gap_shadow_v3"));
    }

    fn sample_evidence() -> PullRequestEvidence {
        PullRequestEvidence {
            contract_version: EVIDENCE_CONTRACT.into(),
            id: "acme/api#42".into(),
            repository: "acme/api".into(),
            number: 42,
            head_sha: "abc".into(),
            title: "change api".into(),
            body: String::new(),
            author_is_bot: Some(false),
            stats: PullRequestStats {
                additions: Some(16),
                deletions: Some(4),
                changed_files: Some(2),
                commits: Some(2),
            },
            files: vec![
                FileEvidence {
                    path: "src/api.rs".into(),
                    additions: Some(16),
                    deletions: Some(4),
                    change_type: Some("MODIFIED".into()),
                    patch: Some("@@".into()),
                },
                FileEvidence {
                    path: "tests/api_test.rs".into(),
                    additions: Some(8),
                    deletions: Some(0),
                    change_type: Some("MODIFIED".into()),
                    patch: Some("@@".into()),
                },
            ],
            commits: vec![CommitEvidence {
                oid: "abc".into(),
                message: "change".into(),
                authored_at: None,
            }],
            checks: vec![CheckEvidence {
                commit_oid: "abc".into(),
                state: "SUCCESS".into(),
                context_count: 1,
                contexts: vec![CheckContextEvidence {
                    name: "test".into(),
                    kind: "check_run".into(),
                    conclusion: "SUCCESS".into(),
                }],
            }],
            linked_issues: Vec::new(),
            coordination: crate::model::CoordinationEvidence {
                related_pull_count: Some(2),
                collision_peer_count: Some(1),
                dependency_peer_count: Some(0),
            },
            reach: crate::model::ReachEvidence::default(),
            completeness: EvidenceCompleteness {
                stats_complete: true,
                files_complete: true,
                patches_complete: true,
                commits_complete: true,
                checks_complete: true,
                linked_issues_complete: true,
            },
        }
    }

    fn sample_baseline(count: u64) -> RepositoryBaseline {
        RepositoryBaseline {
            contract_version: BASELINE_CONTRACT.into(),
            repository: "acme/api".into(),
            population: BaselinePopulation {
                pull_request_count: count,
                observed_from: None,
                observed_until: None,
                selection: "closed historical PRs".into(),
            },
            distributions: FeatureDistributions {
                churn: (1..=count).collect(),
                changed_files: (1..=count).collect(),
                commits: (1..=count).collect(),
                module_count: (1..=count).collect(),
                normalized_file_entropy: (1..=count)
                    .map(|value| value as f64 / count as f64)
                    .collect(),
            },
            source_evidence_sha256: "baseline".into(),
        }
    }

    fn sample_semantic(status: AssessmentStatus) -> SemanticAssessment {
        SemanticAssessment {
            contract_version: SEMANTIC_CONTRACT.into(),
            id: "acme/api#42".into(),
            status,
            external_contract_change: Some(true),
            breaking_plausibility: Some(false),
            surfaces: vec![Surface::PublicApi],
            accepted_delta_ids: vec!["D01".into()],
            rejected_delta_ids: Vec::new(),
            adjudication_reasons: Vec::new(),
        }
    }
}
