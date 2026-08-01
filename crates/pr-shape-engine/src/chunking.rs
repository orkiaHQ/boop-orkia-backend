//! Deterministic planning and reduction for semantic analysis of large patches.
//!
//! The LLM transport remains outside the engine. This module makes the parts
//! that must replay exactly -- patch partitioning and assessment reduction --
//! product-owned Rust contracts.

use std::collections::{BTreeSet, HashSet};

use serde::{Deserialize, Serialize};

use crate::{
    AssessmentStatus, EngineError, EngineResult, FileEvidence, PullRequestEvidence,
    SemanticAssessment, Surface,
};

pub const SEMANTIC_CHUNK_PLAN_CONTRACT: &str = "pr-shape-semantic-chunk-plan-v1";
pub const SEMANTIC_CHUNK_ASSESSMENT_CONTRACT: &str = "pr-shape-semantic-chunk-assessment-v1-shadow";
pub const DEFAULT_SEMANTIC_CHUNK_PATCH_CHARS: usize = 45_000;
pub const DEFAULT_SEMANTIC_CHUNK_FILES: usize = 32;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SemanticChunkPlan {
    pub contract_version: String,
    pub evidence_id: String,
    pub head_sha: String,
    pub max_patch_chars: usize,
    pub max_files: usize,
    pub source_file_count: usize,
    pub source_patch_chars: usize,
    pub chunks: Vec<SemanticEvidenceChunk>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SemanticEvidenceChunk {
    pub index: usize,
    pub count: usize,
    pub patch_chars: usize,
    pub source_file_count: usize,
    pub evidence: PullRequestEvidence,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct IndexedSemanticAssessment {
    pub chunk_index: usize,
    pub adjudicated: bool,
    pub assessment: SemanticAssessment,
}

pub fn plan_semantic_chunks(
    evidence: &PullRequestEvidence,
    max_patch_chars: usize,
    max_files: usize,
) -> EngineResult<SemanticChunkPlan> {
    if max_patch_chars == 0 || max_files == 0 {
        return Err(EngineError::InvalidEvidence(
            "semantic chunk limits must be greater than zero".into(),
        ));
    }
    let source_patch_chars = evidence.files.iter().map(file_patch_chars).sum();
    let fragments: Vec<FileEvidence> = evidence
        .files
        .iter()
        .flat_map(|file| fragment_file(file, max_patch_chars))
        .collect();
    let mut file_groups: Vec<Vec<FileEvidence>> = Vec::new();
    let mut current = Vec::new();
    let mut current_patch_chars: usize = 0;
    for fragment in fragments {
        let fragment_chars = file_patch_chars(&fragment);
        if !current.is_empty()
            && (current.len() == max_files
                || current_patch_chars.saturating_add(fragment_chars) > max_patch_chars)
        {
            file_groups.push(std::mem::take(&mut current));
            current_patch_chars = 0;
        }
        current_patch_chars = current_patch_chars.saturating_add(fragment_chars);
        current.push(fragment);
    }
    if !current.is_empty() || file_groups.is_empty() {
        file_groups.push(current);
    }
    let count = file_groups.len();
    let chunks = file_groups
        .into_iter()
        .enumerate()
        .map(|(index, files)| {
            let patch_chars = files.iter().map(file_patch_chars).sum();
            let mut chunk_evidence = evidence.clone();
            chunk_evidence.files = files;
            SemanticEvidenceChunk {
                index,
                count,
                patch_chars,
                source_file_count: evidence.files.len(),
                evidence: chunk_evidence,
            }
        })
        .collect();
    Ok(SemanticChunkPlan {
        contract_version: SEMANTIC_CHUNK_PLAN_CONTRACT.into(),
        evidence_id: evidence.id.clone(),
        head_sha: evidence.head_sha.clone(),
        max_patch_chars,
        max_files,
        source_file_count: evidence.files.len(),
        source_patch_chars,
        chunks,
    })
}

pub fn aggregate_semantic_chunks(
    evidence_id: &str,
    expected_chunks: usize,
    assessments: &[IndexedSemanticAssessment],
) -> EngineResult<SemanticAssessment> {
    if expected_chunks == 0 || assessments.len() != expected_chunks {
        return Err(EngineError::InvalidEvidence(format!(
            "expected {expected_chunks} semantic chunks, received {}",
            assessments.len()
        )));
    }
    let mut indexes = HashSet::new();
    for item in assessments {
        if item.chunk_index >= expected_chunks || !indexes.insert(item.chunk_index) {
            return Err(EngineError::InvalidEvidence(
                "semantic chunk indexes must be unique and contiguous".into(),
            ));
        }
        if item.assessment.id != evidence_id {
            return Err(EngineError::InvalidEvidence(format!(
                "semantic chunk {} has PR id {:?}, expected {:?}",
                item.chunk_index, item.assessment.id, evidence_id
            )));
        }
    }
    if (0..expected_chunks).any(|index| !indexes.contains(&index)) {
        return Err(EngineError::InvalidEvidence(
            "semantic chunk indexes must be unique and contiguous".into(),
        ));
    }

    let incomplete: Vec<String> = assessments
        .iter()
        .filter(|item| item.assessment.status != AssessmentStatus::Complete)
        .map(|item| format!("semantic_chunk_incomplete:{}", item.chunk_index))
        .collect();
    if !incomplete.is_empty() {
        return Ok(SemanticAssessment {
            contract_version: SEMANTIC_CHUNK_ASSESSMENT_CONTRACT.into(),
            id: evidence_id.into(),
            status: AssessmentStatus::Abstain,
            external_contract_change: None,
            breaking_plausibility: None,
            surfaces: Vec::new(),
            accepted_delta_ids: Vec::new(),
            rejected_delta_ids: Vec::new(),
            adjudication_reasons: incomplete,
        });
    }

    let mut external = false;
    let mut breaking = false;
    let mut surfaces = BTreeSet::new();
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    for item in assessments {
        external |= item.assessment.external_contract_change == Some(true);
        breaking |= item.assessment.breaking_plausibility == Some(true);
        surfaces.extend(item.assessment.surfaces.iter().copied());
        accepted.extend(namespaced_ids(
            item.chunk_index,
            &item.assessment.accepted_delta_ids,
        ));
        rejected.extend(namespaced_ids(
            item.chunk_index,
            &item.assessment.rejected_delta_ids,
        ));
    }
    Ok(SemanticAssessment {
        contract_version: SEMANTIC_CHUNK_ASSESSMENT_CONTRACT.into(),
        id: evidence_id.into(),
        status: AssessmentStatus::Complete,
        external_contract_change: Some(external),
        breaking_plausibility: Some(breaking),
        surfaces: surfaces.into_iter().collect::<Vec<Surface>>(),
        accepted_delta_ids: accepted,
        rejected_delta_ids: rejected,
        adjudication_reasons: Vec::new(),
    })
}

fn namespaced_ids(chunk_index: usize, ids: &[String]) -> Vec<String> {
    ids.iter()
        .map(|id| format!("C{:03}:{id}", chunk_index + 1))
        .collect()
}

fn fragment_file(file: &FileEvidence, max_patch_chars: usize) -> Vec<FileEvidence> {
    let Some(patch) = file.patch.as_deref() else {
        return vec![file.clone()];
    };
    split_text(patch, max_patch_chars)
        .into_iter()
        .map(|fragment| {
            let mut file = file.clone();
            file.patch = Some(fragment);
            file
        })
        .collect()
}

fn split_text(text: &str, max_chars: usize) -> Vec<String> {
    if text.chars().count() <= max_chars {
        return vec![text.into()];
    }
    let mut chunks = Vec::new();
    let mut current = String::new();
    let mut current_chars = 0;
    for line in text.split_inclusive('\n') {
        let line_chars = line.chars().count();
        if line_chars > max_chars {
            if !current.is_empty() {
                chunks.push(std::mem::take(&mut current));
                current_chars = 0;
            }
            let mut fragment = String::new();
            let mut fragment_chars = 0;
            for character in line.chars() {
                fragment.push(character);
                fragment_chars += 1;
                if fragment_chars == max_chars {
                    chunks.push(std::mem::take(&mut fragment));
                    fragment_chars = 0;
                }
            }
            if !fragment.is_empty() {
                current = fragment;
                current_chars = fragment_chars;
            }
            continue;
        }
        if current_chars + line_chars > max_chars && !current.is_empty() {
            chunks.push(std::mem::take(&mut current));
            current_chars = 0;
        }
        current.push_str(line);
        current_chars += line_chars;
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

fn file_patch_chars(file: &FileEvidence) -> usize {
    file.patch
        .as_deref()
        .map_or(0, |patch| patch.chars().count())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EVIDENCE_CONTRACT, EvidenceCompleteness, PullRequestStats, SEMANTIC_CONTRACT};

    fn evidence(files: Vec<FileEvidence>) -> PullRequestEvidence {
        PullRequestEvidence {
            contract_version: EVIDENCE_CONTRACT.into(),
            id: "org/repo#1".into(),
            repository: "org/repo".into(),
            number: 1,
            head_sha: "abc".into(),
            title: "large change".into(),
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

    fn file(path: &str, patch: Option<&str>) -> FileEvidence {
        FileEvidence {
            path: path.into(),
            additions: None,
            deletions: None,
            change_type: Some("MODIFIED".into()),
            patch: patch.map(str::to_owned),
        }
    }

    fn assessment(id: &str, external: bool, status: AssessmentStatus) -> SemanticAssessment {
        SemanticAssessment {
            contract_version: SEMANTIC_CONTRACT.into(),
            id: id.into(),
            status,
            external_contract_change: Some(external),
            breaking_plausibility: Some(false),
            surfaces: external.then_some(Surface::PublicApi).into_iter().collect(),
            accepted_delta_ids: external.then(|| "D01".into()).into_iter().collect(),
            rejected_delta_ids: Vec::new(),
            adjudication_reasons: Vec::new(),
        }
    }

    #[test]
    fn partitions_files_and_large_utf8_patches_without_losing_text() {
        let input = evidence(vec![
            file("src/a.rs", Some("one\ntwo\nthree\n")),
            file("src/b.rs", Some("éééééé")),
            file("README.md", None),
        ]);
        let plan = plan_semantic_chunks(&input, 5, 2).unwrap_or_else(|error| panic!("{error}"));
        assert!(plan.chunks.len() > 2);
        assert!(plan.chunks.iter().all(|chunk| chunk.patch_chars <= 5));
        assert!(
            plan.chunks
                .iter()
                .all(|chunk| chunk.evidence.files.len() <= 2)
        );
        let a: String = plan
            .chunks
            .iter()
            .flat_map(|chunk| &chunk.evidence.files)
            .filter(|file| file.path == "src/a.rs")
            .filter_map(|file| file.patch.as_deref())
            .collect();
        let b: String = plan
            .chunks
            .iter()
            .flat_map(|chunk| &chunk.evidence.files)
            .filter(|file| file.path == "src/b.rs")
            .filter_map(|file| file.patch.as_deref())
            .collect();
        assert_eq!(a, "one\ntwo\nthree\n");
        assert_eq!(b, "éééééé");
    }

    #[test]
    fn complete_chunks_reduce_with_boolean_or_and_namespaced_ids() {
        let result = aggregate_semantic_chunks(
            "org/repo#1",
            2,
            &[
                IndexedSemanticAssessment {
                    chunk_index: 0,
                    adjudicated: false,
                    assessment: assessment("org/repo#1", false, AssessmentStatus::Complete),
                },
                IndexedSemanticAssessment {
                    chunk_index: 1,
                    adjudicated: true,
                    assessment: assessment("org/repo#1", true, AssessmentStatus::Complete),
                },
            ],
        )
        .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(result.status, AssessmentStatus::Complete);
        assert_eq!(result.external_contract_change, Some(true));
        assert_eq!(result.surfaces, vec![Surface::PublicApi]);
        assert_eq!(result.accepted_delta_ids, vec!["C002:D01"]);
    }

    #[test]
    fn one_incomplete_chunk_forces_a_global_abstention() {
        let result = aggregate_semantic_chunks(
            "org/repo#1",
            2,
            &[
                IndexedSemanticAssessment {
                    chunk_index: 0,
                    adjudicated: false,
                    assessment: assessment("org/repo#1", true, AssessmentStatus::Complete),
                },
                IndexedSemanticAssessment {
                    chunk_index: 1,
                    adjudicated: false,
                    assessment: assessment("org/repo#1", false, AssessmentStatus::Abstain),
                },
            ],
        )
        .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(result.status, AssessmentStatus::Abstain);
        assert_eq!(result.external_contract_change, None);
        assert_eq!(
            result.adjudication_reasons,
            vec!["semantic_chunk_incomplete:1"]
        );
    }
}
