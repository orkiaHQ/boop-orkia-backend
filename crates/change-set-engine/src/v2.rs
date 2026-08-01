use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::metrics::{ChangeSetMetrics, Count};
use super::suppression::{Confidence, GroupingSignal, GroupingSignalKind};
use super::{
    Artifact, ArtifactKind, ChangeSet, CoordinationEvidence, DetectedRelation, DetectionProjection,
    Edge, EdgeKind, EvidenceDirection, EvidenceKind, EvidenceStrength, Member, PlanStep,
    RelationKind, Signal, SignalColor, collision, graph, links, title,
};

const MAX_PRS: usize = 12;
const MAX_REPOS: usize = 5;

#[derive(Debug)]
struct Candidate {
    left: usize,
    right: usize,
    evidence_indices: Vec<usize>,
    strong: usize,
    independent: usize,
    covered: usize,
    tie: String,
}

pub(super) fn derive(artifacts: &[Artifact]) -> DetectionProjection {
    let pulls: Vec<&Artifact> = artifacts
        .iter()
        .filter(|artifact| {
            artifact.kind == ArtifactKind::PullRequest
                && artifact.closed_at.is_none()
                && !artifact.baseline_only
                && !is_promotion(artifact)
        })
        .collect();
    if pulls.len() < 2 {
        return DetectionProjection::default();
    }

    let by_key: HashMap<String, &Artifact> = artifacts
        .iter()
        .map(|artifact| (artifact.key(), artifact))
        .collect();
    let evidence = collect_evidence(artifacts, &pulls);
    let mut clusters: Vec<Vec<String>> = pulls.iter().map(|pull| vec![pull.key()]).collect();
    clusters.sort();
    let mut formative = BTreeSet::new();

    loop {
        let mut candidates = Vec::new();
        for left in 0..clusters.len() {
            for right in (left + 1)..clusters.len() {
                if let Some(candidate) = candidate(left, right, &clusters, &evidence, &by_key) {
                    candidates.push(candidate);
                }
            }
        }
        candidates.sort_by(compare_candidates);
        let Some(winner) = candidates.into_iter().next() else {
            break;
        };
        formative.extend(winner.evidence_indices);
        let mut merged = clusters[winner.left].clone();
        merged.extend(clusters[winner.right].iter().cloned());
        merged.sort();
        merged.dedup();
        clusters[winner.left] = merged;
        clusters.remove(winner.right);
    }

    clusters.retain(|cluster| cluster.len() >= 2);
    clusters.sort();
    let cluster_by_member: HashMap<String, usize> = clusters
        .iter()
        .enumerate()
        .flat_map(|(index, cluster)| cluster.iter().cloned().map(move |member| (member, index)))
        .collect();

    let mut sets: Vec<ChangeSet> = clusters
        .iter()
        .enumerate()
        .map(|(index, cluster)| {
            build_set(
                cluster,
                &by_key,
                &evidence,
                &formative,
                &cluster_by_member,
                index,
            )
        })
        .collect();
    sets.sort_by(|left, right| left.key.cmp(&right.key));

    let set_key_by_member: HashMap<String, String> = sets
        .iter()
        .flat_map(|set| {
            set.member_keys
                .iter()
                .cloned()
                .map(move |member| (member, set.key.clone()))
        })
        .collect();
    let relations = build_relations(&evidence, &set_key_by_member);

    DetectionProjection {
        sets,
        evidence,
        relations,
    }
}

fn compare_candidates(left: &Candidate, right: &Candidate) -> Ordering {
    right
        .strong
        .cmp(&left.strong)
        .then(right.independent.cmp(&left.independent))
        .then(right.covered.cmp(&left.covered))
        .then(left.tie.cmp(&right.tie))
}

fn candidate(
    left: usize,
    right: usize,
    clusters: &[Vec<String>],
    evidence: &[CoordinationEvidence],
    by_key: &HashMap<String, &Artifact>,
) -> Option<Candidate> {
    let a: HashSet<&str> = clusters[left].iter().map(String::as_str).collect();
    let b: HashSet<&str> = clusters[right].iter().map(String::as_str).collect();
    let evidence_indices: Vec<usize> = evidence
        .iter()
        .enumerate()
        .filter(|(_, edge)| {
            (a.contains(edge.from.as_str()) && b.contains(edge.to.as_str()))
                || (a.contains(edge.to.as_str()) && b.contains(edge.from.as_str()))
        })
        .map(|(index, _)| index)
        .collect();
    if evidence_indices.is_empty() {
        return None;
    }

    let strong = evidence_indices
        .iter()
        .filter(|index| evidence[**index].strength == EvidenceStrength::Strong)
        .count();
    let independent: BTreeSet<(EvidenceKind, String)> = evidence_indices
        .iter()
        .map(|index| (evidence[*index].kind, evidence[*index].evidence_key.clone()))
        .collect();
    let endpoints_a: BTreeSet<&str> = evidence_indices
        .iter()
        .flat_map(|index| {
            let edge = &evidence[*index];
            [edge.from.as_str(), edge.to.as_str()]
        })
        .filter(|endpoint| a.contains(endpoint))
        .collect();
    let endpoints_b: BTreeSet<&str> = evidence_indices
        .iter()
        .flat_map(|index| {
            let edge = &evidence[*index];
            [edge.from.as_str(), edge.to.as_str()]
        })
        .filter(|endpoint| b.contains(endpoint))
        .collect();
    let pair_count: BTreeSet<(&str, &str)> = evidence_indices
        .iter()
        .map(|index| {
            let edge = &evidence[*index];
            if a.contains(edge.from.as_str()) {
                (edge.from.as_str(), edge.to.as_str())
            } else {
                (edge.to.as_str(), edge.from.as_str())
            }
        })
        .collect();

    let qualifies = match (clusters[left].len(), clusters[right].len()) {
        (1, 1) => strong >= 1 || independent.len() >= 2,
        (1, _) => strong >= 1 || endpoints_b.len() >= 2,
        (_, 1) => strong >= 1 || endpoints_a.len() >= 2,
        _ => {
            strong >= 1 && pair_count.len() >= 2 && endpoints_a.len() >= 2 && endpoints_b.len() >= 2
        }
    };
    if !qualifies {
        return None;
    }

    let mut members = clusters[left].clone();
    members.extend(clusters[right].iter().cloned());
    members.sort();
    members.dedup();
    if members.len() > MAX_PRS {
        return None;
    }
    let repos: BTreeSet<String> = members
        .iter()
        .filter_map(|key| by_key.get(key).map(|artifact| repo_key(artifact)))
        .collect();
    if repos.len() > MAX_REPOS {
        return None;
    }

    Some(Candidate {
        left,
        right,
        evidence_indices,
        strong,
        independent: independent.len(),
        covered: endpoints_a.len() + endpoints_b.len(),
        tie: members.join("|"),
    })
}

fn collect_evidence(artifacts: &[Artifact], pulls: &[&Artifact]) -> Vec<CoordinationEvidence> {
    let mut out = Vec::new();
    let mut pulls_by_external: HashMap<String, Vec<&Artifact>> = HashMap::new();
    let mut issues_by_external: HashMap<String, Vec<&Artifact>> = HashMap::new();
    let mut issues_by_repo_number: HashMap<(String, u64), Vec<&Artifact>> = HashMap::new();
    for artifact in artifacts {
        let external = artifact.external_id.to_ascii_lowercase();
        if artifact.kind == ArtifactKind::PullRequest {
            pulls_by_external
                .entry(external)
                .or_default()
                .push(artifact);
        } else {
            issues_by_external
                .entry(external)
                .or_default()
                .push(artifact);
            if let Some(number) = artifact.number() {
                issues_by_repo_number
                    .entry((repo_key(artifact), number))
                    .or_default()
                    .push(artifact);
            }
        }
    }

    let mut issue_refs: HashMap<String, Vec<&Artifact>> = HashMap::new();
    let mut file_owners: HashMap<(String, String), Vec<&Artifact>> = HashMap::new();
    for pull in pulls {
        for file in &pull.files {
            if !collision::is_excluded(&file.path) {
                file_owners
                    .entry((repo_key(pull), file.path.clone()))
                    .or_default()
                    .push(pull);
            }
        }
    }

    for pull in pulls {
        let text = format!("{}\n{}", pull.title, pull.body);
        for reference in links::pull_urls(&text)
            .into_iter()
            .chain(links::qualified_refs(&text))
        {
            let key = reference.external_id().to_ascii_lowercase();
            let Some(target) = unique(&pulls_by_external, &key) else {
                continue;
            };
            push(
                &mut out,
                pull,
                target,
                (
                    EvidenceKind::PullReference,
                    EvidenceStrength::Weak,
                    EvidenceDirection::Symmetric,
                ),
                format!("pull:{key}"),
                format!("explicit reference to {}", target.external_id),
                None,
            );
        }
        for number in links::local_pull_numbers(&text) {
            let Some(target) = unique_pull_in_repo(pulls, pull, number) else {
                continue;
            };
            push(
                &mut out,
                pull,
                target,
                (
                    EvidenceKind::PullReference,
                    EvidenceStrength::Weak,
                    EvidenceDirection::Symmetric,
                ),
                format!("pull:{}", target.key()),
                format!("explicit reference to {}", target.external_id),
                None,
            );
        }

        for reference in links::issue_urls(&text)
            .into_iter()
            .chain(links::qualified_refs(&text))
        {
            let key = reference.external_id().to_ascii_lowercase();
            if let Some(issue) = unique(&issues_by_external, &key) {
                issue_refs.entry(issue.key()).or_default().push(pull);
            }
        }
        let branch_numbers = pull
            .head_ref
            .as_deref()
            .map(links::branch_numbers)
            .unwrap_or_default();
        for number in links::related_local_numbers(&text)
            .into_iter()
            .chain(branch_numbers)
        {
            let lookup = (repo_key(pull), number);
            if let Some(issue) = unique(&issues_by_repo_number, &lookup) {
                issue_refs.entry(issue.key()).or_default().push(pull);
            }
        }

        for number in links::directional_upstream_numbers(&text) {
            if let Some(target) = unique_pull_in_repo(pulls, pull, number) {
                push(
                    &mut out,
                    target,
                    pull,
                    (
                        EvidenceKind::DeclaredDependency,
                        EvidenceStrength::Strong,
                        EvidenceDirection::Directed,
                    ),
                    format!("dependency:{}:{}", target.key(), pull.key()),
                    "declared dependency".into(),
                    None,
                );
            }
        }
        for reference in links::directional_upstream_refs(&text) {
            let key = reference.external_id().to_ascii_lowercase();
            if let Some(target) = unique(&pulls_by_external, &key) {
                push(
                    &mut out,
                    target,
                    pull,
                    (
                        EvidenceKind::DeclaredDependency,
                        EvidenceStrength::Strong,
                        EvidenceDirection::Directed,
                    ),
                    format!("dependency:{}:{}", target.key(), pull.key()),
                    "declared dependency".into(),
                    None,
                );
            }
        }

        for path in links::source_paths(&text) {
            if collision::is_excluded(&path) {
                continue;
            }
            for target in file_owners
                .get(&(repo_key(pull), path.clone()))
                .into_iter()
                .flatten()
            {
                push(
                    &mut out,
                    pull,
                    target,
                    (
                        EvidenceKind::SourcePathMention,
                        EvidenceStrength::Weak,
                        EvidenceDirection::Symmetric,
                    ),
                    format!("path:{path}"),
                    format!("mentions {path}"),
                    None,
                );
            }
        }
    }

    for (issue_key, mut owners) in issue_refs {
        let evidence_repository_id = artifacts
            .iter()
            .find(|artifact| artifact.key() == issue_key)
            .and_then(|artifact| artifact.repository_id);
        owners.sort_by_key(|pull| pull.key());
        owners.dedup_by_key(|pull| pull.key());
        for left in 0..owners.len() {
            for right in (left + 1)..owners.len() {
                push(
                    &mut out,
                    owners[left],
                    owners[right],
                    (
                        EvidenceKind::CommonIssue,
                        EvidenceStrength::Weak,
                        EvidenceDirection::Symmetric,
                    ),
                    format!("issue:{issue_key}"),
                    format!("common issue {issue_key}"),
                    None,
                );
                if let Some(edge) = out.last_mut() {
                    edge.evidence_repository_id = evidence_repository_id;
                }
            }
        }
    }

    collect_stacks(pulls, &mut out);
    collect_collisions(pulls, &mut out);
    out.sort_by(evidence_order);
    out.dedup_by(|left, right| {
        left.from == right.from
            && left.to == right.to
            && left.kind == right.kind
            && left.evidence_key == right.evidence_key
    });
    out
}

fn collect_stacks(pulls: &[&Artifact], out: &mut Vec<CoordinationEvidence>) {
    let mut heads: HashMap<(String, String), Vec<&Artifact>> = HashMap::new();
    for pull in pulls {
        if let Some(head) = pull.head_ref.as_deref() {
            heads
                .entry((repo_key(pull), head.to_ascii_lowercase()))
                .or_default()
                .push(pull);
        }
    }
    for pull in pulls {
        let Some(base) = pull.base_ref.as_deref() else {
            continue;
        };
        if is_long_lived(base) {
            continue;
        }
        for parent in heads
            .get(&(repo_key(pull), base.to_ascii_lowercase()))
            .into_iter()
            .flatten()
        {
            push(
                out,
                parent,
                pull,
                (
                    EvidenceKind::StackedBranch,
                    EvidenceStrength::Strong,
                    EvidenceDirection::Directed,
                ),
                format!("stack:{}:{}", parent.key(), pull.key()),
                format!("{} is based on {}", pull.external_id, base),
                None,
            );
        }
    }
}

fn collect_collisions(pulls: &[&Artifact], out: &mut Vec<CoordinationEvidence>) {
    let mut by_path: HashMap<(String, String), Vec<&Artifact>> = HashMap::new();
    for pull in pulls {
        for file in &pull.files {
            if !collision::is_excluded(&file.path) {
                by_path
                    .entry((repo_key(pull), file.path.clone()))
                    .or_default()
                    .push(pull);
            }
        }
    }
    let mut candidates = BTreeSet::new();
    for owners in by_path.values() {
        for left in 0..owners.len() {
            for right in (left + 1)..owners.len() {
                candidates.insert((owners[left].key(), owners[right].key()));
            }
        }
    }
    let by_key: HashMap<String, &Artifact> = pulls.iter().map(|pull| (pull.key(), *pull)).collect();
    for (left, right) in candidates {
        let (Some(a), Some(b)) = (by_key.get(&left), by_key.get(&right)) else {
            continue;
        };
        for overlap in collision::overlaps(&a.files, &b.files) {
            let (kind, strength) = if overlap.line_jaccard > 0.0 {
                (EvidenceKind::LineCollision, EvidenceStrength::Strong)
            } else {
                (EvidenceKind::SharedFile, EvidenceStrength::Weak)
            };
            push(
                out,
                a,
                b,
                (kind, strength, EvidenceDirection::Symmetric),
                format!("file:{}", overlap.path),
                format!("both edit {}", overlap.path),
                Some(overlap.line_jaccard),
            );
        }
    }
}

fn push(
    out: &mut Vec<CoordinationEvidence>,
    from: &Artifact,
    to: &Artifact,
    classification: (EvidenceKind, EvidenceStrength, EvidenceDirection),
    evidence_key: String,
    detail: String,
    line_jaccard: Option<f64>,
) {
    let (kind, strength, direction) = classification;
    if from.key() == to.key() {
        return;
    }
    let (from_key, to_key) = if direction == EvidenceDirection::Symmetric && from.key() > to.key() {
        (to.key(), from.key())
    } else {
        (from.key(), to.key())
    };
    out.push(CoordinationEvidence {
        from: from_key,
        to: to_key,
        kind,
        strength,
        direction,
        evidence_key,
        evidence_repository_id: from.repository_id,
        detail,
        line_jaccard,
    });
}

fn build_set(
    cluster: &[String],
    by_key: &HashMap<String, &Artifact>,
    evidence: &[CoordinationEvidence],
    formative: &BTreeSet<usize>,
    cluster_by_member: &HashMap<String, usize>,
    cluster_index: usize,
) -> ChangeSet {
    let pulls: Vec<&Artifact> = cluster
        .iter()
        .filter_map(|key| by_key.get(key).copied())
        .collect();
    let internal: Vec<(usize, &CoordinationEvidence)> = evidence
        .iter()
        .enumerate()
        .filter(|(_, edge)| {
            cluster_by_member.get(&edge.from) == Some(&cluster_index)
                && cluster_by_member.get(&edge.to) == Some(&cluster_index)
        })
        .collect();
    let formative_evidence: Vec<CoordinationEvidence> = internal
        .iter()
        .filter(|(index, _)| formative.contains(index))
        .map(|(_, edge)| (*edge).clone())
        .collect();
    let dependency_pairs: Vec<(String, String)> = internal
        .iter()
        .filter(|(_, edge)| {
            matches!(
                edge.kind,
                EvidenceKind::DeclaredDependency | EvidenceKind::StackedBranch
            )
        })
        .map(|(_, edge)| (edge.from.clone(), edge.to.clone()))
        .collect();
    let rank: HashMap<String, i64> = pulls.iter().map(|pull| (pull.key(), pull.rank())).collect();
    let order = graph::topo_order(cluster, &dependency_pairs, &rank);

    let issue = common_issue(&formative_evidence, cluster, by_key);
    let issues: Vec<&Artifact> = issue.into_iter().collect();
    let (title, title_source) = title::derive_title(&issues, &order, by_key);
    let repos: BTreeSet<String> = pulls.iter().map(|pull| repo_key(pull)).collect();
    let shared_files: BTreeSet<&str> = internal
        .iter()
        .filter(|(_, edge)| {
            matches!(
                edge.kind,
                EvidenceKind::LineCollision | EvidenceKind::SharedFile
            )
        })
        .map(|(_, edge)| edge.evidence_key.trim_start_matches("file:"))
        .collect();
    let dependencies = internal
        .iter()
        .filter(|(_, edge)| {
            matches!(
                edge.kind,
                EvidenceKind::DeclaredDependency | EvidenceKind::StackedBranch
            )
        })
        .count();
    let collision_pairs: BTreeSet<(&str, &str)> = internal
        .iter()
        .filter(|(_, edge)| {
            matches!(
                edge.kind,
                EvidenceKind::LineCollision | EvidenceKind::SharedFile
            )
        })
        .map(|(_, edge)| (edge.from.as_str(), edge.to.as_str()))
        .collect();
    let metrics = ChangeSetMetrics {
        pr_count: Count::scored(pulls.len() as i32),
        repo_count: Count::scored(repos.len() as i32),
        shared_file_count: Count::scored(shared_files.len() as i32),
        dependency_count: Count::scored(dependencies as i32),
        collision_count: Count::scored(collision_pairs.len() as i32),
    };
    let high = formative_evidence
        .iter()
        .filter(|edge| edge.strength == EvidenceStrength::Strong)
        .count()
        >= pulls.len().saturating_sub(1);
    let grouping_signals = grouping_signals(&formative_evidence, by_key);

    ChangeSet {
        key: grouping_key(cluster, by_key),
        member_keys: cluster.to_vec(),
        title,
        title_source,
        members: order
            .iter()
            .filter_map(|key| by_key.get(key))
            .map(|pull| Member {
                artifact_id: pull.id,
                external_id: pull.external_id.clone(),
                kind: ArtifactKind::PullRequest,
                role: "implementation".into(),
                title: pull.title.clone(),
                repository: pull.full_name().unwrap_or_default().to_owned(),
            })
            .collect(),
        edges: internal
            .iter()
            .filter_map(|(_, edge)| graph_edge(edge, by_key))
            .collect(),
        signals: formative_evidence
            .iter()
            .map(|edge| Signal {
                color: if edge.strength == EvidenceStrength::Strong {
                    SignalColor::Green
                } else {
                    SignalColor::Blue
                },
                label: edge.kind.as_str().replace('_', " ").to_ascii_lowercase(),
                detail: edge.detail.clone(),
            })
            .collect(),
        plan: order
            .iter()
            .map(|key| PlanStep {
                external_id: by_key
                    .get(key)
                    .map(|pull| pull.external_id.clone())
                    .unwrap_or_else(|| key.clone()),
                why: "review in dependency order".into(),
            })
            .collect(),
        collisions: collision_pairs.len(),
        metrics,
        confidence: if high {
            Confidence::High
        } else {
            Confidence::Medium
        },
        grouping_signals,
        formative_evidence,
    }
}

fn common_issue<'a>(
    evidence: &[CoordinationEvidence],
    cluster: &[String],
    by_key: &'a HashMap<String, &'a Artifact>,
) -> Option<&'a Artifact> {
    let mut coverage: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for edge in evidence
        .iter()
        .filter(|edge| edge.kind == EvidenceKind::CommonIssue)
    {
        coverage
            .entry(edge.evidence_key.as_str())
            .or_default()
            .extend([edge.from.as_str(), edge.to.as_str()]);
    }
    coverage
        .into_iter()
        .find(|(_, members)| members.len() == cluster.len())
        .and_then(|(key, _)| by_key.get(key.trim_start_matches("issue:")).copied())
}

fn graph_edge(
    evidence: &CoordinationEvidence,
    by_key: &HashMap<String, &Artifact>,
) -> Option<Edge> {
    let kind = match evidence.kind {
        EvidenceKind::DeclaredDependency | EvidenceKind::StackedBranch => EdgeKind::Dep,
        EvidenceKind::LineCollision | EvidenceKind::SharedFile => EdgeKind::Collision,
        _ => return None,
    };
    Some(Edge {
        from: by_key.get(&evidence.from)?.external_id.clone(),
        to: by_key.get(&evidence.to)?.external_id.clone(),
        kind,
        note: evidence.detail.clone(),
        confidence: if evidence.strength == EvidenceStrength::Strong {
            100
        } else {
            60
        },
        files: evidence
            .evidence_key
            .strip_prefix("file:")
            .map(|path| vec![path.to_owned()])
            .unwrap_or_default(),
    })
}

fn grouping_signals(
    evidence: &[CoordinationEvidence],
    by_key: &HashMap<String, &Artifact>,
) -> Vec<GroupingSignal> {
    let mut out = Vec::new();
    let files: BTreeSet<&str> = evidence
        .iter()
        .filter_map(|edge| edge.evidence_key.strip_prefix("file:"))
        .collect();
    if !files.is_empty() {
        out.push(GroupingSignal::new(
            GroupingSignalKind::SharedFile,
            files.into_iter().collect::<Vec<_>>().join(", "),
        ));
    }
    let dependencies = evidence
        .iter()
        .filter(|edge| {
            matches!(
                edge.kind,
                EvidenceKind::DeclaredDependency | EvidenceKind::StackedBranch
            )
        })
        .count();
    if dependencies > 0 {
        out.push(GroupingSignal::new(
            GroupingSignalKind::DependencyEdge,
            format!("{dependencies} dependency edge(s)"),
        ));
    }
    let issues: BTreeSet<&str> = evidence
        .iter()
        .filter(|edge| edge.kind == EvidenceKind::CommonIssue)
        .map(|edge| edge.evidence_key.as_str())
        .collect();
    for issue in issues {
        let issue_key = issue.trim_start_matches("issue:");
        let display = by_key
            .get(issue_key)
            .map(|artifact| artifact.external_id.clone())
            .unwrap_or_else(|| issue_key.to_owned());
        out.push(GroupingSignal::new(
            GroupingSignalKind::CommonIssue,
            display,
        ));
    }
    out
}

fn build_relations(
    evidence: &[CoordinationEvidence],
    set_key_by_member: &HashMap<String, String>,
) -> Vec<DetectedRelation> {
    let mut grouped: BTreeMap<
        (String, String, RelationKindKey, EvidenceDirection),
        Vec<CoordinationEvidence>,
    > = BTreeMap::new();
    for edge in evidence {
        let (Some(left), Some(right)) = (
            set_key_by_member.get(&edge.from),
            set_key_by_member.get(&edge.to),
        ) else {
            continue;
        };
        if left == right {
            continue;
        }
        let kind = match edge.kind {
            EvidenceKind::DeclaredDependency | EvidenceKind::StackedBranch => {
                RelationKindKey::DependsOn
            }
            EvidenceKind::LineCollision | EvidenceKind::SharedFile => RelationKindKey::CollidesWith,
            _ => RelationKindKey::RelatedTo,
        };
        let (source, target) = match (kind, edge.direction) {
            // Evidence is oriented prerequisite → dependent for review order;
            // a DEPENDS_ON relation is named in the opposite direction.
            (RelationKindKey::DependsOn, EvidenceDirection::Directed) => {
                (right.clone(), left.clone())
            }
            (_, EvidenceDirection::Symmetric) if left > right => (right.clone(), left.clone()),
            _ => (left.clone(), right.clone()),
        };
        grouped
            .entry((source, target, kind, edge.direction))
            .or_default()
            .push(edge.clone());
    }
    grouped
        .into_iter()
        .map(
            |((source_key, target_key, kind, direction), evidence)| DetectedRelation {
                source_key,
                target_key,
                kind: kind.into(),
                direction,
                evidence,
            },
        )
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RelationKindKey {
    DependsOn,
    CollidesWith,
    RelatedTo,
}

impl From<RelationKindKey> for RelationKind {
    fn from(value: RelationKindKey) -> Self {
        match value {
            RelationKindKey::DependsOn => Self::DependsOn,
            RelationKindKey::CollidesWith => Self::CollidesWith,
            RelationKindKey::RelatedTo => Self::RelatedTo,
        }
    }
}

fn evidence_order(left: &CoordinationEvidence, right: &CoordinationEvidence) -> Ordering {
    left.from
        .cmp(&right.from)
        .then(left.to.cmp(&right.to))
        .then(left.kind.cmp(&right.kind))
        .then(left.evidence_key.cmp(&right.evidence_key))
}

fn grouping_key(cluster: &[String], by_key: &HashMap<String, &Artifact>) -> String {
    let mut identities: Vec<String> = cluster
        .iter()
        .map(|key| {
            by_key
                .get(key)
                .and_then(|artifact| artifact.id)
                .map(|id| id.to_string())
                .unwrap_or_else(|| key.clone())
        })
        .collect();
    identities.sort();
    format!("v2:{}", identities.join(","))
}

fn repo_key(artifact: &Artifact) -> String {
    artifact
        .repository_id
        .map(|id| id.to_string())
        .or_else(|| artifact.full_name().map(str::to_ascii_lowercase))
        .unwrap_or_else(|| artifact.external_id.to_ascii_lowercase())
}

fn unique<'a, K: std::hash::Hash + Eq>(
    index: &'a HashMap<K, Vec<&'a Artifact>>,
    key: &K,
) -> Option<&'a Artifact> {
    match index.get(key) {
        Some(values) if values.len() == 1 => values.first().copied(),
        _ => None,
    }
}

fn unique_pull_in_repo<'a>(
    pulls: &[&'a Artifact],
    source: &Artifact,
    number: u64,
) -> Option<&'a Artifact> {
    let matches: Vec<&Artifact> = pulls
        .iter()
        .copied()
        .filter(|pull| repo_key(pull) == repo_key(source) && pull.number() == Some(number))
        .collect();
    (matches.len() == 1).then(|| matches[0])
}

fn is_promotion(artifact: &Artifact) -> bool {
    artifact
        .head_ref
        .as_deref()
        .zip(artifact.base_ref.as_deref())
        .is_some_and(|(head, base)| is_long_lived(head) && is_long_lived(base))
}

fn is_long_lived(reference: &str) -> bool {
    let reference = reference.trim().to_ascii_lowercase();
    matches!(
        reference.as_str(),
        "main"
            | "master"
            | "qa"
            | "dev"
            | "develop"
            | "development"
            | "staging"
            | "stage"
            | "production"
            | "prod"
            | "trunk"
    ) || reference.starts_with("release/")
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::{FileTouch, LineRange};

    fn pull(id: u128, repo: u128, number: u64) -> Artifact {
        Artifact {
            id: Some(uuid::Uuid::from_u128(id)),
            repository_id: Some(uuid::Uuid::from_u128(repo)),
            baseline_only: false,
            kind: ArtifactKind::PullRequest,
            external_id: format!("acme/repo-{repo}#{number}"),
            title: format!("PR {number}"),
            body: String::new(),
            head_ref: Some(format!("feature/{number}")),
            base_ref: Some("main".into()),
            created_at: Utc::now(),
            closed_at: None,
            files: Vec::new(),
        }
    }

    fn collide(mut pull: Artifact, path: &str, start: u32) -> Artifact {
        pull.files.push(FileTouch {
            path: path.into(),
            ranges: vec![LineRange { start, count: 5 }],
        });
        pull
    }

    fn issue(id: u128, repo: u128, number: u64) -> Artifact {
        Artifact {
            id: Some(uuid::Uuid::from_u128(id)),
            repository_id: Some(uuid::Uuid::from_u128(repo)),
            baseline_only: false,
            kind: ArtifactKind::Issue,
            external_id: format!("acme/repo-{repo}#{number}"),
            title: format!("Issue {number}"),
            body: String::new(),
            head_ref: None,
            base_ref: None,
            created_at: Utc::now(),
            closed_at: None,
            files: Vec::new(),
        }
    }

    fn member_ids(projection: &DetectionProjection) -> Vec<Vec<String>> {
        projection
            .sets
            .iter()
            .map(|set| {
                let mut members = set
                    .members
                    .iter()
                    .map(|member| member.external_id.clone())
                    .collect::<Vec<_>>();
                members.sort();
                members
            })
            .collect()
    }

    fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
        if items.is_empty() {
            return vec![Vec::new()];
        }
        let mut out = Vec::new();
        for index in 0..items.len() {
            let mut rest = items.to_vec();
            let head = rest.remove(index);
            for mut tail in permutations(&rest) {
                let mut permutation = vec![head.clone()];
                permutation.append(&mut tail);
                out.push(permutation);
            }
        }
        out
    }

    #[test]
    fn result_is_independent_of_every_input_permutation() {
        let a = collide(pull(1, 10, 1), "src/a.rs", 1);
        let b = collide(pull(2, 10, 2), "src/a.rs", 2);
        let c = collide(pull(3, 10, 3), "src/a.rs", 3);
        let d = collide(pull(4, 10, 4), "src/a.rs", 4);
        let expected = member_ids(&derive(&[a.clone(), b.clone(), c.clone(), d.clone()]));
        for permutation in permutations(&[a, b, c, d]) {
            assert_eq!(member_ids(&derive(&permutation)), expected);
        }
    }

    #[test]
    fn one_weak_fact_does_not_create_a_set() {
        let mut a = pull(1, 10, 1);
        let mut b = pull(2, 10, 2);
        a.body = "See acme/repo-10#2".into();
        b.body.clear();
        assert!(derive(&[a, b]).sets.is_empty());
    }

    #[test]
    fn two_independent_weak_files_create_a_pair() {
        let mut a = pull(1, 10, 1);
        let mut b = pull(2, 10, 2);
        for path in ["src/a.rs", "src/b.rs"] {
            a.files.push(FileTouch {
                path: path.into(),
                ranges: Vec::new(),
            });
            b.files.push(FileTouch {
                path: path.into(),
                ranges: Vec::new(),
            });
        }
        assert_eq!(derive(&[a, b]).sets.len(), 1);
    }

    #[test]
    fn a_declared_dependency_can_cross_repository_boundaries() {
        let parent = pull(1, 10, 1);
        let mut child = pull(2, 20, 2);
        child.body = "Depends on acme/repo-10#1".into();
        let projection = derive(&[parent, child]);
        assert_eq!(projection.sets.len(), 1);
        assert_eq!(projection.sets[0].members.len(), 2);
        assert_eq!(projection.sets[0].metrics.repo_count.value(), Some(2));
        assert!(
            projection
                .evidence
                .iter()
                .any(|edge| edge.kind == EvidenceKind::DeclaredDependency)
        );
    }

    #[test]
    fn baseline_and_promotion_pulls_never_form_groups() {
        let mut baseline = collide(pull(1, 10, 1), "src/a.rs", 1);
        baseline.baseline_only = true;
        let current = collide(pull(2, 10, 2), "src/a.rs", 2);
        let mut promotion = collide(pull(3, 10, 3), "src/a.rs", 2);
        promotion.head_ref = Some("release/2026.07".into());
        promotion.base_ref = Some("main".into());
        assert!(derive(&[baseline, current, promotion]).sets.is_empty());
    }

    #[test]
    fn a_common_issue_alone_is_evidence_but_not_a_group() {
        let mut a = pull(1, 10, 1);
        let mut b = pull(2, 10, 2);
        a.body = "Closes #99".into();
        b.body = "Refs #99".into();
        let projection = derive(&[a, b, issue(99, 10, 99)]);
        assert!(projection.sets.is_empty());
        assert_eq!(projection.evidence.len(), 1);
        assert_eq!(projection.evidence[0].kind, EvidenceKind::CommonIssue);
        assert_eq!(projection.evidence[0].strength, EvidenceStrength::Weak);
    }

    #[test]
    fn line_overlap_is_strong_but_same_file_without_overlap_is_weak() {
        let overlapping = derive(&[
            collide(pull(1, 10, 1), "src/a.rs", 10),
            collide(pull(2, 10, 2), "src/a.rs", 12),
        ]);
        assert_eq!(overlapping.sets.len(), 1);
        assert_eq!(overlapping.evidence[0].kind, EvidenceKind::LineCollision);
        assert!(
            overlapping.evidence[0]
                .line_jaccard
                .is_some_and(|v| v > 0.0)
        );

        let disjoint = derive(&[
            collide(pull(1, 10, 1), "src/a.rs", 10),
            collide(pull(2, 10, 2), "src/a.rs", 30),
        ]);
        assert!(disjoint.sets.is_empty());
        assert_eq!(disjoint.evidence[0].kind, EvidenceKind::SharedFile);
        assert_eq!(disjoint.evidence[0].line_jaccard, Some(0.0));
    }

    #[test]
    fn namesake_repositories_never_share_file_or_path_evidence() {
        let mut a = collide(pull(1, 10, 1), "src/auth.rs", 10);
        let mut b = collide(pull(2, 20, 2), "src/auth.rs", 10);
        // Deliberately make the human-facing names identical. Repository UUIDs
        // are the tenant-safe identity used by evidence collection.
        a.external_id = "acme/api#1".into();
        b.external_id = "acme/api#2".into();
        a.body = "Touches src/auth.rs".into();
        b.body = "Touches src/auth.rs".into();
        let projection = derive(&[a, b]);
        assert!(projection.sets.is_empty());
        assert!(projection.evidence.is_empty());
    }

    #[test]
    fn a_weak_bridge_becomes_a_relation_without_merging_two_groups() {
        let a1 = collide(pull(1, 10, 1), "src/a.rs", 10);
        let a2 = collide(pull(2, 10, 2), "src/a.rs", 11);
        let mut b1 = collide(pull(3, 10, 3), "src/b.rs", 20);
        let mut b2 = collide(pull(4, 10, 4), "src/b.rs", 21);
        b1 = collide(b1, "src/b_extra.rs", 30);
        b2 = collide(b2, "src/b_extra.rs", 31);
        b1.body = "See acme/repo-10#1".into();

        let projection = derive(&[a1, a2, b1, b2]);
        assert_eq!(projection.sets.len(), 2);
        assert!(projection.sets.iter().all(|set| set.members.len() == 2));
        assert_eq!(projection.relations.len(), 1);
        assert_eq!(projection.relations[0].kind, RelationKind::RelatedTo);
    }

    #[test]
    fn a_dependency_relation_points_from_dependent_to_prerequisite() {
        let a1 = collide(pull(1, 10, 1), "src/a.rs", 10);
        let a2 = collide(pull(2, 10, 2), "src/a.rs", 11);
        let mut b1 = collide(pull(3, 10, 3), "src/b.rs", 20);
        let mut b2 = collide(pull(4, 10, 4), "src/b.rs", 21);
        b1 = collide(b1, "src/b_extra.rs", 30);
        b2 = collide(b2, "src/b_extra.rs", 31);
        b1.body = "Depends on #1".into();

        let projection = derive(&[a1, a2, b1, b2]);
        assert_eq!(projection.sets.len(), 2);
        let prerequisite = projection
            .sets
            .iter()
            .find(|set| {
                set.members
                    .iter()
                    .any(|member| member.external_id.ends_with("#1"))
            })
            .map(|set| set.key.clone());
        let dependent = projection
            .sets
            .iter()
            .find(|set| {
                set.members
                    .iter()
                    .any(|member| member.external_id.ends_with("#3"))
            })
            .map(|set| set.key.clone());
        assert_eq!(projection.relations.len(), 1);
        assert_eq!(projection.relations[0].kind, RelationKind::DependsOn);
        assert_eq!(
            Some(&projection.relations[0].source_key),
            dependent.as_ref()
        );
        assert_eq!(
            Some(&projection.relations[0].target_key),
            prerequisite.as_ref()
        );
    }

    #[test]
    fn a_long_single_edge_chain_does_not_collapse_transitively() {
        let mut pulls: Vec<Artifact> = (1..=13)
            .map(|number| pull(number, 10, number as u64))
            .collect();
        for index in 1..pulls.len() {
            pulls[index].base_ref = pulls[index - 1].head_ref.clone();
        }
        let projection = derive(&pulls);
        assert!(
            projection
                .sets
                .iter()
                .all(|set| set.members.len() <= MAX_PRS)
        );
        assert_eq!(
            projection
                .sets
                .iter()
                .map(|set| set.members.len())
                .sum::<usize>(),
            12
        );
    }

    #[test]
    fn candidate_limits_are_enforced_before_a_qualifying_merge() {
        fn qualifying_edges(
            artifacts: &[Artifact],
            left: &[String],
            right: &[String],
        ) -> Vec<CoordinationEvidence> {
            let by_key: HashMap<String, &Artifact> = artifacts
                .iter()
                .map(|artifact| (artifact.key(), artifact))
                .collect();
            let mut evidence = Vec::new();
            for pair in 0..2 {
                push(
                    &mut evidence,
                    by_key[&left[pair]],
                    by_key[&right[pair]],
                    (
                        EvidenceKind::DeclaredDependency,
                        EvidenceStrength::Strong,
                        EvidenceDirection::Directed,
                    ),
                    format!("dependency:{pair}"),
                    "declared dependency".into(),
                    None,
                );
            }
            evidence
        }

        let twelve: Vec<Artifact> = (1..=12)
            .map(|id| pull(id, ((id - 1) / 3) + 1, id as u64))
            .collect();
        let left = twelve[..6].iter().map(Artifact::key).collect::<Vec<_>>();
        let right = twelve[6..].iter().map(Artifact::key).collect::<Vec<_>>();
        let clusters = vec![left.clone(), right.clone()];
        let by_key: HashMap<String, &Artifact> = twelve
            .iter()
            .map(|artifact| (artifact.key(), artifact))
            .collect();
        let evidence = qualifying_edges(&twelve, &left, &right);
        assert!(candidate(0, 1, &clusters, &evidence, &by_key).is_some());

        let mut thirteen = twelve.clone();
        thirteen.push(pull(13, 5, 13));
        let left = thirteen[..6].iter().map(Artifact::key).collect::<Vec<_>>();
        let right = thirteen[6..].iter().map(Artifact::key).collect::<Vec<_>>();
        let clusters = vec![left.clone(), right.clone()];
        let by_key: HashMap<String, &Artifact> = thirteen
            .iter()
            .map(|artifact| (artifact.key(), artifact))
            .collect();
        let evidence = qualifying_edges(&thirteen, &left, &right);
        assert!(candidate(0, 1, &clusters, &evidence, &by_key).is_none());

        let six_repos: Vec<Artifact> = (1..=6).map(|id| pull(id, id, id as u64)).collect();
        let left = six_repos[..3].iter().map(Artifact::key).collect::<Vec<_>>();
        let right = six_repos[3..].iter().map(Artifact::key).collect::<Vec<_>>();
        let clusters = vec![left.clone(), right.clone()];
        let by_key: HashMap<String, &Artifact> = six_repos
            .iter()
            .map(|artifact| (artifact.key(), artifact))
            .collect();
        let evidence = qualifying_edges(&six_repos, &left, &right);
        assert!(candidate(0, 1, &clusters, &evidence, &by_key).is_none());
    }
}
