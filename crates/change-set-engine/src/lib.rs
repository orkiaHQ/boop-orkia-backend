//! Change Set Detector V2.
//!
//! The pure detector emits a deterministic projection of accepted groups,
//! pairwise coordination evidence, and cross-group relations. Persistence then
//! reconciles that projection with durable UUIDs in one organization-scoped
//! transaction.

pub mod collision;
pub mod graph;
pub mod links;
pub mod metrics;
pub mod suppression;
pub mod title;
mod v2;

use chrono::{DateTime, Utc};

use metrics::ChangeSetMetrics;
use suppression::{Confidence, GroupingSignal};
use title::TitleSource;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactKind {
    Issue,
    PullRequest,
}

#[derive(Clone, Debug)]
pub struct LineRange {
    pub start: u32,
    pub count: u32,
}

#[derive(Clone, Debug)]
pub struct FileTouch {
    pub path: String,
    pub ranges: Vec<LineRange>,
}

/// Cached source facts consumed by V2. Database UUIDs, not human-facing names,
/// are used whenever persistence or repository isolation depends on identity.
#[derive(Clone, Debug)]
pub struct Artifact {
    pub id: Option<uuid::Uuid>,
    pub repository_id: Option<uuid::Uuid>,
    pub baseline_only: bool,
    pub kind: ArtifactKind,
    pub external_id: String,
    pub title: String,
    pub body: String,
    pub head_ref: Option<String>,
    pub base_ref: Option<String>,
    pub created_at: DateTime<Utc>,
    pub closed_at: Option<DateTime<Utc>>,
    pub files: Vec<FileTouch>,
}

impl Artifact {
    pub(crate) fn key(&self) -> String {
        self.id
            .map(|id| format!("artifact:{id}"))
            .unwrap_or_else(|| self.external_id.to_ascii_lowercase())
    }

    fn full_name(&self) -> Option<&str> {
        self.external_id.rsplit_once('#').map(|(full, _)| full)
    }

    fn number(&self) -> Option<u64> {
        self.external_id.rsplit_once('#')?.1.parse().ok()
    }

    fn rank(&self) -> i64 {
        self.created_at.timestamp()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeKind {
    Dep,
    Collision,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    pub note: String,
    pub confidence: u8,
    pub files: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalColor {
    Red,
    Blue,
    Green,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signal {
    pub color: SignalColor,
    pub label: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanStep {
    pub external_id: String,
    pub why: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub artifact_id: Option<uuid::Uuid>,
    pub external_id: String,
    pub kind: ArtifactKind,
    pub role: String,
    pub title: String,
    pub repository: String,
}

#[derive(Clone, Debug)]
pub struct ChangeSet {
    pub key: String,
    pub member_keys: Vec<String>,
    pub title: String,
    pub title_source: TitleSource,
    pub members: Vec<Member>,
    pub edges: Vec<Edge>,
    pub signals: Vec<Signal>,
    pub plan: Vec<PlanStep>,
    pub collisions: usize,
    pub metrics: ChangeSetMetrics,
    pub confidence: Confidence,
    pub grouping_signals: Vec<GroupingSignal>,
    pub formative_evidence: Vec<CoordinationEvidence>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EvidenceStrength {
    Strong,
    Weak,
}

impl EvidenceStrength {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strong => "STRONG",
            Self::Weak => "WEAK",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EvidenceDirection {
    Directed,
    Symmetric,
}

impl EvidenceDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Directed => "DIRECTED",
            Self::Symmetric => "SYMMETRIC",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EvidenceKind {
    DeclaredDependency,
    StackedBranch,
    LineCollision,
    CommonIssue,
    PullReference,
    SharedFile,
    SourcePathMention,
}

impl EvidenceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DeclaredDependency => "DECLARED_DEPENDENCY",
            Self::StackedBranch => "STACKED_BRANCH",
            Self::LineCollision => "LINE_COLLISION",
            Self::CommonIssue => "COMMON_ISSUE",
            Self::PullReference => "PULL_REFERENCE",
            Self::SharedFile => "SHARED_FILE",
            Self::SourcePathMention => "SOURCE_PATH_MENTION",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct CoordinationEvidence {
    pub from: String,
    pub to: String,
    pub kind: EvidenceKind,
    pub strength: EvidenceStrength,
    pub direction: EvidenceDirection,
    pub evidence_key: String,
    pub evidence_repository_id: Option<uuid::Uuid>,
    pub detail: String,
    pub line_jaccard: Option<f64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelationKind {
    DependsOn,
    CollidesWith,
    RelatedTo,
}

impl RelationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DependsOn => "DEPENDS_ON",
            Self::CollidesWith => "COLLIDES_WITH",
            Self::RelatedTo => "RELATED_TO",
        }
    }
}

#[derive(Clone, Debug)]
pub struct DetectedRelation {
    pub source_key: String,
    pub target_key: String,
    pub kind: RelationKind,
    pub direction: EvidenceDirection,
    pub evidence: Vec<CoordinationEvidence>,
}

#[derive(Clone, Debug, Default)]
pub struct DetectionProjection {
    pub sets: Vec<ChangeSet>,
    pub evidence: Vec<CoordinationEvidence>,
    pub relations: Vec<DetectedRelation>,
}

pub fn derive(artifacts: &[Artifact]) -> Vec<ChangeSet> {
    derive_projection(artifacts).sets
}

pub fn derive_projection(artifacts: &[Artifact]) -> DetectionProjection {
    v2::derive(artifacts)
}
