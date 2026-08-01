//! Confidence and compact grouping-signal DTOs shared by the V2 detector and
//! persistence layer. V2 has no suppression verdict: candidates either satisfy
//! the constrained merge rules or remain standalone.

/// V2 never publishes a low-confidence group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confidence {
    High,
    Medium,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
        }
    }
}

/// Headline evidence categories retained for the threaded-inbox summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupingSignalKind {
    SharedFile,
    DependencyEdge,
    CommonIssue,
}

impl GroupingSignalKind {
    pub fn weight(self) -> u8 {
        match self {
            Self::SharedFile | Self::DependencyEdge => 3,
            Self::CommonIssue => 2,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SharedFile => "shared_file",
            Self::DependencyEdge => "dependency_edge",
            Self::CommonIssue => "common_issue",
        }
    }
}

/// One persisted summary reason. Pairwise evidence remains the authoritative
/// explanation on the detail page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupingSignal {
    pub kind: GroupingSignalKind,
    pub weight: u8,
    pub evidence: String,
}

impl GroupingSignal {
    pub fn new(kind: GroupingSignalKind, evidence: impl Into<String>) -> Self {
        Self {
            kind,
            weight: kind.weight(),
            evidence: evidence.into(),
        }
    }
}
