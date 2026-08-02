use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SyncState {
    Pending,
    Synced,
    Retrying,
    Failed,
    Conflict,
    Detached,
}

impl SyncState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Synced => "synced",
            Self::Retrying => "retrying",
            Self::Failed => "failed",
            Self::Conflict => "conflict",
            Self::Detached => "detached",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Viewer {
    pub id: Uuid,
    pub login: String,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Repository {
    pub id: Uuid,
    pub namespace: String,
    pub slug: String,
    pub display_name: String,
    pub visibility: String,
    pub default_branch: Option<String>,
    pub description: Option<String>,
    pub readme_markdown: Option<String>,
    pub license_spdx: Option<String>,
    pub languages: Value,
    pub counters: Value,
    pub revision: i64,
    pub sync_state: SyncState,
    pub last_synced_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Issue {
    pub id: Uuid,
    pub repository_id: Uuid,
    pub number: Option<i64>,
    pub title: String,
    pub body: String,
    pub state: String,
    pub revision: i64,
    pub sync_state: SyncState,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Comment {
    pub id: Uuid,
    pub subject_type: String,
    pub subject_id: Uuid,
    pub body: String,
    pub revision: i64,
    pub sync_state: SyncState,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct InboxItem {
    pub id: Uuid,
    pub thread_id: Uuid,
    pub kind: String,
    pub title: String,
    pub summary: Option<String>,
    pub state: String,
    pub priority: i16,
    pub repository_id: Option<Uuid>,
    pub subject: Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FeedEntry {
    pub id: Uuid,
    pub kind: String,
    pub title: String,
    pub summary: Option<String>,
    pub repository_id: Option<Uuid>,
    pub payload: Value,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GateRun {
    pub id: Uuid,
    pub repository_id: Uuid,
    pub subject_type: String,
    pub subject_id: Uuid,
    pub gate_kind: String,
    pub state: String,
    pub required_count: i32,
    pub current_count: i32,
    pub evidence: Value,
    pub revision: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SyncConflict {
    pub id: Uuid,
    pub entity_type: String,
    pub entity_id: Uuid,
    pub base_revision: i64,
    pub base_snapshot: Value,
    pub orkia_snapshot: Value,
    pub external_snapshot: Value,
    pub state: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct ResolveConflict {
    pub choice: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateIssue {
    pub title: String,
    #[serde(default)]
    pub body: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateComment {
    pub body: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateInboxItem {
    pub state: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateVouch {
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateGatePolicy {
    pub definition: Value,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateGateRun {
    pub subject_type: String,
    pub subject_id: Uuid,
    pub gate_kind: String,
    #[serde(default = "default_required_count")]
    pub required_count: i32,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct ApproveGate {
    #[serde(default)]
    pub note: Option<String>,
}

const fn default_required_count() -> i32 {
    1
}

#[derive(Debug, Clone)]
pub struct WebhookEnvelope {
    pub delivery_id: String,
    pub event: String,
    pub action: Option<String>,
    pub signature: String,
    pub headers: Value,
    pub payload: Value,
    pub checksum: String,
}

/// Stable actor identity carried by a CLI-signed ChangeSet submission.
/// Authentication/authorization is still performed by the API session or
/// service token; this identity is the cryptographic provenance of the wire
/// document.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ChangeSetSigner {
    pub id: Uuid,
    pub display_name: String,
    pub public_key: String,
}

/// Signed, content-free delivery envelope emitted by the Git-native CLI.
/// `payload_base64` is the exact UTF-8 JSON bytes covered by `signature`.
/// Git patches never cross this boundary: the payload contains only durable
/// ChangeSet identities, revisions, dependencies and signed proof refs.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ChangeSetSubmission {
    pub wire_version: u16,
    pub submission_id: Uuid,
    pub signer: ChangeSetSigner,
    pub payload_base64: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxMessage {
    pub id: Uuid,
    pub subject: String,
    pub aggregate_type: String,
    pub aggregate_id: Uuid,
    pub payload: Value,
    pub attempts: i32,
}

#[derive(Debug, Clone)]
pub struct OAuthIdentity {
    pub github_id: i64,
    pub login: String,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
    pub profile: Value,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub refresh_expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct SessionGrant {
    pub user: Viewer,
    pub raw_session_token: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Error)]
pub enum OrkiaError {
    #[error("resource not found")]
    NotFound,
    #[error("authentication required")]
    Unauthorized,
    #[error("operation forbidden")]
    Forbidden,
    #[error("revision conflict")]
    Conflict,
    #[error("invalid input: {0}")]
    Validation(String),
    #[error("dependency unavailable: {0}")]
    Unavailable(String),
    #[error("internal error: {0}")]
    Internal(String),
}

impl OrkiaError {
    pub fn internal(error: impl std::fmt::Display) -> Self {
        Self::Internal(error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, OrkiaError>;
