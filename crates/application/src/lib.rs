use async_trait::async_trait;
use orkia_domain::{
    ApproveGate, Comment, CreateComment, CreateGatePolicy, CreateGateRun, CreateIssue, CreateVouch,
    FeedEntry, GateRun, InboxItem, Issue, OAuthIdentity, OutboxMessage, Repository,
    ResolveConflict, Result, SessionGrant, SyncConflict, UpdateInboxItem, Viewer, WebhookEnvelope,
};
use serde_json::Value;
use std::sync::Arc;
use uuid::Uuid;

#[async_trait]
pub trait OrkiaStore: Send + Sync {
    async fn health(&self) -> Result<()>;
    async fn persist_webhook(&self, webhook: WebhookEnvelope) -> Result<bool>;
    async fn persist_external_observation(
        &self,
        kind: &str,
        request_id: &str,
        payload: &Value,
    ) -> Result<()>;
    async fn persist_external_response(
        &self,
        kind: &str,
        request_id: &str,
        headers: &Value,
        payload: &Value,
    ) -> Result<()>;
    async fn import_github_repository(
        &self,
        viewer_id: Uuid,
        installation_id: i64,
        repository: &Value,
    ) -> Result<Repository>;
    async fn apply_github_webhook(&self, delivery_id: &str, payload: &Value) -> Result<()>;

    async fn begin_oauth(&self, state_hash: &str, return_to: &str) -> Result<()>;
    async fn consume_oauth_state(&self, state_hash: &str) -> Result<String>;
    async fn grant_session(&self, identity: OAuthIdentity) -> Result<SessionGrant>;
    async fn viewer_for_session(&self, session_hash: &str) -> Result<Option<Viewer>>;
    async fn revoke_session(&self, session_hash: &str) -> Result<()>;
    async fn github_access_token(&self, user_id: Uuid) -> Result<String>;
    async fn profile(&self, viewer_id: Uuid) -> Result<Value>;
    async fn update_profile(&self, viewer_id: Uuid, profile: &Value) -> Result<Value>;

    async fn list_repositories(&self, viewer_id: Uuid) -> Result<Vec<Repository>>;
    async fn repository(&self, id: Uuid) -> Result<Repository>;
    async fn public_repository(&self, namespace: &str, slug: &str) -> Result<Repository>;
    async fn repository_operations(&self, viewer_id: Uuid, id: Uuid) -> Result<Value>;
    async fn pull_request_shape(&self, viewer_id: Uuid, pull_request_id: Uuid) -> Result<Value>;
    async fn repository_change_sets(&self, viewer_id: Uuid, repository_id: Uuid) -> Result<Value>;
    async fn submit_changeset(
        &self,
        viewer_id: Option<Uuid>,
        submission: orkia_domain::ChangeSetSubmission,
    ) -> Result<Value>;
    async fn canonical_changeset(
        &self,
        viewer_id: Option<Uuid>,
        changeset_id: Uuid,
    ) -> Result<Value>;
    async fn repository_canonical_changesets(
        &self,
        viewer_id: Option<Uuid>,
        repository_id: Uuid,
    ) -> Result<Value>;
    async fn repository_analysis(&self, viewer_id: Uuid, repository_id: Uuid) -> Result<Value>;
    async fn request_repository_sync(&self, viewer_id: Uuid, id: Uuid) -> Result<()>;
    async fn create_issue(
        &self,
        viewer_id: Uuid,
        repository_id: Uuid,
        idempotency_key: &str,
        input: CreateIssue,
    ) -> Result<Issue>;
    async fn create_comment(
        &self,
        viewer_id: Uuid,
        issue_id: Uuid,
        idempotency_key: &str,
        input: CreateComment,
    ) -> Result<Comment>;
    async fn list_inbox(&self, viewer_id: Uuid, state: Option<&str>) -> Result<Vec<InboxItem>>;
    async fn update_inbox(
        &self,
        viewer_id: Uuid,
        item_id: Uuid,
        input: UpdateInboxItem,
    ) -> Result<InboxItem>;
    async fn list_feed(&self, viewer_id: Uuid) -> Result<Vec<FeedEntry>>;
    async fn list_conflicts(
        &self,
        viewer_id: Uuid,
        repository_id: Uuid,
    ) -> Result<Vec<SyncConflict>>;
    async fn resolve_conflict(
        &self,
        viewer_id: Uuid,
        conflict_id: Uuid,
        input: ResolveConflict,
    ) -> Result<SyncConflict>;
    async fn create_vouch(
        &self,
        viewer_id: Uuid,
        gate_run_id: Uuid,
        input: CreateVouch,
    ) -> Result<GateRun>;
    async fn create_gate_policy(
        &self,
        viewer_id: Uuid,
        repository_id: Uuid,
        input: CreateGatePolicy,
    ) -> Result<Value>;
    async fn create_gate_run(
        &self,
        viewer_id: Uuid,
        repository_id: Uuid,
        input: CreateGateRun,
    ) -> Result<GateRun>;
    async fn approve_gate(
        &self,
        viewer_id: Uuid,
        gate_run_id: Uuid,
        input: ApproveGate,
    ) -> Result<GateRun>;

    async fn claim_outbox(&self, limit: u64) -> Result<Vec<OutboxMessage>>;
    async fn mark_outbox_published(&self, id: Uuid) -> Result<()>;
    async fn mark_outbox_failed(&self, id: Uuid, error: &str) -> Result<()>;
    async fn has_consumer_receipt(&self, consumer: &str, message_id: &str) -> Result<bool>;
    async fn record_consumer_receipt(&self, consumer: &str, message_id: &str) -> Result<bool>;
}

#[async_trait]
pub trait ForgeConnector: Send + Sync {
    async fn create_issue(&self, repository_external_id: &str, issue: &Issue) -> Result<Value>;
    async fn create_comment(&self, subject_external_id: &str, comment: &Comment) -> Result<Value>;
    async fn hydrate(&self, resource_url: &str) -> Result<Value>;
}

#[derive(Clone)]
pub struct OrkiaService {
    store: Arc<dyn OrkiaStore>,
}

impl OrkiaService {
    pub fn new(store: Arc<dyn OrkiaStore>) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &Arc<dyn OrkiaStore> {
        &self.store
    }
}
