use crate::routes::{ApiState, import_github_installations};
use async_graphql::{
    Context, EmptySubscription, Error, ErrorExtensions, InputObject, Json, Object, Result, Schema,
    SimpleObject,
};
use async_graphql_axum::{GraphQLRequest, GraphQLResponse};
use axum::{
    Extension,
    extract::State,
    response::{Html, IntoResponse},
};
use axum_extra::extract::cookie::CookieJar;
use chrono::{DateTime, Utc};
use orkia_domain::{
    ApproveGate, Comment, CreateComment, CreateGatePolicy, CreateGateRun, CreateIssue, CreateVouch,
    FeedEntry, GateRun, InboxItem, Issue, OrkiaError, Repository, ResolveConflict, SyncConflict,
    UpdateInboxItem, Viewer,
};
use orkia_infrastructure::crypto;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use uuid::Uuid;

pub type OrkiaSchema = Schema<QueryRoot, MutationRoot, EmptySubscription>;

pub fn schema(state: ApiState) -> OrkiaSchema {
    Schema::build(QueryRoot, MutationRoot, EmptySubscription)
        .data(state)
        .finish()
}

pub async fn handler(
    State(state): State<ApiState>,
    Extension(schema): Extension<OrkiaSchema>,
    jar: CookieJar,
    request: GraphQLRequest,
) -> GraphQLResponse {
    let mut request = request.into_inner();
    if let Some(cookie) = jar.get("orkia_session")
        && let Ok(Some(viewer)) = state
            .service
            .store()
            .viewer_for_session(&crypto::sha256_hex(cookie.value()))
            .await
    {
        request = request.data(viewer);
    }
    schema.execute(request).await.into()
}

pub async fn graphiql() -> Html<String> {
    Html(
        async_graphql::http::GraphiQLSource::build()
            .endpoint("/graphql")
            .finish(),
    )
}

pub async fn schema_sdl(Extension(schema): Extension<OrkiaSchema>) -> impl IntoResponse {
    schema.sdl()
}

pub struct QueryRoot;

#[Object(name = "Query")]
impl QueryRoot {
    async fn viewer(&self, ctx: &Context<'_>) -> Result<GqlViewer> {
        Ok(required_viewer(ctx)?.clone().into())
    }

    async fn profile(&self, ctx: &Context<'_>) -> Result<GqlProfile> {
        let viewer = required_viewer(ctx)?;
        let value = state(ctx)?
            .service
            .store()
            .profile(viewer.id)
            .await
            .map_err(gql_error)?;
        serde_json::from_value(value).map_err(|error| Error::new(error.to_string()))
    }

    async fn repositories(&self, ctx: &Context<'_>) -> Result<Vec<GqlRepository>> {
        let viewer = required_viewer(ctx)?;
        Ok(state(ctx)?
            .service
            .store()
            .list_repositories(viewer.id)
            .await
            .map_err(gql_error)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    async fn repository(&self, ctx: &Context<'_>, id: Uuid) -> Result<GqlRepository> {
        required_viewer(ctx)?;
        Ok(state(ctx)?
            .service
            .store()
            .repository(id)
            .await
            .map_err(gql_error)?
            .into())
    }

    async fn public_repository(
        &self,
        ctx: &Context<'_>,
        namespace: String,
        slug: String,
    ) -> Result<GqlRepository> {
        Ok(state(ctx)?
            .service
            .store()
            .public_repository(&namespace, &slug)
            .await
            .map_err(gql_error)?
            .into())
    }

    async fn repository_operations(
        &self,
        ctx: &Context<'_>,
        id: Uuid,
    ) -> Result<GqlRepositoryOperations> {
        let viewer = required_viewer(ctx)?;
        let value = state(ctx)?
            .service
            .store()
            .repository_operations(viewer.id, id)
            .await
            .map_err(gql_error)?;
        GqlRepositoryOperations::try_from(value)
    }

    async fn pull_request_shape(
        &self,
        ctx: &Context<'_>,
        pull_request_id: Uuid,
    ) -> Result<Json<Value>> {
        let viewer = required_viewer(ctx)?;
        Ok(Json(
            state(ctx)?
                .service
                .store()
                .pull_request_shape(viewer.id, pull_request_id)
                .await
                .map_err(gql_error)?,
        ))
    }

    async fn repository_change_sets(
        &self,
        ctx: &Context<'_>,
        repository_id: Uuid,
    ) -> Result<Json<Value>> {
        let viewer = required_viewer(ctx)?;
        Ok(Json(
            state(ctx)?
                .service
                .store()
                .repository_change_sets(viewer.id, repository_id)
                .await
                .map_err(gql_error)?,
        ))
    }

    async fn canonical_change_set(
        &self,
        ctx: &Context<'_>,
        changeset_id: Uuid,
    ) -> Result<Json<Value>> {
        let viewer = required_viewer(ctx)?;
        Ok(Json(
            state(ctx)?
                .service
                .store()
                .canonical_changeset(Some(viewer.id), changeset_id)
                .await
                .map_err(gql_error)?,
        ))
    }

    async fn repository_canonical_change_sets(
        &self,
        ctx: &Context<'_>,
        repository_id: Uuid,
    ) -> Result<Json<Value>> {
        let viewer = required_viewer(ctx)?;
        Ok(Json(
            state(ctx)?
                .service
                .store()
                .repository_canonical_changesets(Some(viewer.id), repository_id)
                .await
                .map_err(gql_error)?,
        ))
    }

    async fn repository_analysis(
        &self,
        ctx: &Context<'_>,
        repository_id: Uuid,
    ) -> Result<Json<Value>> {
        let viewer = required_viewer(ctx)?;
        Ok(Json(
            state(ctx)?
                .service
                .store()
                .repository_analysis(viewer.id, repository_id)
                .await
                .map_err(gql_error)?,
        ))
    }

    async fn inbox(
        &self,
        ctx: &Context<'_>,
        state_filter: Option<String>,
    ) -> Result<Vec<GqlInboxItem>> {
        let viewer = required_viewer(ctx)?;
        Ok(state(ctx)?
            .service
            .store()
            .list_inbox(viewer.id, state_filter.as_deref())
            .await
            .map_err(gql_error)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    async fn feed(&self, ctx: &Context<'_>) -> Result<Vec<GqlFeedEntry>> {
        let viewer = required_viewer(ctx)?;
        Ok(state(ctx)?
            .service
            .store()
            .list_feed(viewer.id)
            .await
            .map_err(gql_error)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    async fn conflicts(
        &self,
        ctx: &Context<'_>,
        repository_id: Uuid,
    ) -> Result<Vec<GqlSyncConflict>> {
        let viewer = required_viewer(ctx)?;
        Ok(state(ctx)?
            .service
            .store()
            .list_conflicts(viewer.id, repository_id)
            .await
            .map_err(gql_error)?
            .into_iter()
            .map(Into::into)
            .collect())
    }
}

pub struct MutationRoot;

#[Object(name = "Mutation")]
impl MutationRoot {
    async fn import_github_repositories(&self, ctx: &Context<'_>) -> Result<Vec<GqlRepository>> {
        let viewer = required_viewer(ctx)?;
        let (_, repositories) = import_github_installations(state(ctx)?, viewer)
            .await
            .map_err(|error| gql_error(error.0))?;
        Ok(repositories.into_iter().map(Into::into).collect())
    }

    async fn update_profile(
        &self,
        ctx: &Context<'_>,
        input: UpdateProfileInput,
    ) -> Result<GqlProfile> {
        let viewer = required_viewer(ctx)?;
        let profile = input.into_profile_document();
        let value = state(ctx)?
            .service
            .store()
            .update_profile(viewer.id, &profile)
            .await
            .map_err(gql_error)?;
        serde_json::from_value(value).map_err(|error| Error::new(error.to_string()))
    }

    async fn sync_repository(&self, ctx: &Context<'_>, id: Uuid) -> Result<bool> {
        let viewer = required_viewer(ctx)?;
        state(ctx)?
            .service
            .store()
            .request_repository_sync(viewer.id, id)
            .await
            .map_err(gql_error)?;
        Ok(true)
    }

    async fn create_issue(
        &self,
        ctx: &Context<'_>,
        repository_id: Uuid,
        idempotency_key: String,
        input: CreateIssueInput,
    ) -> Result<GqlIssue> {
        let viewer = required_viewer(ctx)?;
        Ok(state(ctx)?
            .service
            .store()
            .create_issue(viewer.id, repository_id, &idempotency_key, input.into())
            .await
            .map_err(gql_error)?
            .into())
    }

    async fn create_comment(
        &self,
        ctx: &Context<'_>,
        issue_id: Uuid,
        idempotency_key: String,
        input: CreateCommentInput,
    ) -> Result<GqlComment> {
        let viewer = required_viewer(ctx)?;
        Ok(state(ctx)?
            .service
            .store()
            .create_comment(viewer.id, issue_id, &idempotency_key, input.into())
            .await
            .map_err(gql_error)?
            .into())
    }

    async fn update_inbox(
        &self,
        ctx: &Context<'_>,
        item_id: Uuid,
        state_value: String,
    ) -> Result<GqlInboxItem> {
        let viewer = required_viewer(ctx)?;
        Ok(state(ctx)?
            .service
            .store()
            .update_inbox(viewer.id, item_id, UpdateInboxItem { state: state_value })
            .await
            .map_err(gql_error)?
            .into())
    }

    async fn resolve_conflict(
        &self,
        ctx: &Context<'_>,
        conflict_id: Uuid,
        choice: String,
    ) -> Result<GqlSyncConflict> {
        let viewer = required_viewer(ctx)?;
        Ok(state(ctx)?
            .service
            .store()
            .resolve_conflict(viewer.id, conflict_id, ResolveConflict { choice })
            .await
            .map_err(gql_error)?
            .into())
    }

    async fn create_vouch(
        &self,
        ctx: &Context<'_>,
        gate_run_id: Uuid,
        note: Option<String>,
    ) -> Result<GqlGateRun> {
        let viewer = required_viewer(ctx)?;
        Ok(state(ctx)?
            .service
            .store()
            .create_vouch(viewer.id, gate_run_id, CreateVouch { note })
            .await
            .map_err(gql_error)?
            .into())
    }

    async fn create_gate_policy(
        &self,
        ctx: &Context<'_>,
        repository_id: Uuid,
        definition: Json<Value>,
    ) -> Result<Json<Value>> {
        let viewer = required_viewer(ctx)?;
        Ok(Json(
            state(ctx)?
                .service
                .store()
                .create_gate_policy(
                    viewer.id,
                    repository_id,
                    CreateGatePolicy {
                        definition: definition.0,
                    },
                )
                .await
                .map_err(gql_error)?,
        ))
    }

    async fn create_gate_run(
        &self,
        ctx: &Context<'_>,
        repository_id: Uuid,
        input: CreateGateRunInput,
    ) -> Result<GqlGateRun> {
        let viewer = required_viewer(ctx)?;
        Ok(state(ctx)?
            .service
            .store()
            .create_gate_run(viewer.id, repository_id, input.into())
            .await
            .map_err(gql_error)?
            .into())
    }

    async fn approve_gate(
        &self,
        ctx: &Context<'_>,
        gate_run_id: Uuid,
        note: Option<String>,
    ) -> Result<GqlGateRun> {
        let viewer = required_viewer(ctx)?;
        Ok(state(ctx)?
            .service
            .store()
            .approve_gate(viewer.id, gate_run_id, ApproveGate { note })
            .await
            .map_err(gql_error)?
            .into())
    }
}

fn state<'a>(ctx: &'a Context<'_>) -> Result<&'a ApiState> {
    ctx.data::<ApiState>()
        .map_err(|_| Error::new("GraphQL state unavailable"))
}

fn required_viewer<'a>(ctx: &'a Context<'_>) -> Result<&'a Viewer> {
    ctx.data_opt::<Viewer>()
        .ok_or_else(|| gql_error(OrkiaError::Unauthorized))
}

fn gql_error(error: OrkiaError) -> Error {
    let code = match error {
        OrkiaError::NotFound => "NOT_FOUND",
        OrkiaError::Unauthorized => "UNAUTHENTICATED",
        OrkiaError::Forbidden => "FORBIDDEN",
        OrkiaError::Conflict => "CONFLICT",
        OrkiaError::Validation(_) => "BAD_USER_INPUT",
        OrkiaError::Unavailable(_) => "UNAVAILABLE",
        OrkiaError::Internal(_) => "INTERNAL",
    };
    Error::new(error.to_string()).extend_with(|_, extensions| extensions.set("code", code))
}

#[derive(InputObject)]
pub struct CreateIssueInput {
    title: String,
    #[graphql(default)]
    body: String,
}

impl From<CreateIssueInput> for CreateIssue {
    fn from(input: CreateIssueInput) -> Self {
        Self {
            title: input.title,
            body: input.body,
        }
    }
}

#[derive(InputObject)]
pub struct CreateCommentInput {
    body: String,
}

impl From<CreateCommentInput> for CreateComment {
    fn from(input: CreateCommentInput) -> Self {
        Self { body: input.body }
    }
}

#[derive(InputObject)]
pub struct CreateGateRunInput {
    subject_type: String,
    subject_id: Uuid,
    gate_kind: String,
    #[graphql(default = 1)]
    required_count: i32,
}

#[derive(InputObject)]
pub struct UpdateProfileInput {
    display_name: Option<String>,
    headline: Option<String>,
    bio: Option<String>,
    location: Option<String>,
    website: Option<String>,
    note_title: Option<String>,
    note_body: Option<String>,
}

impl UpdateProfileInput {
    fn into_profile_document(self) -> Value {
        let mut profile = Map::new();
        for (key, value) in [
            ("display_name", self.display_name),
            ("headline", self.headline),
            ("bio", self.bio),
            ("location", self.location),
            ("website", self.website),
        ] {
            if let Some(value) = value {
                profile.insert(key.into(), Value::String(value));
            }
        }
        if self.note_title.is_some() || self.note_body.is_some() {
            profile.insert(
                "note".into(),
                json!({"title": self.note_title, "body": self.note_body}),
            );
        }
        Value::Object(profile)
    }
}

#[derive(Clone, Deserialize, SimpleObject)]
#[graphql(name = "Profile")]
pub struct GqlProfile {
    id: Uuid,
    login: String,
    display_name: Option<String>,
    avatar_url: Option<String>,
    headline: Option<String>,
    bio: Option<String>,
    location: Option<String>,
    website: Option<String>,
    followers: i64,
    following: i64,
    stars: i64,
    note: GqlProfileNote,
    focus: Vec<GqlProfileTextItem>,
    collaboration: Vec<GqlProfileTextItem>,
    organizations: Vec<GqlProfileOrganization>,
    projects: Vec<GqlProfileProject>,
    roles: Vec<GqlProfileRole>,
    activity: Vec<GqlProfileActivity>,
    contribution_rhythm: Vec<GqlContributionDay>,
}

#[derive(Clone, Deserialize, SimpleObject)]
#[graphql(name = "ContributionDay")]
pub struct GqlContributionDay {
    date: String,
    orkia: i32,
    github: i32,
}

#[derive(Clone, Default, Deserialize, SimpleObject)]
#[graphql(name = "ProfileNote")]
pub struct GqlProfileNote {
    title: Option<String>,
    body: Option<String>,
}

#[derive(Clone, Deserialize, SimpleObject)]
#[graphql(name = "ProfileTextItem")]
pub struct GqlProfileTextItem {
    title: String,
    description: String,
}

#[derive(Clone, Deserialize, SimpleObject)]
#[graphql(name = "ProfileOrganization")]
pub struct GqlProfileOrganization {
    id: Uuid,
    slug: String,
    display_name: String,
    role: String,
    source: String,
}

#[derive(Clone, Deserialize, SimpleObject)]
#[graphql(name = "ProfileProject")]
pub struct GqlProfileProject {
    id: Uuid,
    namespace: String,
    slug: String,
    display_name: String,
    description: Option<String>,
    visibility: String,
    languages: Json<Value>,
    sync_state: String,
    role: String,
}

#[derive(Clone, Deserialize, SimpleObject)]
#[graphql(name = "ProfileRole")]
pub struct GqlProfileRole {
    repository_id: Uuid,
    namespace: String,
    repository: String,
    role: String,
    source: String,
    description: Option<String>,
}

#[derive(Clone, Deserialize, SimpleObject)]
#[graphql(name = "ProfileActivity")]
pub struct GqlProfileActivity {
    id: Uuid,
    kind: String,
    entity_type: String,
    entity_id: Uuid,
    payload: Json<Value>,
    occurred_at: DateTime<Utc>,
}

impl From<CreateGateRunInput> for CreateGateRun {
    fn from(input: CreateGateRunInput) -> Self {
        Self {
            subject_type: input.subject_type,
            subject_id: input.subject_id,
            gate_kind: input.gate_kind,
            required_count: input.required_count,
        }
    }
}

#[derive(SimpleObject)]
#[graphql(name = "Viewer")]
pub struct GqlViewer {
    id: Uuid,
    login: String,
    display_name: Option<String>,
    avatar_url: Option<String>,
}

impl From<Viewer> for GqlViewer {
    fn from(value: Viewer) -> Self {
        Self {
            id: value.id,
            login: value.login,
            display_name: value.display_name,
            avatar_url: value.avatar_url,
        }
    }
}

#[derive(SimpleObject)]
#[graphql(name = "Repository")]
pub struct GqlRepository {
    id: Uuid,
    namespace: String,
    slug: String,
    display_name: String,
    visibility: String,
    default_branch: Option<String>,
    description: Option<String>,
    readme_markdown: Option<String>,
    license_spdx: Option<String>,
    languages: Json<Value>,
    counters: Json<Value>,
    revision: i64,
    sync_state: String,
    last_synced_at: Option<DateTime<Utc>>,
}

impl From<Repository> for GqlRepository {
    fn from(value: Repository) -> Self {
        Self {
            id: value.id,
            namespace: value.namespace,
            slug: value.slug,
            display_name: value.display_name,
            visibility: value.visibility,
            default_branch: value.default_branch,
            description: value.description,
            readme_markdown: value.readme_markdown,
            license_spdx: value.license_spdx,
            languages: Json(value.languages),
            counters: Json(value.counters),
            revision: value.revision,
            sync_state: value.sync_state.as_str().into(),
            last_synced_at: value.last_synced_at,
        }
    }
}

#[derive(SimpleObject)]
#[graphql(name = "Issue")]
pub struct GqlIssue {
    id: Uuid,
    repository_id: Uuid,
    number: Option<i64>,
    title: String,
    body: String,
    state: String,
    revision: i64,
    sync_state: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<Issue> for GqlIssue {
    fn from(value: Issue) -> Self {
        Self {
            id: value.id,
            repository_id: value.repository_id,
            number: value.number,
            title: value.title,
            body: value.body,
            state: value.state,
            revision: value.revision,
            sync_state: value.sync_state.as_str().into(),
            created_at: value.created_at,
            updated_at: value.updated_at,
        }
    }
}

#[derive(SimpleObject)]
#[graphql(name = "Comment")]
pub struct GqlComment {
    id: Uuid,
    subject_type: String,
    subject_id: Uuid,
    body: String,
    revision: i64,
    sync_state: String,
    created_at: DateTime<Utc>,
}

impl From<Comment> for GqlComment {
    fn from(value: Comment) -> Self {
        Self {
            id: value.id,
            subject_type: value.subject_type,
            subject_id: value.subject_id,
            body: value.body,
            revision: value.revision,
            sync_state: value.sync_state.as_str().into(),
            created_at: value.created_at,
        }
    }
}

#[derive(SimpleObject)]
#[graphql(name = "InboxItem")]
pub struct GqlInboxItem {
    id: Uuid,
    thread_id: Uuid,
    kind: String,
    title: String,
    summary: Option<String>,
    state: String,
    priority: i16,
    repository_id: Option<Uuid>,
    subject: Json<Value>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<InboxItem> for GqlInboxItem {
    fn from(value: InboxItem) -> Self {
        Self {
            id: value.id,
            thread_id: value.thread_id,
            kind: value.kind,
            title: value.title,
            summary: value.summary,
            state: value.state,
            priority: value.priority,
            repository_id: value.repository_id,
            subject: Json(value.subject),
            created_at: value.created_at,
            updated_at: value.updated_at,
        }
    }
}

#[derive(SimpleObject)]
#[graphql(name = "FeedEntry")]
pub struct GqlFeedEntry {
    id: Uuid,
    kind: String,
    title: String,
    summary: Option<String>,
    repository_id: Option<Uuid>,
    payload: Json<Value>,
    occurred_at: DateTime<Utc>,
}

impl From<FeedEntry> for GqlFeedEntry {
    fn from(value: FeedEntry) -> Self {
        Self {
            id: value.id,
            kind: value.kind,
            title: value.title,
            summary: value.summary,
            repository_id: value.repository_id,
            payload: Json(value.payload),
            occurred_at: value.occurred_at,
        }
    }
}

#[derive(SimpleObject)]
#[graphql(name = "GateRun")]
pub struct GqlGateRun {
    id: Uuid,
    repository_id: Uuid,
    subject_type: String,
    subject_id: Uuid,
    gate_kind: String,
    state: String,
    required_count: i32,
    current_count: i32,
    evidence: Json<Value>,
    revision: i64,
}

impl From<GateRun> for GqlGateRun {
    fn from(value: GateRun) -> Self {
        Self {
            id: value.id,
            repository_id: value.repository_id,
            subject_type: value.subject_type,
            subject_id: value.subject_id,
            gate_kind: value.gate_kind,
            state: value.state,
            required_count: value.required_count,
            current_count: value.current_count,
            evidence: Json(value.evidence),
            revision: value.revision,
        }
    }
}

#[derive(SimpleObject)]
#[graphql(name = "SyncConflict")]
pub struct GqlSyncConflict {
    id: Uuid,
    entity_type: String,
    entity_id: Uuid,
    base_revision: i64,
    base_snapshot: Json<Value>,
    orkia_snapshot: Json<Value>,
    external_snapshot: Json<Value>,
    state: String,
    created_at: DateTime<Utc>,
}

impl From<SyncConflict> for GqlSyncConflict {
    fn from(value: SyncConflict) -> Self {
        Self {
            id: value.id,
            entity_type: value.entity_type,
            entity_id: value.entity_id,
            base_revision: value.base_revision,
            base_snapshot: Json(value.base_snapshot),
            orkia_snapshot: Json(value.orkia_snapshot),
            external_snapshot: Json(value.external_snapshot),
            state: value.state,
            created_at: value.created_at,
        }
    }
}

#[derive(SimpleObject)]
#[graphql(name = "RepositoryOperations")]
pub struct GqlRepositoryOperations {
    repository_id: Uuid,
    open_conflicts: i64,
    pending_sync: i64,
    failed_sync: i64,
    open_pull_requests: i64,
    pending_reviews: i64,
    pending_gates: i64,
    active_policy: Option<Json<Value>>,
    recent_failures: Json<Value>,
}

impl TryFrom<Value> for GqlRepositoryOperations {
    type Error = Error;

    fn try_from(value: Value) -> Result<Self> {
        let integer = |name: &str| value.get(name).and_then(Value::as_i64).unwrap_or(0);
        let repository_id = value
            .get("repository_id")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::new("repository operations missing repository_id"))?
            .parse()
            .map_err(|_| Error::new("invalid repository_id"))?;
        Ok(Self {
            repository_id,
            open_conflicts: integer("open_conflicts"),
            pending_sync: integer("pending_sync"),
            failed_sync: integer("failed_sync"),
            open_pull_requests: integer("open_pull_requests"),
            pending_reviews: integer("pending_reviews"),
            pending_gates: integer("pending_gates"),
            active_policy: value
                .get("active_policy")
                .filter(|item| !item.is_null())
                .cloned()
                .map(Json),
            recent_failures: Json(
                value
                    .get("recent_failures")
                    .cloned()
                    .unwrap_or_else(|| Value::Array(Vec::new())),
            ),
        })
    }
}
