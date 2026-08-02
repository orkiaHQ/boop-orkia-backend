use crate::{error::ApiError, graphql};
use async_stream::stream;
use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Redirect, Sse, sse::Event},
    routing::{get, patch, post},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use futures_util::StreamExt;
use hmac::{Hmac, KeyInit, Mac};
use orkia_application::OrkiaService;
use orkia_domain::{
    ApproveGate, ChangeSetSubmission, CreateComment, CreateGatePolicy, CreateGateRun, CreateIssue,
    CreateVouch, OrkiaError, ResolveConflict, UpdateInboxItem, Viewer, WebhookEnvelope,
};
use orkia_infrastructure::{GithubClient, Settings, crypto};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Sha256;
use std::{convert::Infallible, time::Duration};
use tower_http::{cors::CorsLayer, trace::TraceLayer};
use url::Url;
use utoipa::OpenApi;
use uuid::Uuid;

#[derive(Clone)]
pub struct ApiState {
    pub service: OrkiaService,
    pub settings: Settings,
    pub github: GithubClient,
    pub nats: async_nats::Client,
}

pub fn router(state: ApiState) -> Router {
    let origin: HeaderValue = state
        .settings
        .frontend_url
        .parse()
        .expect("valid frontend URL");
    let schema = graphql::schema(state.clone());
    Router::new()
        .route("/health/live", get(live))
        .route("/health/ready", get(ready))
        .route("/version", get(version))
        .route("/graphql", get(graphql::graphiql).post(graphql::handler))
        .route("/graphql/schema", get(graphql::schema_sdl))
        .route("/api/openapi.json", get(openapi))
        .route("/auth/github/start", get(github_start))
        .route("/auth/github/callback", get(github_callback))
        .route("/auth/github/install", get(github_install))
        .route("/auth/logout", post(logout))
        .route("/api/v1/me", get(me))
        .route("/api/v1/github/installations", get(github_installations))
        .route("/api/v1/webhooks/github", post(github_webhook))
        .route("/api/v1/repositories", get(repositories))
        .route("/api/v1/repositories/{id}", get(repository))
        .route(
            "/api/v1/public/repositories/{namespace}/{slug}",
            get(public_repository),
        )
        .route(
            "/api/v1/repositories/{id}/operations",
            get(repository_operations),
        )
        .route("/api/v1/repositories/{id}/sync", post(sync_repository))
        .route("/api/v1/changesets", post(submit_changeset))
        .route("/api/v1/changesets/{id}", get(canonical_changeset))
        .route("/api/v1/repositories/{id}/conflicts", get(conflicts))
        .route("/api/v1/conflicts/{id}/resolve", post(resolve_conflict))
        .route("/api/v1/repositories/{id}/issues", post(create_issue))
        .route("/api/v1/issues/{id}/comments", post(create_comment))
        .route("/api/v1/inbox", get(inbox))
        .route("/api/v1/inbox/{id}", patch(update_inbox))
        .route("/api/v1/feed", get(feed))
        .route("/api/v1/gate-runs/{id}/vouches", post(create_vouch))
        .route(
            "/api/v1/repositories/{id}/gate-policies",
            post(create_gate_policy),
        )
        .route("/api/v1/repositories/{id}/gate-runs", post(create_gate_run))
        .route("/api/v1/gate-runs/{id}/approve", post(approve_gate))
        .route("/api/v1/events", get(events))
        .layer(
            CorsLayer::new()
                .allow_origin(origin)
                .allow_credentials(true)
                .allow_headers([
                    header::CONTENT_TYPE,
                    header::ACCEPT,
                    header::HeaderName::from_static("idempotency-key"),
                ])
                .allow_methods([Method::GET, Method::POST, Method::PATCH, Method::DELETE]),
        )
        .layer(TraceLayer::new_for_http())
        .layer(Extension(schema))
        .with_state(state)
}

async fn live() -> StatusCode {
    StatusCode::NO_CONTENT
}

/// Machine-readable runtime and ChangeSet wire compatibility contract.
async fn version() -> Json<Value> {
    Json(json!({
        "service": "orkia",
        "api_version": env!("CARGO_PKG_VERSION"),
        "changeset_wire_version": 1,
    }))
}

#[cfg(test)]
mod version_tests {
    use super::version;
    use axum::Json;
    use serde_json::Value;

    #[tokio::test]
    async fn publishes_runtime_and_wire_versions() {
        let Json(value): Json<Value> = version().await;
        assert_eq!(value["service"], "orkia");
        assert_eq!(value["api_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(value["changeset_wire_version"], 1);
    }
}

async fn ready(State(state): State<ApiState>) -> Result<StatusCode, ApiError> {
    state.service.store().health().await?;
    state
        .nats
        .flush()
        .await
        .map_err(|error| ApiError(OrkiaError::Unavailable(error.to_string())))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(OpenApi)]
#[openapi(
    info(title = "Orkia API", version = "0.1.0"),
    paths(
        me,
        github_installations,
        repositories,
        repository,
        public_repository,
        repository_operations,
        sync_repository,
        conflicts,
        resolve_conflict,
        create_issue,
        create_comment,
        inbox,
        update_inbox,
        feed,
        create_vouch,
        create_gate_policy,
        create_gate_run,
        approve_gate,
        events
    ),
    components(schemas(
        orkia_domain::Viewer,
        orkia_domain::Repository,
        orkia_domain::Issue,
        orkia_domain::Comment,
        orkia_domain::InboxItem,
        orkia_domain::FeedEntry,
        orkia_domain::GateRun,
        orkia_domain::CreateIssue,
        orkia_domain::CreateComment,
        orkia_domain::UpdateInboxItem,
        orkia_domain::CreateVouch,
        orkia_domain::SyncState,
        orkia_domain::SyncConflict,
        orkia_domain::ResolveConflict,
        orkia_domain::CreateGatePolicy,
        orkia_domain::CreateGateRun,
        orkia_domain::ApproveGate
    ))
)]
struct ApiDoc;

async fn openapi() -> Json<utoipa::openapi::OpenApi> {
    Json(ApiDoc::openapi())
}

#[derive(Deserialize)]
struct StartQuery {
    return_to: Option<String>,
}

async fn github_start(
    State(state): State<ApiState>,
    Query(query): Query<StartQuery>,
) -> Result<Redirect, ApiError> {
    let client_id = state.settings.github_client_id.as_deref().ok_or_else(|| {
        ApiError(OrkiaError::Unavailable(
            "GitHub OAuth is not configured".into(),
        ))
    })?;
    let return_to = query
        .return_to
        .filter(|path| path.starts_with('/') && !path.starts_with("//"))
        .unwrap_or_else(|| "/".into());
    let raw_state = crypto::random_token();
    state
        .service
        .store()
        .begin_oauth(&crypto::sha256_hex(&raw_state), &return_to)
        .await?;
    let callback = format!(
        "{}/auth/github/callback",
        state.settings.public_url.trim_end_matches('/')
    );
    let mut url =
        Url::parse("https://github.com/login/oauth/authorize").map_err(anyhow::Error::msg)?;
    url.query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", &callback)
        .append_pair("state", &raw_state);
    Ok(Redirect::temporary(url.as_str()))
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: String,
    state: String,
}

async fn github_callback(
    State(state): State<ApiState>,
    jar: CookieJar,
    Query(query): Query<CallbackQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let return_to = state
        .service
        .store()
        .consume_oauth_state(&crypto::sha256_hex(&query.state))
        .await?;
    let identity = state
        .github
        .exchange_code(&query.code)
        .await
        .map_err(|error| ApiError(OrkiaError::Unavailable(error.to_string())))?;
    let grant = state.service.store().grant_session(identity).await?;
    let cookie = Cookie::build(("orkia_session", grant.raw_session_token))
        .http_only(true)
        .secure(state.settings.cookie_secure)
        .same_site(SameSite::Lax)
        .path("/")
        .max_age(time::Duration::days(30))
        .build();
    let location = format!(
        "{}{}",
        state.settings.frontend_url.trim_end_matches('/'),
        return_to
    );
    Ok((jar.add(cookie), Redirect::to(&location)))
}

async fn github_install(
    State(state): State<ApiState>,
    jar: CookieJar,
) -> Result<Redirect, ApiError> {
    viewer(&state, &jar).await?;
    let slug = state.settings.github_app_slug.as_deref().ok_or_else(|| {
        ApiError(OrkiaError::Unavailable(
            "GitHub App slug is not configured".into(),
        ))
    })?;
    Ok(Redirect::temporary(&format!(
        "https://github.com/apps/{slug}/installations/new"
    )))
}

async fn logout(
    State(state): State<ApiState>,
    jar: CookieJar,
) -> Result<impl IntoResponse, ApiError> {
    if let Some(cookie) = jar.get("orkia_session") {
        state
            .service
            .store()
            .revoke_session(&crypto::sha256_hex(cookie.value()))
            .await?;
    }
    let removal = Cookie::build(("orkia_session", ""))
        .path("/")
        .max_age(time::Duration::ZERO)
        .build();
    Ok((jar.add(removal), StatusCode::NO_CONTENT))
}

#[utoipa::path(get, path = "/api/v1/me", responses((status = 200, body = Viewer), (status = 401)))]
async fn me(State(state): State<ApiState>, jar: CookieJar) -> Result<Json<Viewer>, ApiError> {
    Ok(Json(viewer(&state, &jar).await?))
}

#[utoipa::path(get, path = "/api/v1/github/installations", responses((status = 200), (status = 401), (status = 503)))]
async fn github_installations(
    State(state): State<ApiState>,
    jar: CookieJar,
) -> Result<Json<Value>, ApiError> {
    let viewer = viewer(&state, &jar).await?;
    let (installations, imported) = import_github_installations(&state, &viewer).await?;
    Ok(Json(
        json!({"installations": installations, "repositories": imported}),
    ))
}

pub(crate) async fn import_github_installations(
    state: &ApiState,
    viewer: &Viewer,
) -> Result<(Value, Vec<orkia_domain::Repository>), ApiError> {
    let access_token = state.service.store().github_access_token(viewer.id).await?;
    let request_id = Uuid::new_v4().to_string();
    let installations_observation = state
        .github
        .get_observation(
            &access_token,
            "https://api.github.com/user/installations?per_page=100",
        )
        .await
        .map_err(|error| ApiError(OrkiaError::Unavailable(error.to_string())))?;
    let installations = installations_observation.payload.clone();
    state
        .service
        .store()
        .persist_external_response(
            "installations",
            &request_id,
            &installations_observation.headers,
            &installations,
        )
        .await?;
    let mut imported = Vec::new();
    if let Some(items) = installations.get("installations").and_then(Value::as_array) {
        for installation in items {
            let Some(installation_id) = installation.get("id").and_then(Value::as_i64) else {
                continue;
            };
            for page in 1..=100 {
                let repositories_url = format!(
                    "https://api.github.com/user/installations/{installation_id}/repositories?per_page=100&page={page}"
                );
                let observation = state
                    .github
                    .get_observation(&access_token, &repositories_url)
                    .await
                    .map_err(|error| ApiError(OrkiaError::Unavailable(error.to_string())))?;
                state
                    .service
                    .store()
                    .persist_external_response(
                        "installation_repositories",
                        &Uuid::new_v4().to_string(),
                        &observation.headers,
                        &observation.payload,
                    )
                    .await?;
                let entries = observation
                    .payload
                    .get("repositories")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let count = entries.len();
                for repository in &entries {
                    imported.push(
                        state
                            .service
                            .store()
                            .import_github_repository(viewer.id, installation_id, repository)
                            .await?,
                    );
                }
                if count < 100 {
                    break;
                }
            }
        }
    }
    Ok((installations, imported))
}

async fn github_webhook(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let secret = state
        .settings
        .github_webhook_secret
        .as_deref()
        .ok_or_else(|| {
            ApiError(OrkiaError::Unavailable(
                "GitHub webhook secret is not configured".into(),
            ))
        })?;
    let signature = header_text(&headers, "x-hub-signature-256")?;
    verify_signature(secret, signature, &body)?;
    let delivery_id = header_text(&headers, "x-github-delivery")?.to_owned();
    let event = header_text(&headers, "x-github-event")?.to_owned();
    let payload: Value = serde_json::from_slice(&body)
        .map_err(|error| ApiError(OrkiaError::Validation(error.to_string())))?;
    let action = payload
        .get("action")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let functional_headers = json!({"x-github-delivery": delivery_id, "x-github-event": event, "content-type": headers.get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok())});
    let inserted = state
        .service
        .store()
        .persist_webhook(WebhookEnvelope {
            delivery_id,
            event,
            action,
            signature: signature.to_owned(),
            headers: functional_headers,
            payload,
            checksum: crypto::sha256_hex(&body),
        })
        .await?;
    Ok(if inserted {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    })
}

#[utoipa::path(get, path = "/api/v1/repositories", responses((status = 200), (status = 401)))]
async fn repositories(
    State(state): State<ApiState>,
    jar: CookieJar,
) -> Result<Json<Value>, ApiError> {
    let viewer = viewer(&state, &jar).await?;
    Ok(Json(
        json!({"items": state.service.store().list_repositories(viewer.id).await?}),
    ))
}

#[utoipa::path(get, path = "/api/v1/repositories/{id}", params(("id" = Uuid, Path)), responses((status = 200, body = orkia_domain::Repository), (status = 404)))]
async fn repository(
    State(state): State<ApiState>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
) -> Result<Json<orkia_domain::Repository>, ApiError> {
    viewer(&state, &jar).await?;
    Ok(Json(state.service.store().repository(id).await?))
}

#[utoipa::path(get, path = "/api/v1/public/repositories/{namespace}/{slug}", params(("namespace" = String, Path), ("slug" = String, Path)), responses((status = 200, body = orkia_domain::Repository), (status = 404)))]
async fn public_repository(
    State(state): State<ApiState>,
    Path((namespace, slug)): Path<(String, String)>,
) -> Result<Json<orkia_domain::Repository>, ApiError> {
    Ok(Json(
        state
            .service
            .store()
            .public_repository(&namespace, &slug)
            .await?,
    ))
}

#[utoipa::path(get, path = "/api/v1/repositories/{id}/operations", params(("id" = Uuid, Path)), responses((status = 200), (status = 404)))]
async fn repository_operations(
    State(state): State<ApiState>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let viewer = viewer(&state, &jar).await?;
    Ok(Json(
        state
            .service
            .store()
            .repository_operations(viewer.id, id)
            .await?,
    ))
}

async fn submit_changeset(
    State(state): State<ApiState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(submission): Json<ChangeSetSubmission>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let viewer_id = authenticated_viewer_id(&state, &jar, &headers).await?;
    let result = state
        .service
        .store()
        .submit_changeset(viewer_id, submission)
        .await?;
    let idempotent = result
        .get("idempotent")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok((
        if idempotent {
            StatusCode::OK
        } else {
            StatusCode::ACCEPTED
        },
        Json(result),
    ))
}

async fn canonical_changeset(
    State(state): State<ApiState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let viewer_id = authenticated_viewer_id(&state, &jar, &headers).await?;
    Ok(Json(
        state
            .service
            .store()
            .canonical_changeset(viewer_id, id)
            .await?,
    ))
}

#[utoipa::path(post, path = "/api/v1/repositories/{id}/sync", params(("id" = Uuid, Path)), responses((status = 202), (status = 404)))]
async fn sync_repository(
    State(state): State<ApiState>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let viewer = viewer(&state, &jar).await?;
    state
        .service
        .store()
        .request_repository_sync(viewer.id, id)
        .await?;
    Ok(StatusCode::ACCEPTED)
}

#[utoipa::path(get, path = "/api/v1/repositories/{id}/conflicts", params(("id" = Uuid, Path)), responses((status = 200), (status = 404)))]
async fn conflicts(
    State(state): State<ApiState>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let viewer = viewer(&state, &jar).await?;
    Ok(Json(
        json!({"items": state.service.store().list_conflicts(viewer.id, id).await?}),
    ))
}

#[utoipa::path(post, path = "/api/v1/conflicts/{id}/resolve", params(("id" = Uuid, Path)), request_body = ResolveConflict, responses((status = 200, body = orkia_domain::SyncConflict), (status = 404), (status = 422)))]
async fn resolve_conflict(
    State(state): State<ApiState>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    Json(input): Json<ResolveConflict>,
) -> Result<Json<orkia_domain::SyncConflict>, ApiError> {
    let viewer = viewer(&state, &jar).await?;
    Ok(Json(
        state
            .service
            .store()
            .resolve_conflict(viewer.id, id, input)
            .await?,
    ))
}

#[utoipa::path(post, path = "/api/v1/repositories/{id}/issues", params(("id" = Uuid, Path), ("Idempotency-Key" = String, Header)), request_body = CreateIssue, responses((status = 201, body = orkia_domain::Issue), (status = 409), (status = 422)))]
async fn create_issue(
    State(state): State<ApiState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<CreateIssue>,
) -> Result<(StatusCode, Json<orkia_domain::Issue>), ApiError> {
    let viewer = viewer(&state, &jar).await?;
    let key = idempotency_key(&headers)?;
    Ok((
        StatusCode::CREATED,
        Json(
            state
                .service
                .store()
                .create_issue(viewer.id, id, key, input)
                .await?,
        ),
    ))
}

#[utoipa::path(post, path = "/api/v1/issues/{id}/comments", params(("id" = Uuid, Path), ("Idempotency-Key" = String, Header)), request_body = CreateComment, responses((status = 201, body = orkia_domain::Comment), (status = 409), (status = 422)))]
async fn create_comment(
    State(state): State<ApiState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<CreateComment>,
) -> Result<(StatusCode, Json<orkia_domain::Comment>), ApiError> {
    let viewer = viewer(&state, &jar).await?;
    let key = idempotency_key(&headers)?;
    Ok((
        StatusCode::CREATED,
        Json(
            state
                .service
                .store()
                .create_comment(viewer.id, id, key, input)
                .await?,
        ),
    ))
}

#[derive(Deserialize)]
struct InboxQuery {
    state: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/inbox", params(("state" = Option<String>, Query)), responses((status = 200), (status = 401)))]
async fn inbox(
    State(state): State<ApiState>,
    jar: CookieJar,
    Query(query): Query<InboxQuery>,
) -> Result<Json<Value>, ApiError> {
    let viewer = viewer(&state, &jar).await?;
    Ok(Json(
        json!({"items": state.service.store().list_inbox(viewer.id, query.state.as_deref()).await?}),
    ))
}

#[utoipa::path(patch, path = "/api/v1/inbox/{id}", params(("id" = Uuid, Path)), request_body = UpdateInboxItem, responses((status = 200, body = orkia_domain::InboxItem), (status = 404)))]
async fn update_inbox(
    State(state): State<ApiState>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    Json(input): Json<UpdateInboxItem>,
) -> Result<Json<orkia_domain::InboxItem>, ApiError> {
    let viewer = viewer(&state, &jar).await?;
    Ok(Json(
        state
            .service
            .store()
            .update_inbox(viewer.id, id, input)
            .await?,
    ))
}

#[utoipa::path(get, path = "/api/v1/feed", responses((status = 200), (status = 401)))]
async fn feed(State(state): State<ApiState>, jar: CookieJar) -> Result<Json<Value>, ApiError> {
    let viewer = viewer(&state, &jar).await?;
    Ok(Json(
        json!({"items": state.service.store().list_feed(viewer.id).await?}),
    ))
}

#[utoipa::path(post, path = "/api/v1/gate-runs/{id}/vouches", params(("id" = Uuid, Path)), request_body = CreateVouch, responses((status = 201, body = orkia_domain::GateRun), (status = 404), (status = 409)))]
async fn create_vouch(
    State(state): State<ApiState>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    Json(input): Json<CreateVouch>,
) -> Result<(StatusCode, Json<orkia_domain::GateRun>), ApiError> {
    let viewer = viewer(&state, &jar).await?;
    Ok((
        StatusCode::CREATED,
        Json(
            state
                .service
                .store()
                .create_vouch(viewer.id, id, input)
                .await?,
        ),
    ))
}

#[utoipa::path(post, path = "/api/v1/repositories/{id}/gate-policies", params(("id" = Uuid, Path)), request_body = CreateGatePolicy, responses((status = 201), (status = 422)))]
async fn create_gate_policy(
    State(state): State<ApiState>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    Json(input): Json<CreateGatePolicy>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let viewer = viewer(&state, &jar).await?;
    Ok((
        StatusCode::CREATED,
        Json(
            state
                .service
                .store()
                .create_gate_policy(viewer.id, id, input)
                .await?,
        ),
    ))
}

#[utoipa::path(post, path = "/api/v1/repositories/{id}/gate-runs", params(("id" = Uuid, Path)), request_body = CreateGateRun, responses((status = 201, body = orkia_domain::GateRun), (status = 422)))]
async fn create_gate_run(
    State(state): State<ApiState>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    Json(input): Json<CreateGateRun>,
) -> Result<(StatusCode, Json<orkia_domain::GateRun>), ApiError> {
    let viewer = viewer(&state, &jar).await?;
    Ok((
        StatusCode::CREATED,
        Json(
            state
                .service
                .store()
                .create_gate_run(viewer.id, id, input)
                .await?,
        ),
    ))
}

#[utoipa::path(post, path = "/api/v1/gate-runs/{id}/approve", params(("id" = Uuid, Path)), request_body = ApproveGate, responses((status = 200, body = orkia_domain::GateRun), (status = 422)))]
async fn approve_gate(
    State(state): State<ApiState>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    Json(input): Json<ApproveGate>,
) -> Result<Json<orkia_domain::GateRun>, ApiError> {
    let viewer = viewer(&state, &jar).await?;
    Ok(Json(
        state
            .service
            .store()
            .approve_gate(viewer.id, id, input)
            .await?,
    ))
}

#[utoipa::path(get, path = "/api/v1/events", responses((status = 200, description = "Server-sent event stream"), (status = 401)))]
async fn events(
    State(state): State<ApiState>,
    jar: CookieJar,
) -> Result<Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>, ApiError> {
    viewer(&state, &jar).await?;
    let mut subscription = state
        .nats
        .subscribe("orkia.ui.>")
        .await
        .map_err(|error| ApiError(OrkiaError::Unavailable(error.to_string())))?;
    let stream = stream! {
        while let Some(message) = subscription.next().await {
            let data = String::from_utf8_lossy(&message.payload).into_owned();
            yield Ok(Event::default().event(message.subject.as_str()).data(data));
        }
    };
    Ok(Sse::new(stream).keep_alive(
        axum::response::sse::KeepAlive::new()
            .interval(Duration::from_secs(20))
            .text("keep-alive"),
    ))
}

async fn viewer(state: &ApiState, jar: &CookieJar) -> Result<Viewer, ApiError> {
    let cookie = jar
        .get("orkia_session")
        .ok_or(ApiError(OrkiaError::Unauthorized))?;
    state
        .service
        .store()
        .viewer_for_session(&crypto::sha256_hex(cookie.value()))
        .await?
        .ok_or(ApiError(OrkiaError::Unauthorized))
}

async fn authenticated_viewer_id(
    state: &ApiState,
    jar: &CookieJar,
    headers: &HeaderMap,
) -> Result<Option<Uuid>, ApiError> {
    if let Ok(expected) = std::env::var("ORKIA_SERVICE_TOKEN")
        && !expected.is_empty()
        && headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value == format!("Bearer {expected}"))
    {
        return Ok(None);
    }
    Ok(Some(viewer(state, jar).await?.id))
}

fn idempotency_key(headers: &HeaderMap) -> Result<&str, ApiError> {
    header_text(headers, "idempotency-key")
        .map_err(|_| ApiError(OrkiaError::Validation("Idempotency-Key is required".into())))
}

fn header_text<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, ApiError> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| ApiError(OrkiaError::Validation(format!("missing {name} header"))))
}

fn verify_signature(secret: &str, signature: &str, body: &[u8]) -> Result<(), ApiError> {
    let expected = signature
        .strip_prefix("sha256=")
        .ok_or(ApiError(OrkiaError::Unauthorized))?;
    let bytes = hex::decode(expected).map_err(|_| ApiError(OrkiaError::Unauthorized))?;
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes())
        .map_err(|_| ApiError(OrkiaError::Unauthorized))?;
    mac.update(body);
    mac.verify_slice(&bytes)
        .map_err(|_| ApiError(OrkiaError::Unauthorized))
}
