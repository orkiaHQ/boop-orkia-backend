use crate::{GithubClient, PostgresStore, github::GithubObservation};
use async_nats::{HeaderMap, HeaderValue, jetstream};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::StreamExt;
use orkia_application::OrkiaStore;
use orkia_domain::{OrkiaError, Result};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc, time::Duration};
use uuid::Uuid;

#[derive(Clone)]
pub struct NatsRuntime {
    pub client: async_nats::Client,
    pub jetstream: jetstream::Context,
    scan_root: Option<PathBuf>,
}

impl NatsRuntime {
    pub async fn connect(url: &str, scan_root: Option<PathBuf>) -> anyhow::Result<Self> {
        let client = async_nats::connect(url).await?;
        let jetstream = jetstream::new(client.clone());
        let runtime = Self {
            client,
            jetstream,
            scan_root,
        };
        runtime.ensure_streams().await?;
        Ok(runtime)
    }

    pub async fn ensure_streams(&self) -> anyhow::Result<()> {
        for (name, subjects) in [
            (
                "ORKIA_DOMAIN_EVENTS",
                vec!["orkia.github.webhook.>", "orkia.domain.>"],
            ),
            ("ORKIA_CONNECTOR_COMMANDS", vec!["orkia.connector.>"]),
            ("ORKIA_CONNECTOR_RESULTS", vec!["orkia.connector_result.>"]),
            ("ORKIA_PROJECTIONS", vec!["orkia.projection.>"]),
            ("ORKIA_DLQ", vec!["orkia.dlq.>"]),
        ] {
            self.jetstream
                .get_or_create_stream(jetstream::stream::Config {
                    name: name.into(),
                    subjects: subjects.into_iter().map(str::to_owned).collect(),
                    storage: jetstream::stream::StorageType::File,
                    max_age: Duration::from_secs(7 * 24 * 60 * 60),
                    duplicate_window: Duration::from_secs(2 * 60),
                    ..Default::default()
                })
                .await?;
        }
        Ok(())
    }

    async fn dead_letter_if_exhausted(
        &self,
        message: &jetstream::Message,
        consumer: &str,
        error: &str,
    ) -> anyhow::Result<bool> {
        if message.info().map(|info| info.delivered).unwrap_or(1) < 12 {
            return Ok(false);
        }
        let payload = json!({
            "consumer": consumer,
            "source_subject": message.subject.as_str(),
            "error": error,
            "payload": serde_json::from_slice::<Value>(&message.payload).unwrap_or_else(|_| json!({"undecodable": true})),
        });
        self.jetstream
            .publish(format!("orkia.dlq.{consumer}"), payload.to_string().into())
            .await?
            .await?;
        message
            .ack_with(jetstream::AckKind::Term)
            .await
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        Ok(true)
    }

    pub async fn publish_outbox_forever(&self, store: Arc<PostgresStore>) -> anyhow::Result<()> {
        loop {
            let messages = store.claim_outbox(100).await.map_err(anyhow::Error::msg)?;
            if messages.is_empty() {
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
            for message in messages {
                let envelope = json!({
                    "message_id": message.id,
                    "aggregate_type": message.aggregate_type,
                    "aggregate_id": message.aggregate_id,
                    "payload": message.payload,
                    "attempt": message.attempts,
                });
                let mut headers = HeaderMap::new();
                headers.insert("Nats-Msg-Id", HeaderValue::from(message.id.to_string()));
                let publish = self
                    .jetstream
                    .publish_with_headers(
                        message.subject.clone(),
                        headers,
                        envelope.to_string().into(),
                    )
                    .await;
                match publish {
                    Ok(ack) => match ack.await {
                        Ok(_) => {
                            store
                                .mark_outbox_published(message.id)
                                .await
                                .map_err(anyhow::Error::msg)?;
                            let _ = self
                                .client
                                .publish("orkia.ui.sync", envelope.to_string().into())
                                .await;
                        }
                        Err(error) => store
                            .mark_outbox_failed(message.id, &error.to_string())
                            .await
                            .map_err(anyhow::Error::msg)?,
                    },
                    Err(error) => store
                        .mark_outbox_failed(message.id, &error.to_string())
                        .await
                        .map_err(anyhow::Error::msg)?,
                }
            }
        }
    }

    pub async fn schedule_reconciliation_forever(
        &self,
        store: Arc<PostgresStore>,
    ) -> anyhow::Result<()> {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            match store.enqueue_due_reconciliations().await {
                Ok(count) if count > 0 => tracing::info!(count, "scheduled GitHub reconciliations"),
                Ok(_) => {}
                Err(error) => tracing::error!(%error, "failed to schedule GitHub reconciliations"),
            }
        }
    }

    pub async fn consume_webhooks_forever(&self, store: Arc<PostgresStore>) -> anyhow::Result<()> {
        let stream = self.jetstream.get_stream("ORKIA_DOMAIN_EVENTS").await?;
        let consumer = stream
            .get_or_create_consumer(
                "github-webhook-normalizer",
                jetstream::consumer::pull::Config {
                    durable_name: Some("github-webhook-normalizer".into()),
                    filter_subject: "orkia.github.webhook.received".into(),
                    ack_policy: jetstream::consumer::AckPolicy::Explicit,
                    max_deliver: 12,
                    ..Default::default()
                },
            )
            .await?;
        let mut messages = consumer.messages().await?;
        while let Some(message) = messages.next().await {
            let message = message?;
            let envelope: Value = serde_json::from_slice(&message.payload)?;
            let message_id = envelope["message_id"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("message id missing"))?;
            if store
                .has_consumer_receipt("github-webhook-normalizer", message_id)
                .await
                .map_err(anyhow::Error::msg)?
            {
                message
                    .ack()
                    .await
                    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
                continue;
            }
            let payload = &envelope["payload"];
            let delivery_id = payload["delivery_id"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("delivery id missing"))?;
            if let Err(error) = store
                .apply_github_webhook(delivery_id, &payload["payload"])
                .await
            {
                tracing::error!(%delivery_id, %error, "GitHub webhook normalization failed");
                if self
                    .dead_letter_if_exhausted(
                        &message,
                        "github-webhook-normalizer",
                        &error.to_string(),
                    )
                    .await?
                {
                    store
                        .mark_webhook_failed(delivery_id, &error.to_string())
                        .await
                        .map_err(anyhow::Error::msg)?;
                    continue;
                }
                message
                    .ack_with(jetstream::AckKind::Nak(Some(Duration::from_secs(5))))
                    .await
                    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
                continue;
            }
            store
                .record_consumer_receipt("github-webhook-normalizer", message_id)
                .await
                .map_err(anyhow::Error::msg)?;
            message
                .ack()
                .await
                .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        }
        Ok(())
    }

    pub async fn consume_connector_commands_forever(
        &self,
        store: Arc<PostgresStore>,
        github: GithubClient,
    ) -> anyhow::Result<()> {
        let stream = self
            .jetstream
            .get_stream("ORKIA_CONNECTOR_COMMANDS")
            .await?;
        let consumer = stream
            .get_or_create_consumer(
                "github-command-replicator",
                jetstream::consumer::pull::Config {
                    durable_name: Some("github-command-replicator".into()),
                    filter_subject: "orkia.connector.github.>".into(),
                    ack_policy: jetstream::consumer::AckPolicy::Explicit,
                    max_deliver: 12,
                    ..Default::default()
                },
            )
            .await?;
        let mut messages = consumer.messages().await?;
        while let Some(message) = messages.next().await {
            let message = message?;
            let envelope: Value = serde_json::from_slice(&message.payload)?;
            let message_id = envelope["message_id"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("message id missing"))?;
            if store
                .has_consumer_receipt("github-command-replicator", message_id)
                .await
                .map_err(anyhow::Error::msg)?
            {
                message
                    .ack()
                    .await
                    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
                continue;
            }
            let payload = &envelope["payload"];
            if message.subject.as_str() == "orkia.connector.github.sync_repository" {
                let repository_id = payload["repository_id"]
                    .as_str()
                    .and_then(|value| Uuid::parse_str(value).ok())
                    .ok_or_else(|| anyhow::anyhow!("repository id missing"))?;
                let user_id = payload["requested_by"]
                    .as_str()
                    .and_then(|value| Uuid::parse_str(value).ok());
                match hydrate_repository(
                    &store,
                    &github,
                    repository_id,
                    user_id,
                    message_id,
                    self.scan_root.as_deref(),
                )
                .await
                {
                    Ok(()) => {
                        store
                            .record_consumer_receipt("github-command-replicator", message_id)
                            .await
                            .map_err(anyhow::Error::msg)?;
                        message
                            .ack()
                            .await
                            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
                    }
                    Err(error) => {
                        tracing::error!(%repository_id, %error, "GitHub repository hydration failed");
                        if self
                            .dead_letter_if_exhausted(
                                &message,
                                "github-command-replicator",
                                &error.to_string(),
                            )
                            .await?
                        {
                            store
                                .mark_repository_sync_failure(repository_id, &error.to_string())
                                .await
                                .map_err(anyhow::Error::msg)?;
                            continue;
                        }
                        message
                            .ack_with(jetstream::AckKind::Nak(Some(Duration::from_secs(10))))
                            .await
                            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
                    }
                }
                continue;
            }
            if message.subject.as_str() == "orkia.connector.github.update_gate_check" {
                let gate_run_id = payload["gate_run_id"]
                    .as_str()
                    .and_then(|value| Uuid::parse_str(value).ok())
                    .ok_or_else(|| anyhow::anyhow!("gate run id missing"))?;
                match replicate_gate_check(&store, &github, gate_run_id, message_id).await {
                    Ok(()) => {
                        store
                            .record_consumer_receipt("github-command-replicator", message_id)
                            .await
                            .map_err(anyhow::Error::msg)?;
                        message
                            .ack()
                            .await
                            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
                    }
                    Err(error) => {
                        tracing::error!(%gate_run_id, %error, "GitHub gate check replication failed");
                        if self
                            .dead_letter_if_exhausted(
                                &message,
                                "github-command-replicator",
                                &error.to_string(),
                            )
                            .await?
                        {
                            continue;
                        }
                        message
                            .ack_with(jetstream::AckKind::Nak(Some(Duration::from_secs(15))))
                            .await
                            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
                    }
                }
                continue;
            }
            let Some(operation_id) = payload["operation_id"]
                .as_str()
                .and_then(|value| Uuid::parse_str(value).ok())
            else {
                message
                    .ack()
                    .await
                    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
                continue;
            };
            match replicate_command(&store, &github, operation_id).await {
                Ok(()) => {
                    store
                        .record_consumer_receipt("github-command-replicator", message_id)
                        .await
                        .map_err(anyhow::Error::msg)?;
                    message
                        .ack()
                        .await
                        .map_err(|error| anyhow::anyhow!(error.to_string()))?
                }
                Err(error) => {
                    store
                        .mark_sync_result(operation_id, "retrying", None, Some(&error.to_string()))
                        .await
                        .map_err(anyhow::Error::msg)?;
                    if self
                        .dead_letter_if_exhausted(
                            &message,
                            "github-command-replicator",
                            &error.to_string(),
                        )
                        .await?
                    {
                        store
                            .mark_sync_result(
                                operation_id,
                                "failed",
                                None,
                                Some(&error.to_string()),
                            )
                            .await
                            .map_err(anyhow::Error::msg)?;
                        continue;
                    }
                    message
                        .ack_with(jetstream::AckKind::Nak(Some(Duration::from_secs(10))))
                        .await
                        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
                }
            }
        }
        Ok(())
    }
}

async fn replicate_gate_check(
    store: &PostgresStore,
    github: &GithubClient,
    gate_run_id: Uuid,
    message_id: &str,
) -> Result<()> {
    let context = store.gate_check_context(gate_run_id).await?;
    let installation_id = context["installation_id"]
        .as_str()
        .and_then(|value| value.parse::<i64>().ok())
        .ok_or_else(|| OrkiaError::Internal("GitHub installation id missing".into()))?;
    let token = github
        .installation_access_token(installation_id)
        .await
        .map_err(OrkiaError::internal)?;
    let full_name = context["full_name"]
        .as_str()
        .ok_or_else(|| OrkiaError::Internal("repository full name missing".into()))?;
    let head_sha = context["head_sha"]
        .as_str()
        .ok_or_else(|| OrkiaError::Internal("pull request head sha missing".into()))?;
    let passed = context["state"].as_str() == Some("passed");
    let pending = context["state"].as_str() == Some("pending");
    let body = json!({
        "name": "Orkia / Contribution gate",
        "head_sha": head_sha,
        "status": if pending { "in_progress" } else { "completed" },
        "conclusion": if pending { Value::Null } else if passed { json!("success") } else { json!("failure") },
        "output": {
            "title": if passed { "Contribution gate passed" } else { "Contribution gate requires action" },
            "summary": format!("{} of {} required decisions recorded", context["current_count"], context["required_count"])
        }
    });
    let result = github
        .post_json(
            &token,
            &format!("https://api.github.com/repos/{full_name}/check-runs"),
            &body,
        )
        .await
        .map_err(OrkiaError::internal)?;
    store
        .persist_external_observation("gate_check", &format!("{message_id}:gate-check"), &result)
        .await
}

async fn hydrate_repository(
    store: &PostgresStore,
    github: &GithubClient,
    repository_id: Uuid,
    user_id: Option<Uuid>,
    message_id: &str,
    scan_root: Option<&std::path::Path>,
) -> Result<()> {
    let (full_name, installation_id) = store.repository_sync_context(repository_id).await?;
    let token = if github.has_app_credentials() {
        github
            .installation_access_token(
                installation_id
                    .ok_or_else(|| OrkiaError::Internal("GitHub installation id missing".into()))?,
            )
            .await
            .map_err(OrkiaError::internal)?
    } else {
        store
            .github_access_token_for_user(user_id.ok_or(OrkiaError::Unauthorized)?)
            .await?
    };
    let api = format!("https://api.github.com/repos/{full_name}");

    let metadata_observation = github
        .get_observation(&token, &api)
        .await
        .map_err(OrkiaError::internal)?;
    store
        .persist_external_response(
            "repository",
            &format!("{message_id}:repository"),
            &metadata_observation.headers,
            &metadata_observation.payload,
        )
        .await?;
    let metadata = metadata_observation.payload;

    let readme = github
        .get_observation_optional(&token, &format!("{api}/readme"))
        .await
        .map_err(OrkiaError::internal)?;
    if let Some(payload) = &readme {
        store
            .persist_external_response(
                "readme",
                &format!("{message_id}:readme"),
                &payload.headers,
                &payload.payload,
            )
            .await?;
    }
    let readme_markdown = readme
        .as_ref()
        .and_then(|item| decode_readme(&item.payload));

    let license_observation = github
        .get_observation_optional(&token, &format!("{api}/license"))
        .await
        .map_err(OrkiaError::internal)?;
    let license = license_observation
        .as_ref()
        .map(|item| item.payload.clone())
        .unwrap_or(Value::Null);
    if let Some(item) = &license_observation {
        store
            .persist_external_response(
                "license",
                &format!("{message_id}:license"),
                &item.headers,
                &item.payload,
            )
            .await?;
    }
    let languages_observation = github
        .get_observation(&token, &format!("{api}/languages"))
        .await
        .map_err(OrkiaError::internal)?;
    store
        .persist_external_response(
            "languages",
            &format!("{message_id}:languages"),
            &languages_observation.headers,
            &languages_observation.payload,
        )
        .await?;
    let languages = languages_observation.payload;

    let contributor_pages = github
        .get_paginated_observations(&token, &format!("{api}/contributors?anon=1"))
        .await
        .map_err(OrkiaError::internal)?;
    let contributors = persist_pages(store, "contributors", message_id, contributor_pages).await?;
    store
        .apply_github_collection(
            repository_id,
            "contributors",
            &format!("{message_id}:contributors:normalized"),
            &json!({}),
            &contributors,
        )
        .await?;
    store
        .apply_repository_hydration(
            repository_id,
            &metadata,
            readme_markdown.as_deref(),
            &license,
            &languages,
            &contributors,
        )
        .await?;

    for (kind, url) in [
        (
            "issues",
            format!("{api}/issues?state=all&sort=updated&direction=desc"),
        ),
        (
            "pull_requests",
            format!("{api}/pulls?state=all&sort=updated&direction=desc"),
        ),
        (
            "issue_comments",
            format!("{api}/issues/comments?sort=updated&direction=desc"),
        ),
        (
            "pull_request_comments",
            format!("{api}/pulls/comments?sort=updated&direction=desc"),
        ),
        ("releases", format!("{api}/releases")),
        ("branches", format!("{api}/branches")),
        ("commits", format!("{api}/commits")),
    ] {
        let pages = github
            .get_paginated_observations(&token, &url)
            .await
            .map_err(OrkiaError::internal)?;
        for (index, page) in pages.into_iter().enumerate() {
            let pull_requests = if kind == "pull_requests" {
                page.payload.as_array().cloned().unwrap_or_default()
            } else {
                Vec::new()
            };
            store
                .apply_github_collection(
                    repository_id,
                    kind,
                    &format!("{message_id}:{kind}:{}", index + 1),
                    &page.headers,
                    &page.payload,
                )
                .await?;
            for pull_request in pull_requests {
                if let Some(number) = pull_request.get("number").and_then(Value::as_i64) {
                    hydrate_pull_request_details(
                        PullRequestHydration {
                            store,
                            github,
                            token: &token,
                            repository_id,
                            api: &api,
                            message_id,
                        },
                        number,
                        pull_request.pointer("/head/sha").and_then(Value::as_str),
                    )
                    .await?;
                }
            }
        }
    }
    hydrate_discussions(store, github, &token, repository_id, &full_name, message_id).await?;
    if let Some(root) = scan_root {
        let checkout = root.join(repository_id.to_string());
        store
            .scan_preprovisioned_repository(repository_id, checkout)
            .await?;
    }
    Ok(())
}

async fn hydrate_discussions(
    store: &PostgresStore,
    github: &GithubClient,
    token: &str,
    repository_id: Uuid,
    full_name: &str,
    message_id: &str,
) -> Result<()> {
    let (owner, name) = full_name
        .split_once('/')
        .ok_or_else(|| OrkiaError::Internal("invalid GitHub repository name".into()))?;
    let query = r#"query OrkiaDiscussions($owner:String!,$name:String!,$after:String){repository(owner:$owner,name:$name){discussions(first:100,after:$after,orderBy:{field:UPDATED_AT,direction:DESC}){nodes{id number title body url closed createdAt updatedAt author{login} comments(first:100){nodes{id body url createdAt updatedAt author{login} replies(first:25){nodes{id body url createdAt updatedAt author{login}}}}}}pageInfo{hasNextPage endCursor}}}}"#;
    let mut cursor = Value::Null;
    for page in 1..=100 {
        let observation = github.post_observation(token, "https://api.github.com/graphql", &json!({"query": query, "variables": {"owner": owner, "name": name, "after": cursor}})).await.map_err(OrkiaError::internal)?;
        store
            .apply_github_discussions(
                repository_id,
                &format!("{message_id}:discussions:{page}"),
                &observation.headers,
                &observation.payload,
            )
            .await?;
        if let Some(errors) = observation.payload.get("errors") {
            tracing::warn!(%repository_id, %errors, "GitHub discussions unavailable for repository");
            return Ok(());
        }
        if observation
            .payload
            .pointer("/data/repository/discussions/pageInfo/hasNextPage")
            .and_then(Value::as_bool)
            != Some(true)
        {
            return Ok(());
        }
        cursor = observation
            .payload
            .pointer("/data/repository/discussions/pageInfo/endCursor")
            .cloned()
            .unwrap_or(Value::Null);
    }
    Err(OrkiaError::Unavailable(
        "GitHub discussions pagination exceeded 100 pages".into(),
    ))
}

struct PullRequestHydration<'a> {
    store: &'a PostgresStore,
    github: &'a GithubClient,
    token: &'a str,
    repository_id: Uuid,
    api: &'a str,
    message_id: &'a str,
}

async fn hydrate_pull_request_details(
    context: PullRequestHydration<'_>,
    number: i64,
    head_sha: Option<&str>,
) -> Result<()> {
    let PullRequestHydration {
        store,
        github,
        token,
        repository_id,
        api,
        message_id,
    } = context;
    for (kind, url) in [
        ("pull_request_files", format!("{api}/pulls/{number}/files")),
        (
            "pull_request_commits",
            format!("{api}/pulls/{number}/commits"),
        ),
        (
            "pull_request_reviews",
            format!("{api}/pulls/{number}/reviews"),
        ),
    ] {
        let pages = github
            .get_paginated_observations(token, &url)
            .await
            .map_err(OrkiaError::internal)?;
        for (index, page) in pages.into_iter().enumerate() {
            store
                .apply_pull_request_details(
                    repository_id,
                    number,
                    kind,
                    &format!("{message_id}:pr:{number}:{kind}:{}", index + 1),
                    &page.headers,
                    &page.payload,
                )
                .await?;
        }
    }
    if let Some(sha) = head_sha {
        let observation = github
            .get_observation(token, &format!("{api}/commits/{sha}/check-runs"))
            .await
            .map_err(OrkiaError::internal)?;
        store
            .apply_pull_request_details(
                repository_id,
                number,
                "checks",
                &format!("{message_id}:pr:{number}:checks"),
                &observation.headers,
                &observation.payload,
            )
            .await?;
    }
    Ok(())
}

async fn persist_pages(
    store: &PostgresStore,
    kind: &str,
    message_id: &str,
    pages: Vec<GithubObservation>,
) -> Result<Value> {
    let mut items = Vec::new();
    for (index, page) in pages.into_iter().enumerate() {
        store
            .persist_external_response(
                kind,
                &format!("{message_id}:{kind}:{}", index + 1),
                &page.headers,
                &page.payload,
            )
            .await?;
        if let Some(page_items) = page.payload.as_array() {
            items.extend(page_items.iter().cloned());
        }
    }
    Ok(Value::Array(items))
}

fn decode_readme(payload: &Value) -> Option<String> {
    let content = payload.get("content")?.as_str()?.replace(['\n', '\r'], "");
    String::from_utf8(STANDARD.decode(content).ok()?).ok()
}

async fn replicate_command(
    store: &PostgresStore,
    github: &GithubClient,
    operation_id: Uuid,
) -> Result<()> {
    let context = store.connector_operation_context(operation_id).await?;
    let user_id = context["author_user_id"]
        .as_str()
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or(OrkiaError::Unauthorized)?;
    let token = human_access_token(store, github, user_id).await?;
    let full_name = context["full_name"]
        .as_str()
        .ok_or_else(|| OrkiaError::Internal("repository full name missing".into()))?;
    let operation = store.sync_operation(operation_id).await?;
    let result = match operation["operation"].as_str() {
        Some("create_issue") => github
            .post_json(
                &token,
                &format!("https://api.github.com/repos/{full_name}/issues"),
                &json!({"title": context["title"], "body": context["body"]}),
            )
            .await
            .map_err(OrkiaError::internal)?,
        Some("update_issue") => {
            let number = context["number"]
                .as_i64()
                .ok_or_else(|| OrkiaError::Internal("GitHub issue number missing".into()))?;
            github.patch_json(&token, &format!("https://api.github.com/repos/{full_name}/issues/{number}"), &json!({"title": context["title"], "body": context["body"], "state": context["state"]})).await.map_err(OrkiaError::internal)?
        }
        Some("create_comment") => {
            let issue_id = context["subject_external_id"]
                .as_str()
                .ok_or_else(|| OrkiaError::Internal("external issue id missing".into()))?;
            github
                .post_json(
                    &token,
                    &format!("https://api.github.com/repos/{full_name}/issues/{issue_id}/comments"),
                    &json!({"body": context["body"]}),
                )
                .await
                .map_err(OrkiaError::internal)?
        }
        _ => {
            return Err(OrkiaError::Validation(
                "unsupported connector command".into(),
            ));
        }
    };
    store
        .persist_github_connector_result(operation_id, &result)
        .await
}

async fn human_access_token(
    store: &PostgresStore,
    github: &GithubClient,
    user_id: Uuid,
) -> Result<String> {
    let credential = store.github_credential_for_user(user_id).await?;
    let needs_refresh = credential
        .expires_at
        .is_some_and(|expires| expires <= chrono::Utc::now() + chrono::Duration::minutes(1));
    if !needs_refresh {
        return Ok(credential.access_token);
    }
    let refresh_token = credential.refresh_token.ok_or(OrkiaError::Unauthorized)?;
    let refreshed = github
        .refresh_access_token(&refresh_token)
        .await
        .map_err(OrkiaError::internal)?;
    let access_token = refreshed.access_token.clone();
    store.update_github_credential(user_id, &refreshed).await?;
    Ok(access_token)
}
