use crate::{TokenCipher, crypto::sha256_hex};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use chrono::{Duration, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use orkia_application::OrkiaStore;
use orkia_domain::{
    ApproveGate, ChangeSetSubmission, Comment, CreateComment, CreateGatePolicy, CreateGateRun,
    CreateIssue, CreateVouch, FeedEntry, GateRun, InboxItem, Issue, OAuthIdentity, OrkiaError,
    OutboxMessage, Repository, ResolveConflict, Result, SessionGrant, SyncConflict,
    UpdateInboxItem, Viewer, WebhookEnvelope,
};
use sea_orm::{
    ConnectionTrait, Database, DatabaseConnection, DbBackend, QueryResult, Statement,
    TransactionTrait, Value as DbValue,
};
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Clone)]
pub struct PostgresStore {
    db: DatabaseConnection,
    cipher: TokenCipher,
}

pub struct StoredGithubCredential {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: Option<chrono::DateTime<Utc>>,
}

impl PostgresStore {
    pub async fn connect(database_url: &str, cipher: TokenCipher) -> anyhow::Result<Self> {
        Ok(Self {
            db: Database::connect(database_url).await?,
            cipher,
        })
    }

    pub fn connection(&self) -> &DatabaseConnection {
        &self.db
    }

    pub async fn scan_preprovisioned_repository(
        &self,
        repository_id: Uuid,
        checkout: std::path::PathBuf,
    ) -> Result<()> {
        crate::code_analysis::scan_repository(&self.db, repository_id, checkout).await
    }

    pub async fn github_access_token_for_user(&self, user_id: Uuid) -> Result<String> {
        let row = self
            .db
            .query_one_raw(stmt(
                "SELECT access_ciphertext, access_nonce FROM github_credentials WHERE user_id = $1 AND revoked_at IS NULL",
                vec![user_id.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?
            .ok_or(OrkiaError::Unauthorized)?;
        let ciphertext: Vec<u8> = get(&row, "access_ciphertext")?;
        let nonce: Vec<u8> = get(&row, "access_nonce")?;
        self.cipher
            .decrypt(&ciphertext, &nonce)
            .map_err(OrkiaError::internal)
    }

    pub async fn github_credential_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<StoredGithubCredential> {
        let row = self.db.query_one_raw(stmt("SELECT access_ciphertext, access_nonce, refresh_ciphertext, refresh_nonce, expires_at FROM github_credentials WHERE user_id = $1 AND revoked_at IS NULL", vec![user_id.into()])).await.map_err(OrkiaError::internal)?.ok_or(OrkiaError::Unauthorized)?;
        let access = self
            .cipher
            .decrypt(
                &get::<Vec<u8>>(&row, "access_ciphertext")?,
                &get::<Vec<u8>>(&row, "access_nonce")?,
            )
            .map_err(OrkiaError::internal)?;
        let refresh_ciphertext: Option<Vec<u8>> = get(&row, "refresh_ciphertext")?;
        let refresh_nonce: Option<Vec<u8>> = get(&row, "refresh_nonce")?;
        let refresh_token = match (refresh_ciphertext, refresh_nonce) {
            (Some(ciphertext), Some(nonce)) => Some(
                self.cipher
                    .decrypt(&ciphertext, &nonce)
                    .map_err(OrkiaError::internal)?,
            ),
            _ => None,
        };
        Ok(StoredGithubCredential {
            access_token: access,
            refresh_token,
            expires_at: get(&row, "expires_at")?,
        })
    }

    pub async fn update_github_credential(
        &self,
        user_id: Uuid,
        token: &crate::github::RefreshedToken,
    ) -> Result<()> {
        let (access_ciphertext, access_nonce) = self
            .cipher
            .encrypt(&token.access_token)
            .map_err(OrkiaError::internal)?;
        let (refresh_ciphertext, refresh_nonce) = match token.refresh_token.as_deref() {
            Some(value) => {
                let (c, n) = self.cipher.encrypt(value).map_err(OrkiaError::internal)?;
                (Some(c), Some(n))
            }
            None => (None, None),
        };
        self.db.execute_raw(stmt("UPDATE github_credentials SET access_ciphertext = $2, access_nonce = $3, refresh_ciphertext = COALESCE($4, refresh_ciphertext), refresh_nonce = COALESCE($5, refresh_nonce), expires_at = $6, refresh_expires_at = COALESCE($7, refresh_expires_at), updated_at = now() WHERE user_id = $1", vec![user_id.into(), access_ciphertext.into(), access_nonce.into(), refresh_ciphertext.into(), refresh_nonce.into(), token.expires_at.into(), token.refresh_expires_at.into()])).await.map_err(OrkiaError::internal)?;
        Ok(())
    }

    pub async fn github_connection_for_repository(
        &self,
        repository_id: Uuid,
    ) -> Result<(String, String)> {
        let row = self
            .db
            .query_one_raw(stmt(
                "SELECT repository_external_id, full_name FROM repository_connections WHERE repository_id = $1 AND provider = 'github' AND status = 'active'",
                vec![repository_id.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?
            .ok_or(OrkiaError::NotFound)?;
        Ok((
            get(&row, "repository_external_id")?,
            get(&row, "full_name")?,
        ))
    }

    pub async fn repository_sync_context(
        &self,
        repository_id: Uuid,
    ) -> Result<(String, Option<i64>)> {
        let row = self
            .db
            .query_one_raw(stmt(
                "SELECT full_name, installation_external_id FROM repository_connections WHERE repository_id = $1 AND provider = 'github' AND status = 'active'",
                vec![repository_id.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?
            .ok_or(OrkiaError::NotFound)?;
        let installation = get::<Option<String>>(&row, "installation_external_id")?
            .and_then(|value| value.parse().ok());
        Ok((get(&row, "full_name")?, installation))
    }

    pub async fn enqueue_due_reconciliations(&self) -> Result<u64> {
        let result = self.db.execute_raw(stmt(
            r#"INSERT INTO outbox_messages (id, subject, aggregate_type, aggregate_id, payload)
               SELECT gen_random_uuid(), 'orkia.connector.github.sync_repository', 'repository', r.id,
                 jsonb_build_object('repository_id', r.id, 'scope',
                   CASE WHEN r.last_synced_at IS NULL OR r.last_synced_at < now() - interval '6 hours' THEN 'full' ELSE 'active' END)
               FROM repositories r JOIN repository_connections rc ON rc.repository_id = r.id
               WHERE rc.provider = 'github' AND rc.status = 'active' AND r.tombstoned_at IS NULL
                 AND (r.last_synced_at IS NULL OR r.last_synced_at < now() - interval '15 minutes')
               ON CONFLICT DO NOTHING"#,
            vec![],
        )).await.map_err(OrkiaError::internal)?;
        Ok(result.rows_affected())
    }

    pub async fn record_installation(
        &self,
        payload: &Value,
        installed_by: Option<Uuid>,
    ) -> Result<()> {
        let installation = payload.get("installation").unwrap_or(payload);
        let id = installation
            .get("id")
            .and_then(Value::as_i64)
            .ok_or_else(|| OrkiaError::Validation("installation id missing".into()))?
            .to_string();
        self.db.execute_raw(stmt(
            r#"INSERT INTO github_installations (installation_external_id, account_external_id, account_login, target_type, permissions, events, installed_by, installed_at, payload)
               VALUES ($1, $2, $3, $4, $5, $6, $7, now(), $8)
               ON CONFLICT (installation_external_id) DO UPDATE SET account_external_id = EXCLUDED.account_external_id,
               account_login = EXCLUDED.account_login, target_type = EXCLUDED.target_type, permissions = EXCLUDED.permissions,
               events = EXCLUDED.events, status = 'active', removed_at = NULL, payload = EXCLUDED.payload, updated_at = now()"#,
            vec![id.into(), installation.pointer("/account/id").and_then(Value::as_i64).map(|v| v.to_string()).into(), installation.pointer("/account/login").and_then(Value::as_str).map(str::to_owned).into(), installation.get("target_type").and_then(Value::as_str).map(str::to_owned).into(), installation.get("permissions").cloned().unwrap_or_else(|| json!({})).into(), installation.get("events").cloned().unwrap_or_else(|| json!([])).into(), installed_by.into(), installation.clone().into()],
        )).await.map_err(OrkiaError::internal)?;
        Ok(())
    }

    pub async fn detach_installation(&self, installation_id: i64) -> Result<()> {
        let id = installation_id.to_string();
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        transaction.execute_raw(stmt("UPDATE github_installations SET status = 'removed', removed_at = now(), updated_at = now() WHERE installation_external_id = $1", vec![id.clone().into()])).await.map_err(OrkiaError::internal)?;
        transaction.execute_raw(stmt("UPDATE repository_connections SET status = 'detached', updated_at = now() WHERE provider = 'github' AND installation_external_id = $1", vec![id.into()])).await.map_err(OrkiaError::internal)?;
        transaction.execute_raw(stmt("UPDATE repositories r SET sync_state = 'detached', updated_at = now() FROM repository_connections rc WHERE rc.repository_id = r.id AND rc.provider = 'github' AND rc.status = 'detached'", vec![])).await.map_err(OrkiaError::internal)?;
        transaction.commit().await.map_err(OrkiaError::internal)
    }

    pub async fn apply_repository_hydration(
        &self,
        repository_id: Uuid,
        metadata: &Value,
        readme_markdown: Option<&str>,
        license: &Value,
        languages: &Value,
        contributors: &Value,
    ) -> Result<()> {
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        let license_spdx = license
            .pointer("/license/spdx_id")
            .and_then(Value::as_str)
            .filter(|value| *value != "NOASSERTION")
            .map(str::to_owned);
        let contributor_count = contributors.as_array().map_or(0, Vec::len) as i64;
        transaction.execute_raw(stmt(
            r#"UPDATE repositories SET description = $2, visibility = $3, default_branch = $4,
               readme_markdown = COALESCE($5, readme_markdown), license_spdx = $6, languages = $7,
               counters = jsonb_build_object('stars', $8, 'forks', $9, 'watchers', $10, 'contributors', $11),
               settings = $12, revision = revision + 1, sync_state = 'synced', last_synced_at = now(), updated_at = now()
               WHERE id = $1"#,
            vec![
                repository_id.into(),
                metadata.get("description").and_then(Value::as_str).map(str::to_owned).into(),
                (if metadata.get("private").and_then(Value::as_bool).unwrap_or(false) { "private" } else { "public" }).into(),
                metadata.get("default_branch").and_then(Value::as_str).map(str::to_owned).into(),
                readme_markdown.map(str::to_owned).into(), license_spdx.into(), languages.clone().into(),
                metadata.get("stargazers_count").and_then(Value::as_i64).unwrap_or(0).into(),
                metadata.get("forks_count").and_then(Value::as_i64).unwrap_or(0).into(),
                metadata.get("subscribers_count").or_else(|| metadata.get("watchers_count")).and_then(Value::as_i64).unwrap_or(0).into(),
                contributor_count.into(), metadata.clone().into(),
            ],
        )).await.map_err(OrkiaError::internal)?;
        let revision_row = transaction
            .query_one_raw(stmt(
                "SELECT revision FROM repositories WHERE id = $1",
                vec![repository_id.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?
            .ok_or(OrkiaError::NotFound)?;
        let revision: i64 = get(&revision_row, "revision")?;
        transaction.execute_raw(stmt(
            "INSERT INTO entity_versions (id, entity_type, entity_id, revision, origin, snapshot) VALUES ($1, 'repository', $2, $3, 'github', $4) ON CONFLICT DO NOTHING",
            vec![Uuid::new_v4().into(), repository_id.into(), revision.into(), json!({"metadata": metadata, "readme_markdown": readme_markdown, "license": license, "languages": languages, "contributors": contributors}).into()],
        )).await.map_err(OrkiaError::internal)?;
        transaction.commit().await.map_err(OrkiaError::internal)
    }

    pub async fn apply_github_collection(
        &self,
        repository_id: Uuid,
        kind: &str,
        request_id: &str,
        headers: &Value,
        payload: &Value,
    ) -> Result<()> {
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        let candidate_observation_id = Uuid::new_v4();
        let observation_id: Uuid = transaction.query_one_raw(stmt(
            "INSERT INTO external_observations (id, provider, kind, request_id, external_id, checksum, headers, payload) VALUES ($1, 'github', $2, $3, $4, $5, $6, $7) ON CONFLICT (provider, request_id, checksum) DO UPDATE SET observed_at = external_observations.observed_at RETURNING id",
            vec![candidate_observation_id.into(), kind.to_owned().into(), request_id.to_owned().into(), external_payload_id(payload).into(), sha256_hex(payload.to_string()).into(), headers.clone().into(), payload.clone().into()],
        )).await.map_err(OrkiaError::internal)?.and_then(|row| row.try_get("", "id").ok()).ok_or_else(|| OrkiaError::Internal("observation upsert failed".into()))?;
        for item in payload.as_array().into_iter().flatten() {
            match kind {
                "issues" if item.get("pull_request").is_none() => {
                    upsert_issue(&transaction, repository_id, item, observation_id).await?
                }
                "pull_requests" => {
                    upsert_pull_request(&transaction, repository_id, item, observation_id).await?
                }
                "releases" => {
                    upsert_release(&transaction, repository_id, item, observation_id).await?
                }
                "branches" => {
                    transaction.execute_raw(stmt("INSERT INTO repository_branches (repository_id, name, sha, protected, data) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (repository_id, name) DO UPDATE SET sha = EXCLUDED.sha, protected = EXCLUDED.protected, data = EXCLUDED.data, updated_at = now()", vec![repository_id.into(), item.get("name").and_then(Value::as_str).unwrap_or("").to_owned().into(), item.pointer("/commit/sha").and_then(Value::as_str).unwrap_or("").to_owned().into(), item.get("protected").and_then(Value::as_bool).unwrap_or(false).into(), item.clone().into()])).await.map_err(OrkiaError::internal)?;
                }
                "commits" => {
                    transaction.execute_raw(stmt("INSERT INTO repository_commits (repository_id, sha, message, author_name, author_email, authored_at, committed_at, html_url, data) VALUES ($1, $2, $3, $4, $5, $6::timestamptz, $7::timestamptz, $8, $9) ON CONFLICT (repository_id, sha) DO UPDATE SET message = EXCLUDED.message, data = EXCLUDED.data, observed_at = now()", vec![repository_id.into(), item.get("sha").and_then(Value::as_str).unwrap_or("").to_owned().into(), item.pointer("/commit/message").and_then(Value::as_str).map(str::to_owned).into(), item.pointer("/commit/author/name").and_then(Value::as_str).map(str::to_owned).into(), item.pointer("/commit/author/email").and_then(Value::as_str).map(str::to_owned).into(), item.pointer("/commit/author/date").and_then(Value::as_str).map(str::to_owned).into(), item.pointer("/commit/committer/date").and_then(Value::as_str).map(str::to_owned).into(), item.get("html_url").and_then(Value::as_str).map(str::to_owned).into(), item.clone().into()])).await.map_err(OrkiaError::internal)?;
                }
                "contributors" => {
                    let external_id = item
                        .get("id")
                        .and_then(Value::as_i64)
                        .map(|v| v.to_string())
                        .or_else(|| item.get("email").and_then(Value::as_str).map(str::to_owned))
                        .unwrap_or_else(|| format!("anonymous:{}", sha256_hex(item.to_string())));
                    transaction.execute_raw(stmt("INSERT INTO repository_contributors (repository_id, external_id, login, contributions, data) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (repository_id, external_id) DO UPDATE SET login = EXCLUDED.login, contributions = EXCLUDED.contributions, data = EXCLUDED.data, updated_at = now()", vec![repository_id.into(), external_id.into(), item.get("login").and_then(Value::as_str).map(str::to_owned).into(), item.get("contributions").and_then(Value::as_i64).unwrap_or(0).into(), item.clone().into()])).await.map_err(OrkiaError::internal)?;
                }
                "issue_comments" | "pull_request_comments" => {
                    let url_key = if kind == "issue_comments" {
                        "issue_url"
                    } else {
                        "pull_request_url"
                    };
                    let number = item
                        .get(url_key)
                        .and_then(Value::as_str)
                        .and_then(|url| url.rsplit('/').next())
                        .and_then(|value| value.parse::<i64>().ok())
                        .ok_or_else(|| {
                            OrkiaError::Validation("comment subject number missing".into())
                        })?;
                    let (subject_id, subject_type) =
                        connection_subject(&transaction, kind, repository_id, number).await?;
                    upsert_external_comment(
                        &transaction,
                        repository_id,
                        &subject_type,
                        subject_id,
                        item,
                        observation_id,
                    )
                    .await?;
                }
                _ => {}
            }
        }
        transaction.commit().await.map_err(OrkiaError::internal)?;
        if matches!(kind, "issues" | "pull_requests") {
            crate::change_sets::recompute_for_repository(&self.db, repository_id).await?;
        }
        Ok(())
    }

    pub async fn apply_pull_request_details(
        &self,
        repository_id: Uuid,
        number: i64,
        kind: &str,
        request_id: &str,
        headers: &Value,
        payload: &Value,
    ) -> Result<()> {
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        let observation_id: Uuid = transaction.query_one_raw(stmt("INSERT INTO external_observations (id, provider, kind, request_id, checksum, headers, payload) VALUES ($1, 'github', $2, $3, $4, $5, $6) ON CONFLICT (provider, request_id, checksum) DO UPDATE SET observed_at = external_observations.observed_at RETURNING id", vec![Uuid::new_v4().into(), kind.to_owned().into(), request_id.to_owned().into(), sha256_hex(payload.to_string()).into(), headers.clone().into(), payload.clone().into()])).await.map_err(OrkiaError::internal)?.and_then(|row| row.try_get("", "id").ok()).ok_or_else(|| OrkiaError::Internal("observation upsert failed".into()))?;
        let row = transaction
            .query_one_raw(stmt(
                "SELECT id FROM pull_requests WHERE repository_id = $1 AND number = $2",
                vec![repository_id.into(), number.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?
            .ok_or(OrkiaError::NotFound)?;
        let pull_request_id: Uuid = get(&row, "id")?;
        let items: Vec<&Value> = if let Some(items) = payload.as_array() {
            items.iter().collect()
        } else {
            payload
                .get("check_runs")
                .and_then(Value::as_array)
                .map(|items| items.iter().collect())
                .unwrap_or_default()
        };
        for item in items {
            match kind {
                "pull_request_files" => {
                    transaction.execute_raw(stmt("INSERT INTO pull_request_files (id, pull_request_id, path, status, additions, deletions, patch, data) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (pull_request_id, path) DO UPDATE SET status = EXCLUDED.status, additions = EXCLUDED.additions, deletions = EXCLUDED.deletions, patch = EXCLUDED.patch, data = EXCLUDED.data", vec![Uuid::new_v4().into(), pull_request_id.into(), item.get("filename").and_then(Value::as_str).unwrap_or("").to_owned().into(), item.get("status").and_then(Value::as_str).unwrap_or("modified").to_owned().into(), (item.get("additions").and_then(Value::as_i64).unwrap_or(0) as i32).into(), (item.get("deletions").and_then(Value::as_i64).unwrap_or(0) as i32).into(), item.get("patch").and_then(Value::as_str).map(str::to_owned).into(), item.clone().into()])).await.map_err(OrkiaError::internal)?;
                }
                "pull_request_commits" => {
                    let head_sha = get::<Option<String>>(&row, "head_sha")?.ok_or_else(|| {
                        OrkiaError::Validation("pull request head sha missing".into())
                    })?;
                    let oid = item.get("sha").and_then(Value::as_str).ok_or_else(|| {
                        OrkiaError::Validation("pull request commit sha missing".into())
                    })?;
                    let message = item
                        .pointer("/commit/message")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let authored_at = item
                        .pointer("/commit/author/date")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    transaction.execute_raw(stmt(
                        "INSERT INTO pull_request_commits (pull_request_id, oid, head_sha, message, authored_at, data) VALUES ($1, $2, $3, $4, $5::timestamptz, $6) ON CONFLICT (pull_request_id, oid) DO UPDATE SET head_sha = EXCLUDED.head_sha, message = EXCLUDED.message, authored_at = EXCLUDED.authored_at, data = EXCLUDED.data, observed_at = now()",
                        vec![pull_request_id.into(), oid.to_owned().into(), head_sha.into(), message.into(), authored_at.into(), item.clone().into()],
                    )).await.map_err(OrkiaError::internal)?;
                }
                "pull_request_reviews" => {
                    let external_id = item
                        .get("id")
                        .and_then(Value::as_i64)
                        .ok_or_else(|| OrkiaError::Validation("review id missing".into()))?
                        .to_string();
                    let existing = transaction.query_one_raw(stmt("SELECT entity_id FROM external_bindings WHERE provider = 'github' AND entity_type = 'review' AND external_id = $1", vec![external_id.clone().into()])).await.map_err(OrkiaError::internal)?;
                    let id = existing
                        .and_then(|row| row.try_get("", "entity_id").ok())
                        .unwrap_or_else(Uuid::new_v4);
                    transaction.execute_raw(stmt("INSERT INTO reviews (id, pull_request_id, state, body, author_external_id, submitted_at, data) VALUES ($1, $2, $3, $4, $5, $6::timestamptz, $7) ON CONFLICT (id) DO UPDATE SET state = EXCLUDED.state, body = EXCLUDED.body, data = EXCLUDED.data, updated_at = now()", vec![id.into(), pull_request_id.into(), item.get("state").and_then(Value::as_str).unwrap_or("COMMENTED").to_owned().into(), item.get("body").and_then(Value::as_str).map(str::to_owned).into(), item.pointer("/user/id").and_then(Value::as_i64).map(|v| v.to_string()).into(), item.get("submitted_at").and_then(Value::as_str).map(str::to_owned).into(), item.clone().into()])).await.map_err(OrkiaError::internal)?;
                    upsert_binding(
                        &transaction,
                        "review",
                        id,
                        &external_id,
                        item.get("html_url").and_then(Value::as_str),
                        observation_id,
                    )
                    .await?;
                }
                "checks" => {
                    let external_id = item
                        .get("id")
                        .and_then(Value::as_i64)
                        .ok_or_else(|| OrkiaError::Validation("check id missing".into()))?
                        .to_string();
                    let existing = transaction.query_one_raw(stmt("SELECT entity_id FROM external_bindings WHERE provider = 'github' AND entity_type = 'check' AND external_id = $1", vec![external_id.clone().into()])).await.map_err(OrkiaError::internal)?;
                    let id = existing
                        .and_then(|row| row.try_get("", "entity_id").ok())
                        .unwrap_or_else(Uuid::new_v4);
                    transaction.execute_raw(stmt("INSERT INTO checks (id, repository_id, pull_request_id, name, status, conclusion, external_url, data) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, status = EXCLUDED.status, conclusion = EXCLUDED.conclusion, external_url = EXCLUDED.external_url, data = EXCLUDED.data, updated_at = now()", vec![id.into(), repository_id.into(), pull_request_id.into(), item.get("name").and_then(Value::as_str).unwrap_or("").to_owned().into(), item.get("status").and_then(Value::as_str).unwrap_or("queued").to_owned().into(), item.get("conclusion").and_then(Value::as_str).map(str::to_owned).into(), item.get("html_url").and_then(Value::as_str).map(str::to_owned).into(), item.clone().into()])).await.map_err(OrkiaError::internal)?;
                    upsert_binding(
                        &transaction,
                        "check",
                        id,
                        &external_id,
                        item.get("html_url").and_then(Value::as_str),
                        observation_id,
                    )
                    .await?;
                }
                _ => {}
            }
        }
        transaction.commit().await.map_err(OrkiaError::internal)?;
        crate::pr_shape::recompute(&self.db, pull_request_id).await?;
        crate::change_sets::recompute_for_repository(&self.db, repository_id).await
    }

    pub async fn apply_github_discussions(
        &self,
        repository_id: Uuid,
        request_id: &str,
        headers: &Value,
        payload: &Value,
    ) -> Result<()> {
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        let observation_id: Uuid = transaction.query_one_raw(stmt("INSERT INTO external_observations (id, provider, kind, request_id, checksum, headers, payload) VALUES ($1, 'github', 'discussions', $2, $3, $4, $5) ON CONFLICT (provider, request_id, checksum) DO UPDATE SET observed_at = external_observations.observed_at RETURNING id", vec![Uuid::new_v4().into(), request_id.to_owned().into(), sha256_hex(payload.to_string()).into(), headers.clone().into(), payload.clone().into()])).await.map_err(OrkiaError::internal)?.and_then(|row| row.try_get("", "id").ok()).ok_or_else(|| OrkiaError::Internal("observation upsert failed".into()))?;
        for discussion in payload
            .pointer("/data/repository/discussions/nodes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let external_id = discussion
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| OrkiaError::Validation("discussion id missing".into()))?
                .to_owned();
            let existing = transaction.query_one_raw(stmt("SELECT entity_id FROM external_bindings WHERE provider = 'github' AND entity_type = 'discussion' AND external_id = $1", vec![external_id.clone().into()])).await.map_err(OrkiaError::internal)?;
            let id = existing
                .and_then(|row| row.try_get("", "entity_id").ok())
                .unwrap_or_else(Uuid::new_v4);
            transaction.execute_raw(stmt("INSERT INTO discussions (id, repository_id, number, title, body, state, origin, data) VALUES ($1, $2, $3, $4, $5, $6, 'github', $7) ON CONFLICT (id) DO UPDATE SET title = EXCLUDED.title, body = EXCLUDED.body, state = EXCLUDED.state, revision = discussions.revision + 1, data = EXCLUDED.data, updated_at = now()", vec![id.into(), repository_id.into(), discussion.get("number").and_then(Value::as_i64).into(), discussion.get("title").and_then(Value::as_str).unwrap_or("").to_owned().into(), discussion.get("body").and_then(Value::as_str).unwrap_or("").to_owned().into(), (if discussion.get("closed").and_then(Value::as_bool).unwrap_or(false) { "closed" } else { "open" }).into(), discussion.clone().into()])).await.map_err(OrkiaError::internal)?;
            transaction.execute_raw(stmt("INSERT INTO entity_versions (id, entity_type, entity_id, revision, origin, snapshot) SELECT $1, 'discussion', id, revision, 'github', $3 FROM discussions WHERE id = $2 ON CONFLICT DO NOTHING", vec![Uuid::new_v4().into(), id.into(), discussion.clone().into()])).await.map_err(OrkiaError::internal)?;
            upsert_binding(
                &transaction,
                "discussion",
                id,
                &external_id,
                discussion.get("url").and_then(Value::as_str),
                observation_id,
            )
            .await?;
            for comment in discussion
                .pointer("/comments/nodes")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let comment_id = upsert_external_comment(
                    &transaction,
                    repository_id,
                    "discussion",
                    id,
                    comment,
                    observation_id,
                )
                .await?;
                for reply in comment
                    .pointer("/replies/nodes")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    upsert_external_comment(
                        &transaction,
                        repository_id,
                        "comment",
                        comment_id,
                        reply,
                        observation_id,
                    )
                    .await?;
                }
            }
        }
        transaction.commit().await.map_err(OrkiaError::internal)
    }

    pub async fn sync_operation(&self, id: Uuid) -> Result<Value> {
        let row = self
            .db
            .query_one_raw(stmt(
                "SELECT jsonb_build_object('id', id, 'operation', operation, 'entity_type', entity_type, 'entity_id', entity_id, 'requested_revision', requested_revision, 'state', state) AS data FROM sync_operations WHERE id = $1",
                vec![id.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?
            .ok_or(OrkiaError::NotFound)?;
        get(&row, "data")
    }

    pub async fn connector_operation_context(&self, id: Uuid) -> Result<Value> {
        let operation = self.sync_operation(id).await?;
        let entity_type = operation["entity_type"]
            .as_str()
            .ok_or_else(|| OrkiaError::Internal("sync operation entity type missing".into()))?;
        let entity_id = operation["entity_id"]
            .as_str()
            .and_then(|value| Uuid::parse_str(value).ok())
            .ok_or_else(|| OrkiaError::Internal("sync operation entity id missing".into()))?;
        let sql = match entity_type {
            "issue" => {
                r#"SELECT jsonb_build_object('operation', $1::uuid, 'entity_type', 'issue', 'entity_id', i.id,
                'repository_id', i.repository_id, 'full_name', rc.full_name, 'author_user_id', i.author_user_id,
                'title', i.title, 'body', i.body, 'state', i.state, 'number', i.number) AS data
                FROM issues i JOIN repository_connections rc ON rc.repository_id = i.repository_id AND rc.provider = 'github'
                WHERE i.id = $2"#
            }
            "comment" => {
                r#"SELECT jsonb_build_object('operation', $1::uuid, 'entity_type', 'comment', 'entity_id', c.id,
                'repository_id', c.repository_id, 'full_name', rc.full_name, 'author_user_id', c.author_user_id,
                'body', c.body, 'subject_external_id', eb.external_id) AS data
                FROM comments c JOIN repository_connections rc ON rc.repository_id = c.repository_id AND rc.provider = 'github'
                JOIN external_bindings eb ON eb.entity_type = c.subject_type AND eb.entity_id = c.subject_id AND eb.provider = 'github'
                WHERE c.id = $2"#
            }
            _ => {
                return Err(OrkiaError::Validation(format!(
                    "unsupported connector entity {entity_type}"
                )));
            }
        };
        let row = self
            .db
            .query_one_raw(stmt(sql, vec![id.into(), entity_id.into()]))
            .await
            .map_err(OrkiaError::internal)?
            .ok_or(OrkiaError::NotFound)?;
        get(&row, "data")
    }

    pub async fn gate_check_context(&self, gate_run_id: Uuid) -> Result<Value> {
        let row = self.db.query_one_raw(stmt(
            r#"SELECT jsonb_build_object('gate_run_id', gr.id, 'state', gr.state, 'gate_kind', gr.gate_kind,
               'current_count', gr.current_count, 'required_count', gr.required_count, 'head_sha', pr.head_sha,
               'full_name', rc.full_name, 'installation_id', rc.installation_external_id) AS data
               FROM gate_runs gr JOIN pull_requests pr ON gr.subject_type = 'pull_request' AND pr.id = gr.subject_id
               JOIN repository_connections rc ON rc.repository_id = gr.repository_id AND rc.provider = 'github' AND rc.status = 'active'
               WHERE gr.id = $1"#,
            vec![gate_run_id.into()],
        )).await.map_err(OrkiaError::internal)?.ok_or(OrkiaError::NotFound)?;
        get(&row, "data")
    }

    pub async fn persist_github_connector_result(
        &self,
        operation_id: Uuid,
        result: &Value,
    ) -> Result<()> {
        let operation = self.sync_operation(operation_id).await?;
        let entity_type = operation["entity_type"]
            .as_str()
            .ok_or_else(|| OrkiaError::Internal("entity type missing".into()))?;
        let entity_id = operation["entity_id"]
            .as_str()
            .and_then(|value| Uuid::parse_str(value).ok())
            .ok_or_else(|| OrkiaError::Internal("entity id missing".into()))?;
        let external_id = result
            .get("id")
            .and_then(Value::as_i64)
            .map(|id| id.to_string())
            .ok_or_else(|| OrkiaError::Validation("GitHub response id missing".into()))?;
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        let observation_id = Uuid::new_v4();
        transaction.execute_raw(stmt(
            "INSERT INTO external_observations (id, provider, kind, request_id, external_id, checksum, payload) VALUES ($1, 'github', 'api_response', $2, $3, $4, $5)",
            vec![observation_id.into(), operation_id.to_string().into(), external_id.clone().into(), sha256_hex(result.to_string()).into(), result.clone().into()]
        )).await.map_err(OrkiaError::internal)?;
        upsert_binding(
            &transaction,
            entity_type,
            entity_id,
            &external_id,
            result.get("html_url").and_then(Value::as_str),
            observation_id,
        )
        .await?;
        match entity_type {
            "issue" => {
                transaction.execute_raw(stmt("UPDATE issues SET number = $2, sync_state = 'synced', data = data || $3, updated_at = now() WHERE id = $1", vec![entity_id.into(), result.get("number").and_then(Value::as_i64).into(), result.clone().into()])).await.map_err(OrkiaError::internal)?;
            }
            "comment" => {
                transaction.execute_raw(stmt("UPDATE comments SET sync_state = 'synced', data = data || $2, updated_at = now() WHERE id = $1", vec![entity_id.into(), result.clone().into()])).await.map_err(OrkiaError::internal)?;
            }
            _ => {}
        }
        transaction.execute_raw(stmt("UPDATE sync_operations SET state = 'synced', external_result = $2, attempts = attempts + 1, updated_at = now() WHERE id = $1", vec![operation_id.into(), result.clone().into()])).await.map_err(OrkiaError::internal)?;
        transaction.execute_raw(stmt("INSERT INTO outbox_messages (id, subject, aggregate_type, aggregate_id, payload) VALUES ($1, 'orkia.projection.sync.updated', $2, $3, $4)", vec![Uuid::new_v4().into(), entity_type.to_owned().into(), entity_id.into(), json!({"entity_type": entity_type, "entity_id": entity_id, "sync_state": "synced"}).into()])).await.map_err(OrkiaError::internal)?;
        transaction.commit().await.map_err(OrkiaError::internal)?;
        Ok(())
    }

    pub async fn mark_sync_result(
        &self,
        operation_id: Uuid,
        state: &str,
        result: Option<Value>,
        error: Option<&str>,
    ) -> Result<()> {
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        transaction.execute_raw(stmt(
                "UPDATE sync_operations SET state = $2, external_result = $3, last_error = $4, attempts = attempts + 1, updated_at = now() WHERE id = $1",
                vec![operation_id.into(), state.into(), result.into(), error.map(str::to_owned).into()],
            )).await.map_err(OrkiaError::internal)?;
        transaction.execute_raw(stmt("UPDATE issues SET sync_state = $2, updated_at = now() WHERE id = (SELECT entity_id FROM sync_operations WHERE id = $1 AND entity_type = 'issue')", vec![operation_id.into(), state.into()])).await.map_err(OrkiaError::internal)?;
        transaction.execute_raw(stmt("UPDATE comments SET sync_state = $2, updated_at = now() WHERE id = (SELECT entity_id FROM sync_operations WHERE id = $1 AND entity_type = 'comment')", vec![operation_id.into(), state.into()])).await.map_err(OrkiaError::internal)?;
        transaction.commit().await.map_err(OrkiaError::internal)?;
        Ok(())
    }

    pub async fn mark_repository_sync_failure(
        &self,
        repository_id: Uuid,
        error: &str,
    ) -> Result<()> {
        self.db.execute_raw(stmt("UPDATE repositories SET sync_state = 'failed', settings = jsonb_set(settings, '{last_sync_error}', to_jsonb($2::text), true), updated_at = now() WHERE id = $1", vec![repository_id.into(), error.to_owned().into()])).await.map_err(OrkiaError::internal)?;
        Ok(())
    }

    pub async fn mark_webhook_failed(&self, delivery_id: &str, error: &str) -> Result<()> {
        self.db.execute_raw(stmt("UPDATE webhook_deliveries SET processing_state = 'failed', error = $2, processed_at = now() WHERE provider = 'github' AND delivery_id = $1", vec![delivery_id.to_owned().into(), error.to_owned().into()])).await.map_err(OrkiaError::internal)?;
        Ok(())
    }

    async fn authorize_repository(&self, user_id: Uuid, repository_id: Uuid) -> Result<()> {
        let row = self
            .db
            .query_one_raw(stmt(
                "SELECT r.visibility, EXISTS (SELECT 1 FROM memberships m WHERE m.namespace_id = r.namespace_id AND m.user_id = $1) AS member FROM repositories r WHERE r.id = $2 AND r.tombstoned_at IS NULL",
                vec![user_id.into(), repository_id.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?
            .ok_or(OrkiaError::NotFound)?;
        let visibility: String = get(&row, "visibility")?;
        let member: bool = get(&row, "member")?;
        if visibility == "private" && !member {
            return Err(OrkiaError::Forbidden);
        }
        Ok(())
    }
}

#[async_trait]
impl OrkiaStore for PostgresStore {
    async fn health(&self) -> Result<()> {
        self.db
            .execute_raw(Statement::from_string(DbBackend::Postgres, "SELECT 1"))
            .await
            .map_err(OrkiaError::internal)?;
        Ok(())
    }

    async fn github_access_token(&self, user_id: Uuid) -> Result<String> {
        self.github_access_token_for_user(user_id).await
    }

    async fn profile(&self, viewer_id: Uuid) -> Result<Value> {
        let row = self
            .db
            .query_one_raw(stmt(PROFILE_JSON_SELECT, vec![viewer_id.into()]))
            .await
            .map_err(OrkiaError::internal)?
            .ok_or(OrkiaError::NotFound)?;
        get(&row, "data")
    }

    async fn update_profile(&self, viewer_id: Uuid, profile: &Value) -> Result<Value> {
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        let row = transaction
            .query_one_raw(stmt(
                "UPDATE users SET display_name = COALESCE($3, display_name), profile = profile || $2, revision = revision + 1, updated_at = now() WHERE id = $1 RETURNING revision, jsonb_build_object('display_name', display_name, 'profile', profile) AS snapshot",
                vec![
                    viewer_id.into(),
                    profile.clone().into(),
                    profile
                        .get("display_name")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .into(),
                ],
            ))
            .await
            .map_err(OrkiaError::internal)?
            .ok_or(OrkiaError::NotFound)?;
        let revision: i64 = get(&row, "revision")?;
        let snapshot: Value = get(&row, "snapshot")?;
        transaction.execute_raw(stmt("INSERT INTO entity_versions (id, entity_type, entity_id, revision, origin, actor_user_id, snapshot) VALUES ($1, 'user_profile', $2, $3, 'orkia', $2, $4)", vec![Uuid::new_v4().into(), viewer_id.into(), revision.into(), snapshot.clone().into()])).await.map_err(OrkiaError::internal)?;
        transaction.execute_raw(stmt("INSERT INTO audit_events (id, event_type, actor_user_id, entity_type, entity_id, payload) VALUES ($1, 'profile.updated', $2, 'user_profile', $2, $3)", vec![Uuid::new_v4().into(), viewer_id.into(), snapshot.clone().into()])).await.map_err(OrkiaError::internal)?;
        transaction.execute_raw(stmt("INSERT INTO outbox_messages (id, subject, aggregate_type, aggregate_id, payload) VALUES ($1, 'orkia.domain.profile.updated', 'user_profile', $2, $3)", vec![Uuid::new_v4().into(), viewer_id.into(), json!({"user_id": viewer_id, "revision": revision}).into()])).await.map_err(OrkiaError::internal)?;
        transaction.commit().await.map_err(OrkiaError::internal)?;
        self.profile(viewer_id).await
    }

    async fn persist_webhook(&self, webhook: WebhookEnvelope) -> Result<bool> {
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        let id = Uuid::new_v4();
        let inserted = transaction
            .query_one_raw(stmt(
                r#"INSERT INTO webhook_deliveries
                   (id, provider, delivery_id, event, action, signature, checksum, headers, payload)
                   VALUES ($1, 'github', $2, $3, $4, $5, $6, $7, $8)
                   ON CONFLICT (provider, delivery_id) DO NOTHING RETURNING id"#,
                vec![
                    id.into(),
                    webhook.delivery_id.clone().into(),
                    webhook.event.clone().into(),
                    webhook.action.clone().into(),
                    webhook.signature.into(),
                    webhook.checksum.into(),
                    webhook.headers.into(),
                    webhook.payload.clone().into(),
                ],
            ))
            .await
            .map_err(OrkiaError::internal)?
            .is_some();
        if inserted {
            transaction
                .execute_raw(stmt(
                    "INSERT INTO outbox_messages (id, subject, aggregate_type, aggregate_id, payload) VALUES ($1, 'orkia.github.webhook.received', 'webhook_delivery', $2, $3)",
                    vec![Uuid::new_v4().into(), id.into(), json!({"delivery_id": webhook.delivery_id, "event": webhook.event, "payload": webhook.payload}).into()],
                ))
                .await
                .map_err(OrkiaError::internal)?;
        }
        transaction.commit().await.map_err(OrkiaError::internal)?;
        Ok(inserted)
    }

    async fn persist_external_observation(
        &self,
        kind: &str,
        request_id: &str,
        payload: &Value,
    ) -> Result<()> {
        self.db.execute_raw(stmt(
            "INSERT INTO external_observations (id, provider, kind, request_id, external_id, checksum, payload) VALUES ($1, 'github', $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
            vec![Uuid::new_v4().into(), kind.to_owned().into(), request_id.to_owned().into(), external_payload_id(payload).into(), sha256_hex(payload.to_string()).into(), payload.clone().into()],
        )).await.map_err(OrkiaError::internal)?;
        Ok(())
    }

    async fn persist_external_response(
        &self,
        kind: &str,
        request_id: &str,
        headers: &Value,
        payload: &Value,
    ) -> Result<()> {
        self.db.execute_raw(stmt(
            "INSERT INTO external_observations (id, provider, kind, request_id, external_id, checksum, headers, payload) VALUES ($1, 'github', $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
            vec![Uuid::new_v4().into(), kind.to_owned().into(), request_id.to_owned().into(), external_payload_id(payload).into(), sha256_hex(payload.to_string()).into(), headers.clone().into(), payload.clone().into()],
        )).await.map_err(OrkiaError::internal)?;
        Ok(())
    }

    async fn import_github_repository(
        &self,
        viewer_id: Uuid,
        installation_id: i64,
        repository: &Value,
    ) -> Result<Repository> {
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        let envelope = json!({"repository": repository, "installation": {"id": installation_id}});
        let repository_id = upsert_repository(&transaction, repository, &envelope).await?;
        transaction.execute_raw(stmt(
            "INSERT INTO memberships (namespace_id, user_id, role, source) SELECT namespace_id, $2, 'owner', 'github_installation' FROM repositories WHERE id = $1 ON CONFLICT (namespace_id, user_id) DO NOTHING",
            vec![repository_id.into(), viewer_id.into()],
        )).await.map_err(OrkiaError::internal)?;
        transaction.execute_raw(stmt(
            "INSERT INTO entity_versions (id, entity_type, entity_id, revision, origin, actor_user_id, snapshot) SELECT $1, 'repository', id, revision, 'github', $3, settings FROM repositories WHERE id = $2 ON CONFLICT DO NOTHING",
            vec![Uuid::new_v4().into(), repository_id.into(), viewer_id.into()],
        )).await.map_err(OrkiaError::internal)?;
        transaction.execute_raw(stmt(
            "INSERT INTO outbox_messages (id, subject, aggregate_type, aggregate_id, payload) VALUES ($1, 'orkia.connector.github.sync_repository', 'repository', $2, $3) ON CONFLICT DO NOTHING",
            vec![Uuid::new_v4().into(), repository_id.into(), json!({"repository_id": repository_id, "requested_by": viewer_id, "scope": "full"}).into()],
        )).await.map_err(OrkiaError::internal)?;
        transaction.commit().await.map_err(OrkiaError::internal)?;
        self.repository(repository_id).await
    }

    async fn apply_github_webhook(&self, delivery_id: &str, payload: &Value) -> Result<()> {
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        let observation_id = Uuid::new_v4();
        let mut projected_repository_id = None;
        transaction
            .execute_raw(stmt(
                "INSERT INTO external_observations (id, provider, kind, request_id, external_id, checksum, payload) VALUES ($1, 'github', 'webhook', $2, $3, $4, $5) ON CONFLICT DO NOTHING",
                vec![observation_id.into(), delivery_id.to_owned().into(), external_payload_id(payload).into(), sha256_hex(payload.to_string()).into(), payload.clone().into()],
            ))
            .await
            .map_err(OrkiaError::internal)?;

        if let Some(installation) = payload.get("installation") {
            let installation_id = installation
                .get("id")
                .and_then(Value::as_i64)
                .ok_or_else(|| OrkiaError::Validation("installation id missing".into()))?
                .to_string();
            let action = payload
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("updated");
            transaction.execute_raw(stmt(
                r#"INSERT INTO github_installations (installation_external_id, account_external_id, account_login, target_type, permissions, events, status, installed_at, payload)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, now(), $8)
                   ON CONFLICT (installation_external_id) DO UPDATE SET account_external_id = EXCLUDED.account_external_id,
                   account_login = EXCLUDED.account_login, target_type = EXCLUDED.target_type, permissions = EXCLUDED.permissions,
                   events = EXCLUDED.events, status = EXCLUDED.status, payload = EXCLUDED.payload, updated_at = now(),
                   removed_at = CASE WHEN EXCLUDED.status = 'removed' THEN now() ELSE NULL END"#,
                vec![installation_id.clone().into(), installation.pointer("/account/id").and_then(Value::as_i64).map(|v| v.to_string()).into(), installation.pointer("/account/login").and_then(Value::as_str).map(str::to_owned).into(), installation.get("target_type").and_then(Value::as_str).map(str::to_owned).into(), installation.get("permissions").cloned().unwrap_or_else(|| json!({})).into(), installation.get("events").cloned().unwrap_or_else(|| json!([])).into(), (if action == "deleted" { "removed" } else { "active" }).into(), installation.clone().into()],
            )).await.map_err(OrkiaError::internal)?;
            if action == "deleted" {
                transaction.execute_raw(stmt("UPDATE repository_connections SET status = 'detached', updated_at = now() WHERE provider = 'github' AND installation_external_id = $1", vec![installation_id.into()])).await.map_err(OrkiaError::internal)?;
            }
        }

        if let Some(added) = payload.get("repositories_added").and_then(Value::as_array) {
            for repository in added {
                upsert_repository(&transaction, repository, payload).await?;
            }
        }
        if let Some(removed) = payload
            .get("repositories_removed")
            .and_then(Value::as_array)
        {
            for repository in removed {
                if let Some(external_id) = repository.get("id").and_then(Value::as_i64) {
                    transaction.execute_raw(stmt("UPDATE repository_connections SET status = 'detached', updated_at = now() WHERE provider = 'github' AND repository_external_id = $1", vec![external_id.to_string().into()])).await.map_err(OrkiaError::internal)?;
                }
            }
        }

        if let Some(repository) = payload.get("repository") {
            let repository_id = upsert_repository(&transaction, repository, payload).await?;
            projected_repository_id = Some(repository_id);
            if payload.get("action").and_then(Value::as_str) == Some("deleted") {
                transaction.execute_raw(stmt("UPDATE repositories SET tombstoned_at = now(), sync_state = 'detached', revision = revision + 1, updated_at = now() WHERE id = $1", vec![repository_id.into()])).await.map_err(OrkiaError::internal)?;
            }
            if let Some(issue) = payload.get("issue") {
                upsert_issue(&transaction, repository_id, issue, observation_id).await?;
            }
            if let Some(pull_request) = payload.get("pull_request") {
                upsert_pull_request(&transaction, repository_id, pull_request, observation_id)
                    .await?;
            }
            if let Some(release) = payload.get("release") {
                upsert_release(&transaction, repository_id, release, observation_id).await?;
            }
            project_event(&transaction, repository_id, payload).await?;
        }
        transaction
            .execute_raw(stmt(
                "UPDATE webhook_deliveries SET processing_state = 'processed', processed_at = now(), error = NULL WHERE provider = 'github' AND delivery_id = $1",
                vec![delivery_id.to_owned().into()],
            ))
            .await
            .map_err(OrkiaError::internal)?;
        transaction.commit().await.map_err(OrkiaError::internal)?;
        if let Some(repository_id) = projected_repository_id {
            crate::change_sets::recompute_for_repository(&self.db, repository_id).await?;
        }
        Ok(())
    }

    async fn begin_oauth(&self, state_hash: &str, return_to: &str) -> Result<()> {
        self.db
            .execute_raw(stmt(
                "INSERT INTO oauth_states (state_hash, return_to, expires_at) VALUES ($1, $2, now() + interval '10 minutes')",
                vec![state_hash.to_owned().into(), return_to.to_owned().into()],
            ))
            .await
            .map_err(OrkiaError::internal)?;
        Ok(())
    }

    async fn consume_oauth_state(&self, state_hash: &str) -> Result<String> {
        let row = self
            .db
            .query_one_raw(stmt(
                "UPDATE oauth_states SET consumed_at = now() WHERE state_hash = $1 AND consumed_at IS NULL AND expires_at > now() RETURNING return_to",
                vec![state_hash.to_owned().into()],
            ))
            .await
            .map_err(OrkiaError::internal)?
            .ok_or_else(|| OrkiaError::Validation("invalid or expired OAuth state".into()))?;
        get(&row, "return_to")
    }

    async fn grant_session(&self, identity: OAuthIdentity) -> Result<SessionGrant> {
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        let user_id: Uuid = transaction
            .query_one_raw(stmt(
                r#"INSERT INTO users (id, login, display_name, avatar_url, profile)
                   VALUES ($1, $2, $3, $4, $5)
                   ON CONFLICT (login) DO UPDATE SET display_name = EXCLUDED.display_name, avatar_url = EXCLUDED.avatar_url,
                   profile = users.profile || EXCLUDED.profile, updated_at = now()
                   RETURNING id"#,
                vec![Uuid::new_v4().into(), identity.login.clone().into(), identity.display_name.clone().into(), identity.avatar_url.clone().into(), identity.profile.clone().into()],
            ))
            .await
            .map_err(OrkiaError::internal)?
            .and_then(|row| row.try_get("", "id").ok())
            .ok_or_else(|| OrkiaError::Internal("failed to upsert user".into()))?;
        transaction
            .execute_raw(stmt(
                r#"INSERT INTO external_identities (id, user_id, provider, external_id, login, profile)
                   VALUES ($1, $2, 'github', $3, $4, $5)
                   ON CONFLICT (provider, external_id) DO UPDATE SET user_id = EXCLUDED.user_id, login = EXCLUDED.login, profile = EXCLUDED.profile, updated_at = now()"#,
                vec![Uuid::new_v4().into(), user_id.into(), identity.github_id.to_string().into(), identity.login.clone().into(), identity.profile.clone().into()],
            ))
            .await
            .map_err(OrkiaError::internal)?;
        let (access_ciphertext, access_nonce) = self
            .cipher
            .encrypt(&identity.access_token)
            .map_err(OrkiaError::internal)?;
        let (refresh_ciphertext, refresh_nonce) = match identity.refresh_token.as_deref() {
            Some(token) => {
                let (ciphertext, nonce) =
                    self.cipher.encrypt(token).map_err(OrkiaError::internal)?;
                (Some(ciphertext), Some(nonce))
            }
            None => (None, None),
        };
        transaction
            .execute_raw(stmt(
                r#"INSERT INTO github_credentials
                   (user_id, access_ciphertext, access_nonce, refresh_ciphertext, refresh_nonce, expires_at, refresh_expires_at)
                   VALUES ($1, $2, $3, $4, $5, $6, $7)
                   ON CONFLICT (user_id) DO UPDATE SET access_ciphertext = EXCLUDED.access_ciphertext, access_nonce = EXCLUDED.access_nonce,
                   refresh_ciphertext = EXCLUDED.refresh_ciphertext, refresh_nonce = EXCLUDED.refresh_nonce, expires_at = EXCLUDED.expires_at,
                   refresh_expires_at = EXCLUDED.refresh_expires_at, revoked_at = NULL, updated_at = now()"#,
                vec![user_id.into(), access_ciphertext.into(), access_nonce.into(), refresh_ciphertext.into(), refresh_nonce.into(), identity.expires_at.into(), identity.refresh_expires_at.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?;
        let raw_session_token = crate::crypto::random_token();
        let expires_at = Utc::now() + Duration::days(30);
        transaction
            .execute_raw(stmt(
                "INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES ($1, $2, $3, $4)",
                vec![Uuid::new_v4().into(), user_id.into(), sha256_hex(&raw_session_token).into(), expires_at.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?;
        transaction.commit().await.map_err(OrkiaError::internal)?;
        Ok(SessionGrant {
            user: Viewer {
                id: user_id,
                login: identity.login,
                display_name: identity.display_name,
                avatar_url: identity.avatar_url,
            },
            raw_session_token,
            expires_at,
        })
    }

    async fn viewer_for_session(&self, session_hash: &str) -> Result<Option<Viewer>> {
        let row = self
            .db
            .query_one_raw(stmt(
                "SELECT u.id, u.login, u.display_name, u.avatar_url FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > now()",
                vec![session_hash.to_owned().into()],
            ))
            .await
            .map_err(OrkiaError::internal)?;
        row.map(|row| {
            Ok(Viewer {
                id: get(&row, "id")?,
                login: get(&row, "login")?,
                display_name: get(&row, "display_name")?,
                avatar_url: get(&row, "avatar_url")?,
            })
        })
        .transpose()
    }

    async fn revoke_session(&self, session_hash: &str) -> Result<()> {
        self.db
            .execute_raw(stmt(
                "UPDATE sessions SET revoked_at = now() WHERE token_hash = $1",
                vec![session_hash.to_owned().into()],
            ))
            .await
            .map_err(OrkiaError::internal)?;
        Ok(())
    }

    async fn list_repositories(&self, viewer_id: Uuid) -> Result<Vec<Repository>> {
        let rows = self
            .db
            .query_all_raw(stmt(REPOSITORY_JSON_SELECT, vec![viewer_id.into()]))
            .await
            .map_err(OrkiaError::internal)?;
        rows.into_iter().map(json_row).collect()
    }

    async fn repository(&self, id: Uuid) -> Result<Repository> {
        let row = self
            .db
            .query_one_raw(stmt(REPOSITORY_JSON_BY_ID, vec![id.into()]))
            .await
            .map_err(OrkiaError::internal)?
            .ok_or(OrkiaError::NotFound)?;
        json_row(row)
    }

    async fn public_repository(&self, namespace: &str, slug: &str) -> Result<Repository> {
        let row = self.db.query_one_raw(stmt(
            format!("{REPOSITORY_JSON_BASE} WHERE n.slug = $1 AND r.slug = $2 AND r.visibility = 'public' AND r.tombstoned_at IS NULL"),
            vec![namespace.to_owned().into(), slug.to_owned().into()],
        )).await.map_err(OrkiaError::internal)?.ok_or(OrkiaError::NotFound)?;
        json_row(row)
    }

    async fn repository_operations(&self, viewer_id: Uuid, id: Uuid) -> Result<Value> {
        self.authorize_repository(viewer_id, id).await?;
        let row = self.db.query_one_raw(stmt(
            r#"SELECT jsonb_build_object(
              'repository_id', $1::uuid,
              'open_conflicts', (SELECT count(*) FROM sync_conflicts sc JOIN issues i ON i.id = sc.entity_id WHERE i.repository_id = $1 AND sc.state = 'open'),
              'pending_sync', (SELECT count(*) FROM sync_operations so WHERE so.entity_id IN (SELECT id FROM issues WHERE repository_id = $1 UNION SELECT id FROM comments WHERE repository_id = $1) AND so.state IN ('pending','retrying')),
              'failed_sync', (SELECT count(*) FROM sync_operations so WHERE so.entity_id IN (SELECT id FROM issues WHERE repository_id = $1 UNION SELECT id FROM comments WHERE repository_id = $1) AND so.state = 'failed'),
              'open_pull_requests', (SELECT count(*) FROM pull_requests WHERE repository_id = $1 AND state = 'open' AND tombstoned_at IS NULL),
              'pending_reviews', (SELECT count(*) FROM reviews rv JOIN pull_requests pr ON pr.id = rv.pull_request_id WHERE pr.repository_id = $1 AND rv.state IN ('PENDING','CHANGES_REQUESTED')),
              'pending_gates', (SELECT count(*) FROM gate_runs WHERE repository_id = $1 AND state = 'pending'),
              'active_policy', (SELECT jsonb_build_object('version', version, 'definition', definition) FROM gate_policies WHERE repository_id = $1 AND state = 'active'),
              'recent_failures', (SELECT COALESCE(jsonb_agg(jsonb_build_object('id', id, 'operation', operation, 'entity_type', entity_type, 'last_error', last_error, 'updated_at', updated_at) ORDER BY updated_at DESC), '[]'::jsonb) FROM (SELECT * FROM sync_operations WHERE state = 'failed' AND entity_id IN (SELECT id FROM issues WHERE repository_id = $1 UNION SELECT id FROM comments WHERE repository_id = $1) ORDER BY updated_at DESC LIMIT 20) failures)
            ) AS data"#,
            vec![id.into()],
        )).await.map_err(OrkiaError::internal)?.ok_or(OrkiaError::NotFound)?;
        get(&row, "data")
    }

    async fn pull_request_shape(&self, viewer_id: Uuid, pull_request_id: Uuid) -> Result<Value> {
        let row = self
            .db
            .query_one_raw(stmt(
                "SELECT repository_id FROM pull_requests WHERE id = $1 AND tombstoned_at IS NULL",
                vec![pull_request_id.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?
            .ok_or(OrkiaError::NotFound)?;
        self.authorize_repository(viewer_id, get(&row, "repository_id")?)
            .await?;
        crate::pr_shape::latest(&self.db, pull_request_id).await
    }

    async fn repository_change_sets(&self, viewer_id: Uuid, repository_id: Uuid) -> Result<Value> {
        self.authorize_repository(viewer_id, repository_id).await?;
        crate::change_sets::for_repository(&self.db, viewer_id, repository_id).await
    }

    async fn submit_changeset(
        &self,
        viewer_id: Option<Uuid>,
        submission: ChangeSetSubmission,
    ) -> Result<Value> {
        let (payload, payload_sha256) = verify_changeset_submission(&submission)?;
        let changeset_id = payload_uuid(&payload, "changeset_id")?;
        let revision = payload
            .get("revision")
            .and_then(Value::as_u64)
            .ok_or_else(|| OrkiaError::Validation("ChangeSet revision is required".into()))?
            as i32;
        let coordinator_repository_id = payload_uuid(&payload, "coordinator_repository_id")?;
        let stack_repositories = payload
            .get("stacks")
            .and_then(Value::as_array)
            .ok_or_else(|| OrkiaError::Validation("ChangeSet stacks are required".into()))?
            .iter()
            .map(|stack| {
                stack
                    .get("repository_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| OrkiaError::Validation("each stack needs repository_id".into()))?
                    .parse::<Uuid>()
                    .map_err(|_| OrkiaError::Validation("invalid stack repository_id".into()))
            })
            .collect::<Result<Vec<_>>>()?;
        if stack_repositories.is_empty() {
            return Err(OrkiaError::Validation(
                "a ChangeSet must contain at least one stack".into(),
            ));
        }
        let mut repositories = stack_repositories;
        repositories.push(coordinator_repository_id);
        repositories.sort_unstable();
        repositories.dedup();
        for repository_id in repositories {
            let exists = self
                .db
                .query_one_raw(stmt(
                    "SELECT id FROM repositories WHERE id = $1",
                    vec![repository_id.into()],
                ))
                .await
                .map_err(OrkiaError::internal)?
                .is_some();
            if !exists {
                return Err(OrkiaError::NotFound);
            }
            if let Some(viewer_id) = viewer_id {
                self.authorize_repository(viewer_id, repository_id).await?;
            }
        }
        let existing = self
            .db
            .query_one_raw(stmt(
                "SELECT payload, payload_sha256, status, revision FROM canonical_changesets WHERE changeset_id = $1 AND revision = $2",
                vec![changeset_id.into(), revision.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?;
        if let Some(row) = existing {
            let stored_sha: String = get(&row, "payload_sha256")?;
            if stored_sha != payload_sha256 {
                return Err(OrkiaError::Conflict);
            }
            return Ok(json!({
                "changeset_id": changeset_id,
                "revision": revision,
                "status": get::<String>(&row, "status")?,
                "idempotent": true,
                "payload": get::<Value>(&row, "payload")?,
            }));
        }
        let status = payload
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("proposed");
        self.db
            .execute_raw(stmt(
                "INSERT INTO canonical_changesets (changeset_id, revision, submission_id, coordinator_repository_id, signer_id, signer_public_key, payload_base64, payload_sha256, signature, payload, status, submitted_by) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
                vec![
                    changeset_id.into(),
                    revision.into(),
                    submission.submission_id.into(),
                    coordinator_repository_id.into(),
                    submission.signer.id.into(),
                    submission.signer.public_key.into(),
                    submission.payload_base64.into(),
                    payload_sha256.into(),
                    submission.signature.into(),
                    payload.clone().into(),
                    status.into(),
                    viewer_id.into(),
                ],
            ))
            .await
            .map_err(OrkiaError::internal)?;
        Ok(json!({
            "changeset_id": changeset_id,
            "revision": revision,
            "status": status,
            "idempotent": false,
            "payload": payload,
        }))
    }

    async fn canonical_changeset(
        &self,
        viewer_id: Option<Uuid>,
        changeset_id: Uuid,
    ) -> Result<Value> {
        let row = self
            .db
            .query_one_raw(stmt(
                "SELECT payload, revision, status, coordinator_repository_id, submitted_at FROM canonical_changesets WHERE changeset_id = $1 ORDER BY revision DESC LIMIT 1",
                vec![changeset_id.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?
            .ok_or(OrkiaError::NotFound)?;
        let coordinator: Uuid = get(&row, "coordinator_repository_id")?;
        if let Some(viewer_id) = viewer_id {
            self.authorize_repository(viewer_id, coordinator).await?;
        }
        Ok(json!({
            "changeset_id": changeset_id,
            "revision": get::<i32>(&row, "revision")?,
            "status": get::<String>(&row, "status")?,
            "coordinator_repository_id": coordinator,
            "submitted_at": get::<chrono::DateTime<Utc>>(&row, "submitted_at")?,
            "payload": get::<Value>(&row, "payload")?,
        }))
    }

    async fn repository_canonical_changesets(
        &self,
        viewer_id: Option<Uuid>,
        repository_id: Uuid,
    ) -> Result<Value> {
        if let Some(viewer_id) = viewer_id {
            self.authorize_repository(viewer_id, repository_id).await?;
        }
        let rows = self
            .db
            .query_all_raw(stmt(
                "SELECT DISTINCT ON (changeset_id) changeset_id, revision, status, coordinator_repository_id, submitted_at, payload FROM canonical_changesets WHERE coordinator_repository_id = $1 ORDER BY changeset_id, revision DESC",
                vec![repository_id.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?;
        let mut values = rows
            .into_iter()
            .map(|row| {
                Ok(json!({
                    "changeset_id": get::<Uuid>(&row, "changeset_id")?,
                    "revision": get::<i32>(&row, "revision")?,
                    "status": get::<String>(&row, "status")?,
                    "coordinator_repository_id": get::<Uuid>(&row, "coordinator_repository_id")?,
                    "submitted_at": get::<chrono::DateTime<Utc>>(&row, "submitted_at")?,
                    "payload": get::<Value>(&row, "payload")?,
                }))
            })
            .collect::<Result<Vec<_>>>()?;
        values.sort_by(|a, b| {
            b.get("submitted_at")
                .and_then(Value::as_str)
                .cmp(&a.get("submitted_at").and_then(Value::as_str))
        });
        Ok(Value::Array(values))
    }

    async fn repository_analysis(&self, viewer_id: Uuid, repository_id: Uuid) -> Result<Value> {
        self.authorize_repository(viewer_id, repository_id).await?;
        let row = self.db.query_one_raw(stmt(
            r#"SELECT jsonb_build_object('id', id, 'revision', revision, 'scanner_contract', scanner_contract,
                'graph_sha256', graph_sha256, 'status', status, 'limits', limits, 'coverage', coverage,
                'skipped', skipped, 'unresolved', unresolved, 'error', error, 'started_at', started_at,
                'finished_at', finished_at, 'node_count', (SELECT count(*) FROM analysis_graph_nodes WHERE analysis_run_id = analysis_runs.id),
                'edge_count', (SELECT count(*) FROM analysis_graph_edges WHERE analysis_run_id = analysis_runs.id)) AS data
             FROM analysis_runs WHERE repository_id = $1 ORDER BY finished_at DESC NULLS LAST, started_at DESC LIMIT 1"#,
            vec![repository_id.into()],
        )).await.map_err(OrkiaError::internal)?.ok_or(OrkiaError::NotFound)?;
        get(&row, "data")
    }

    async fn request_repository_sync(&self, viewer_id: Uuid, id: Uuid) -> Result<()> {
        self.authorize_repository(viewer_id, id).await?;
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        transaction
            .execute_raw(stmt(
                "UPDATE repositories SET sync_state = 'pending', updated_at = now() WHERE id = $1",
                vec![id.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?;
        transaction.execute_raw(stmt(
            "INSERT INTO outbox_messages (id, subject, aggregate_type, aggregate_id, payload) VALUES ($1, 'orkia.connector.github.sync_repository', 'repository', $2, $3) ON CONFLICT DO NOTHING",
            vec![Uuid::new_v4().into(), id.into(), json!({"repository_id": id, "requested_by": viewer_id, "scope": "full"}).into()],
        )).await.map_err(OrkiaError::internal)?;
        transaction.commit().await.map_err(OrkiaError::internal)?;
        Ok(())
    }

    async fn create_issue(
        &self,
        viewer_id: Uuid,
        repository_id: Uuid,
        idempotency_key: &str,
        input: CreateIssue,
    ) -> Result<Issue> {
        if input.title.trim().is_empty() {
            return Err(OrkiaError::Validation("issue title is required".into()));
        }
        self.authorize_repository(viewer_id, repository_id).await?;
        if let Some(existing) =
            idempotent_response(&self.db, viewer_id, "create_issue", idempotency_key).await?
        {
            return serde_json::from_value(existing).map_err(OrkiaError::internal);
        }
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        let issue_id = Uuid::new_v4();
        transaction
            .execute_raw(stmt(
                "INSERT INTO issues (id, repository_id, title, body, author_user_id, origin) VALUES ($1, $2, $3, $4, $5, 'orkia')",
                vec![issue_id.into(), repository_id.into(), input.title.clone().into(), input.body.clone().into(), viewer_id.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?;
        let snapshot = json!({"id": issue_id, "repository_id": repository_id, "title": input.title, "body": input.body, "state": "open", "revision": 1});
        append_mutation(
            &transaction,
            viewer_id,
            "issue",
            issue_id,
            "issue.created",
            &snapshot,
        )
        .await?;
        let operation_id = queue_connector_operation(
            &transaction,
            "create_issue",
            "issue",
            issue_id,
            1,
            &snapshot,
        )
        .await?;
        transaction.commit().await.map_err(OrkiaError::internal)?;
        let issue = load_issue(&self.db, issue_id).await?;
        save_idempotent_response(
            &self.db,
            viewer_id,
            "create_issue",
            idempotency_key,
            issue_id,
            &serde_json::to_value(&issue).map_err(OrkiaError::internal)?,
        )
        .await?;
        tracing::debug!(%operation_id, %issue_id, "queued GitHub issue replication");
        Ok(issue)
    }

    async fn create_comment(
        &self,
        viewer_id: Uuid,
        issue_id: Uuid,
        idempotency_key: &str,
        input: CreateComment,
    ) -> Result<Comment> {
        if input.body.trim().is_empty() {
            return Err(OrkiaError::Validation("comment body is required".into()));
        }
        let issue = load_issue(&self.db, issue_id).await?;
        self.authorize_repository(viewer_id, issue.repository_id)
            .await?;
        if let Some(existing) =
            idempotent_response(&self.db, viewer_id, "create_comment", idempotency_key).await?
        {
            return serde_json::from_value(existing).map_err(OrkiaError::internal);
        }
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        let comment_id = Uuid::new_v4();
        transaction
            .execute_raw(stmt(
                "INSERT INTO comments (id, repository_id, subject_type, subject_id, body, author_user_id, origin) VALUES ($1, $2, 'issue', $3, $4, $5, 'orkia')",
                vec![comment_id.into(), issue.repository_id.into(), issue_id.into(), input.body.clone().into(), viewer_id.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?;
        let snapshot = json!({"id": comment_id, "subject_type": "issue", "subject_id": issue_id, "body": input.body, "revision": 1});
        append_mutation(
            &transaction,
            viewer_id,
            "comment",
            comment_id,
            "comment.created",
            &snapshot,
        )
        .await?;
        queue_connector_operation(
            &transaction,
            "create_comment",
            "comment",
            comment_id,
            1,
            &snapshot,
        )
        .await?;
        transaction.commit().await.map_err(OrkiaError::internal)?;
        let comment = load_comment(&self.db, comment_id).await?;
        save_idempotent_response(
            &self.db,
            viewer_id,
            "create_comment",
            idempotency_key,
            comment_id,
            &serde_json::to_value(&comment).map_err(OrkiaError::internal)?,
        )
        .await?;
        Ok(comment)
    }

    async fn list_inbox(&self, viewer_id: Uuid, state: Option<&str>) -> Result<Vec<InboxItem>> {
        let rows = self
            .db
            .query_all_raw(stmt(
                INBOX_JSON_SELECT,
                vec![viewer_id.into(), state.map(str::to_owned).into()],
            ))
            .await
            .map_err(OrkiaError::internal)?;
        rows.into_iter().map(json_row).collect()
    }

    async fn update_inbox(
        &self,
        viewer_id: Uuid,
        item_id: Uuid,
        input: UpdateInboxItem,
    ) -> Result<InboxItem> {
        if !matches!(
            input.state.as_str(),
            "unread" | "read" | "done" | "snoozed" | "muted"
        ) {
            return Err(OrkiaError::Validation("invalid inbox state".into()));
        }
        self.db
            .execute_raw(stmt(
                "UPDATE inbox_items SET state = $3, updated_at = now() WHERE id = $1 AND user_id = $2",
                vec![item_id.into(), viewer_id.into(), input.state.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?;
        let row = self
            .db
            .query_one_raw(stmt(
                format!("{} AND ii.id = $3", INBOX_JSON_BASE),
                vec![
                    viewer_id.into(),
                    Option::<String>::None.into(),
                    item_id.into(),
                ],
            ))
            .await
            .map_err(OrkiaError::internal)?
            .ok_or(OrkiaError::NotFound)?;
        json_row(row)
    }

    async fn list_feed(&self, _viewer_id: Uuid) -> Result<Vec<FeedEntry>> {
        let rows = self
            .db
            .query_all_raw(Statement::from_string(
                DbBackend::Postgres,
                FEED_JSON_SELECT,
            ))
            .await
            .map_err(OrkiaError::internal)?;
        rows.into_iter().map(json_row).collect()
    }

    async fn list_conflicts(
        &self,
        viewer_id: Uuid,
        repository_id: Uuid,
    ) -> Result<Vec<SyncConflict>> {
        self.authorize_repository(viewer_id, repository_id).await?;
        let rows = self.db.query_all_raw(stmt(
            format!("{CONFLICT_JSON_BASE} WHERE i.repository_id = $1 AND sc.state = 'open' ORDER BY sc.created_at DESC"),
            vec![repository_id.into()],
        )).await.map_err(OrkiaError::internal)?;
        rows.into_iter().map(json_row).collect()
    }

    async fn resolve_conflict(
        &self,
        viewer_id: Uuid,
        conflict_id: Uuid,
        input: ResolveConflict,
    ) -> Result<SyncConflict> {
        if !matches!(input.choice.as_str(), "orkia" | "github") {
            return Err(OrkiaError::Validation(
                "choice must be orkia or github".into(),
            ));
        }
        let row = self.db.query_one_raw(stmt(
            "SELECT sc.entity_type, sc.entity_id, sc.orkia_snapshot, sc.external_snapshot, i.repository_id FROM sync_conflicts sc JOIN issues i ON sc.entity_type = 'issue' AND i.id = sc.entity_id WHERE sc.id = $1 AND sc.state = 'open'",
            vec![conflict_id.into()],
        )).await.map_err(OrkiaError::internal)?.ok_or(OrkiaError::NotFound)?;
        let repository_id: Uuid = get(&row, "repository_id")?;
        self.authorize_repository(viewer_id, repository_id).await?;
        let entity_id: Uuid = get(&row, "entity_id")?;
        let selected: Value = if input.choice == "orkia" {
            get(&row, "orkia_snapshot")?
        } else {
            get(&row, "external_snapshot")?
        };
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        let updated = transaction.query_one_raw(stmt(
            "UPDATE issues SET title = $2, body = $3, state = $4, revision = revision + 1, sync_state = $5, data = data || $6, updated_at = now() WHERE id = $1 RETURNING revision",
            vec![entity_id.into(), selected.get("title").and_then(Value::as_str).unwrap_or("").to_owned().into(), selected.get("body").and_then(Value::as_str).unwrap_or("").to_owned().into(), selected.get("state").and_then(Value::as_str).unwrap_or("open").to_owned().into(), (if input.choice == "orkia" { "pending" } else { "synced" }).into(), selected.clone().into()],
        )).await.map_err(OrkiaError::internal)?.ok_or(OrkiaError::NotFound)?;
        let revision: i64 = get(&updated, "revision")?;
        transaction.execute_raw(stmt("INSERT INTO entity_versions (id, entity_type, entity_id, revision, origin, actor_user_id, snapshot) VALUES ($1, 'issue', $2, $3, 'orkia', $4, $5)", vec![Uuid::new_v4().into(), entity_id.into(), revision.into(), viewer_id.into(), selected.clone().into()])).await.map_err(OrkiaError::internal)?;
        transaction.execute_raw(stmt("UPDATE sync_conflicts SET state = 'resolved', resolved_by = $2, resolution = $3, resolved_at = now() WHERE id = $1", vec![conflict_id.into(), viewer_id.into(), json!({"choice": input.choice, "revision": revision}).into()])).await.map_err(OrkiaError::internal)?;
        transaction.execute_raw(stmt("UPDATE inbox_items SET state = 'done', updated_at = now() WHERE thread_id IN (SELECT id FROM inbox_threads WHERE payload->>'conflict_id' = $1)", vec![conflict_id.to_string().into()])).await.map_err(OrkiaError::internal)?;
        if input.choice == "orkia" {
            queue_connector_operation(
                &transaction,
                "update_issue",
                "issue",
                entity_id,
                revision,
                &selected,
            )
            .await?;
        }
        transaction.commit().await.map_err(OrkiaError::internal)?;
        load_conflict(&self.db, conflict_id).await
    }

    async fn create_vouch(
        &self,
        viewer_id: Uuid,
        gate_run_id: Uuid,
        input: CreateVouch,
    ) -> Result<GateRun> {
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        transaction
            .execute_raw(stmt(
                "INSERT INTO vouches (id, gate_run_id, user_id, note) VALUES ($1, $2, $3, $4) ON CONFLICT (gate_run_id, user_id) DO NOTHING",
                vec![Uuid::new_v4().into(), gate_run_id.into(), viewer_id.into(), input.note.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?;
        let row = transaction
            .query_one_raw(stmt(
                r#"UPDATE gate_runs SET current_count = (SELECT count(*) FROM vouches WHERE gate_run_id = $1 AND revoked_at IS NULL),
                   state = CASE WHEN (SELECT count(*) FROM vouches WHERE gate_run_id = $1 AND revoked_at IS NULL) >= required_count THEN 'passed' ELSE 'pending' END,
                   revision = revision + 1, updated_at = now() WHERE id = $1 RETURNING repository_id"#,
                vec![gate_run_id.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?
            .ok_or(OrkiaError::NotFound)?;
        let repository_id: Uuid = get(&row, "repository_id")?;
        transaction
            .execute_raw(stmt(
                "INSERT INTO outbox_messages (id, subject, aggregate_type, aggregate_id, payload) VALUES ($1, 'orkia.connector.github.update_gate_check', 'gate_run', $2, $3)",
                vec![Uuid::new_v4().into(), gate_run_id.into(), json!({"gate_run_id": gate_run_id, "repository_id": repository_id}).into()],
            ))
            .await
            .map_err(OrkiaError::internal)?;
        transaction.commit().await.map_err(OrkiaError::internal)?;
        load_gate_run(&self.db, gate_run_id).await
    }

    async fn create_gate_policy(
        &self,
        viewer_id: Uuid,
        repository_id: Uuid,
        input: CreateGatePolicy,
    ) -> Result<Value> {
        self.authorize_repository(viewer_id, repository_id).await?;
        if !input.definition.is_object() {
            return Err(OrkiaError::Validation(
                "gate policy definition must be an object".into(),
            ));
        }
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        transaction.execute_raw(stmt("UPDATE gate_policies SET state = 'superseded' WHERE repository_id = $1 AND state = 'active'", vec![repository_id.into()])).await.map_err(OrkiaError::internal)?;
        let row = transaction.query_one_raw(stmt(
            "INSERT INTO gate_policies (id, repository_id, version, definition, created_by) VALUES ($1, $2, COALESCE((SELECT max(version) + 1 FROM gate_policies WHERE repository_id = $2), 1), $3, $4) RETURNING jsonb_build_object('id', id, 'repository_id', repository_id, 'version', version, 'state', state, 'definition', definition, 'created_at', created_at) AS data",
            vec![Uuid::new_v4().into(), repository_id.into(), input.definition.clone().into(), viewer_id.into()],
        )).await.map_err(OrkiaError::internal)?.ok_or_else(|| OrkiaError::Internal("gate policy insert failed".into()))?;
        transaction.execute_raw(stmt("INSERT INTO audit_events (id, event_type, actor_user_id, entity_type, entity_id, payload) VALUES ($1, 'gate_policy.created', $2, 'repository', $3, $4)", vec![Uuid::new_v4().into(), viewer_id.into(), repository_id.into(), input.definition.into()])).await.map_err(OrkiaError::internal)?;
        transaction.commit().await.map_err(OrkiaError::internal)?;
        get(&row, "data")
    }

    async fn create_gate_run(
        &self,
        viewer_id: Uuid,
        repository_id: Uuid,
        input: CreateGateRun,
    ) -> Result<GateRun> {
        self.authorize_repository(viewer_id, repository_id).await?;
        if !matches!(input.gate_kind.as_str(), "manual_approval" | "vouch")
            || input.required_count < 1
        {
            return Err(OrkiaError::Validation(
                "unsupported gate kind or required count".into(),
            ));
        }
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        let policy = transaction
            .query_one_raw(stmt(
                "SELECT id FROM gate_policies WHERE repository_id = $1 AND state = 'active'",
                vec![repository_id.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?
            .ok_or_else(|| OrkiaError::Validation("no active gate policy".into()))?;
        let policy_id: Uuid = get(&policy, "id")?;
        let id = Uuid::new_v4();
        transaction.execute_raw(stmt("INSERT INTO gate_runs (id, policy_id, repository_id, subject_type, subject_id, gate_kind, required_count) VALUES ($1, $2, $3, $4, $5, $6, $7)", vec![id.into(), policy_id.into(), repository_id.into(), input.subject_type.into(), input.subject_id.into(), input.gate_kind.into(), input.required_count.into()])).await.map_err(OrkiaError::internal)?;
        queue_gate_check(&transaction, id, repository_id).await?;
        transaction.commit().await.map_err(OrkiaError::internal)?;
        load_gate_run(&self.db, id).await
    }

    async fn approve_gate(
        &self,
        viewer_id: Uuid,
        gate_run_id: Uuid,
        input: ApproveGate,
    ) -> Result<GateRun> {
        let transaction = self.db.begin().await.map_err(OrkiaError::internal)?;
        let row = transaction
            .query_one_raw(stmt(
                "SELECT repository_id, gate_kind FROM gate_runs WHERE id = $1",
                vec![gate_run_id.into()],
            ))
            .await
            .map_err(OrkiaError::internal)?
            .ok_or(OrkiaError::NotFound)?;
        let repository_id: Uuid = get(&row, "repository_id")?;
        let gate_kind: String = get(&row, "gate_kind")?;
        if gate_kind != "manual_approval" {
            return Err(OrkiaError::Validation("gate is not manual approval".into()));
        }
        self.authorize_repository(viewer_id, repository_id).await?;
        transaction.execute_raw(stmt("UPDATE gate_runs SET state = 'passed', current_count = required_count, evidence = evidence || $2, revision = revision + 1, updated_at = now() WHERE id = $1", vec![gate_run_id.into(), json!({"approved_by": viewer_id, "note": input.note, "approved_at": Utc::now()}).into()])).await.map_err(OrkiaError::internal)?;
        queue_gate_check(&transaction, gate_run_id, repository_id).await?;
        transaction.commit().await.map_err(OrkiaError::internal)?;
        load_gate_run(&self.db, gate_run_id).await
    }

    async fn claim_outbox(&self, limit: u64) -> Result<Vec<OutboxMessage>> {
        let rows = self
            .db
            .query_all_raw(stmt(
                r#"WITH claimed AS (
                     SELECT id FROM outbox_messages
                     WHERE (state = 'pending' OR (state = 'publishing' AND locked_at < now() - interval '2 minutes')) AND available_at <= now()
                     ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT $1
                   )
                   UPDATE outbox_messages o SET state = 'publishing', locked_at = now(), attempts = attempts + 1
                   FROM claimed WHERE o.id = claimed.id
                   RETURNING o.id, o.subject, o.aggregate_type, o.aggregate_id, o.payload, o.attempts"#,
                vec![(limit as i64).into()],
            ))
            .await
            .map_err(OrkiaError::internal)?;
        rows.into_iter()
            .map(|row| {
                Ok(OutboxMessage {
                    id: get(&row, "id")?,
                    subject: get(&row, "subject")?,
                    aggregate_type: get(&row, "aggregate_type")?,
                    aggregate_id: get(&row, "aggregate_id")?,
                    payload: get(&row, "payload")?,
                    attempts: get(&row, "attempts")?,
                })
            })
            .collect()
    }

    async fn mark_outbox_published(&self, id: Uuid) -> Result<()> {
        self.db.execute_raw(stmt("UPDATE outbox_messages SET state = 'published', published_at = now(), locked_at = NULL WHERE id = $1", vec![id.into()])).await.map_err(OrkiaError::internal)?;
        Ok(())
    }

    async fn mark_outbox_failed(&self, id: Uuid, error: &str) -> Result<()> {
        self.db
            .execute_raw(stmt(
                "UPDATE outbox_messages SET state = CASE WHEN attempts >= 12 THEN 'dead' ELSE 'pending' END, available_at = now() + make_interval(secs => LEAST(3600, power(2, LEAST(attempts, 10))::int)), locked_at = NULL, last_error = $2 WHERE id = $1",
                vec![id.into(), error.to_owned().into()],
            ))
            .await
            .map_err(OrkiaError::internal)?;
        Ok(())
    }

    async fn has_consumer_receipt(&self, consumer: &str, message_id: &str) -> Result<bool> {
        Ok(self.db.query_one_raw(stmt(
            "SELECT 1 AS present FROM consumer_receipts WHERE consumer = $1 AND message_id = $2",
            vec![consumer.to_owned().into(), message_id.to_owned().into()],
        )).await.map_err(OrkiaError::internal)?.is_some())
    }

    async fn record_consumer_receipt(&self, consumer: &str, message_id: &str) -> Result<bool> {
        Ok(self
            .db
            .execute_raw(stmt(
                "INSERT INTO consumer_receipts (consumer, message_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                vec![consumer.to_owned().into(), message_id.to_owned().into()],
            ))
            .await
            .map_err(OrkiaError::internal)?
            .rows_affected()
            == 1)
    }
}

fn stmt(sql: impl Into<String>, values: Vec<DbValue>) -> Statement {
    Statement::from_sql_and_values(DbBackend::Postgres, sql, values)
}

fn get<T: sea_orm::TryGetable>(row: &QueryResult, column: &str) -> Result<T> {
    row.try_get("", column).map_err(OrkiaError::internal)
}

fn json_row<T: serde::de::DeserializeOwned>(row: QueryResult) -> Result<T> {
    serde_json::from_value(get(&row, "data")?).map_err(OrkiaError::internal)
}

fn external_payload_id(payload: &Value) -> Option<String> {
    [
        "repository",
        "issue",
        "pull_request",
        "discussion",
        "release",
        "check_run",
    ]
    .into_iter()
    .find_map(|key| {
        payload
            .get(key)?
            .get("id")?
            .as_i64()
            .map(|id| id.to_string())
    })
}

async fn upsert_repository<C: ConnectionTrait>(
    connection: &C,
    repository: &Value,
    payload: &Value,
) -> Result<Uuid> {
    let owner = repository
        .get("owner")
        .and_then(|v| v.get("login"))
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let name = repository
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let external_id = repository
        .get("id")
        .and_then(Value::as_i64)
        .ok_or_else(|| OrkiaError::Validation("repository id missing".into()))?
        .to_string();
    let namespace_id: Uuid = connection
        .query_one_raw(stmt(
            "INSERT INTO namespaces (id, slug, display_name, kind) VALUES ($1, $2, $2, 'organization') ON CONFLICT (slug) DO UPDATE SET updated_at = now(), revision = namespaces.revision + 1 RETURNING id",
            vec![Uuid::new_v4().into(), owner.to_owned().into()],
        ))
        .await.map_err(OrkiaError::internal)?.and_then(|row| row.try_get("", "id").ok()).ok_or_else(|| OrkiaError::Internal("namespace upsert failed".into()))?;
    let existing = connection.query_one_raw(stmt("SELECT entity_id FROM external_bindings WHERE provider = 'github' AND entity_type = 'repository' AND external_id = $1", vec![external_id.clone().into()])).await.map_err(OrkiaError::internal)?;
    let repository_id = existing
        .and_then(|row| row.try_get("", "entity_id").ok())
        .unwrap_or_else(Uuid::new_v4);
    let visibility = if repository
        .get("private")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        "private"
    } else {
        "public"
    };
    connection.execute_raw(stmt(
        r#"INSERT INTO repositories (id, namespace_id, slug, display_name, description, visibility, default_branch, counters, settings, sync_state, last_synced_at)
           VALUES ($1, $2, $3, $3, $4, $5, $6, $7, $8, 'synced', now())
           ON CONFLICT (id) DO UPDATE SET namespace_id = EXCLUDED.namespace_id, slug = EXCLUDED.slug, description = EXCLUDED.description,
           visibility = EXCLUDED.visibility, default_branch = EXCLUDED.default_branch, counters = EXCLUDED.counters,
           settings = EXCLUDED.settings, revision = repositories.revision + 1, sync_state = 'synced', last_synced_at = now(), updated_at = now()"#,
        vec![repository_id.into(), namespace_id.into(), name.to_owned().into(), repository.get("description").and_then(Value::as_str).map(str::to_owned).into(), visibility.into(), repository.get("default_branch").and_then(Value::as_str).map(str::to_owned).into(), json!({"stars": repository.get("stargazers_count"), "forks": repository.get("forks_count"), "watchers": repository.get("subscribers_count")}).into(), repository.clone().into()]
    )).await.map_err(OrkiaError::internal)?;
    connection.execute_raw(stmt(
        "INSERT INTO external_bindings (id, provider, entity_type, entity_id, external_id, external_url) VALUES ($1, 'github', 'repository', $2, $3, $4) ON CONFLICT (provider, entity_type, external_id) DO UPDATE SET entity_id = EXCLUDED.entity_id, external_url = EXCLUDED.external_url, updated_at = now()",
        vec![Uuid::new_v4().into(), repository_id.into(), external_id.clone().into(), repository.get("html_url").and_then(Value::as_str).map(str::to_owned).into()]
    )).await.map_err(OrkiaError::internal)?;
    connection.execute_raw(stmt(
        "INSERT INTO repository_connections (id, repository_id, provider, installation_external_id, repository_external_id, owner_external_id, full_name, permissions) VALUES ($1, $2, 'github', $3, $4, $5, $6, $7) ON CONFLICT (provider, repository_external_id) DO UPDATE SET installation_external_id = EXCLUDED.installation_external_id, full_name = EXCLUDED.full_name, status = 'active', updated_at = now()",
        vec![Uuid::new_v4().into(), repository_id.into(), payload.get("installation").and_then(|v| v.get("id")).and_then(Value::as_i64).map(|id| id.to_string()).into(), external_id.into(), repository.get("owner").and_then(|v| v.get("id")).and_then(Value::as_i64).map(|id| id.to_string()).into(), format!("{owner}/{name}").into(), json!({}).into()]
    )).await.map_err(OrkiaError::internal)?;
    Ok(repository_id)
}

async fn upsert_issue<C: ConnectionTrait>(
    connection: &C,
    repository_id: Uuid,
    issue: &Value,
    observation_id: Uuid,
) -> Result<()> {
    let external_id = issue
        .get("id")
        .and_then(Value::as_i64)
        .ok_or_else(|| OrkiaError::Validation("issue id missing".into()))?
        .to_string();
    let existing = connection.query_one_raw(stmt("SELECT eb.entity_id, i.sync_state, i.revision, jsonb_build_object('title', i.title, 'body', i.body, 'state', i.state, 'data', i.data) AS snapshot FROM external_bindings eb JOIN issues i ON i.id = eb.entity_id WHERE eb.provider = 'github' AND eb.entity_type = 'issue' AND eb.external_id = $1", vec![external_id.clone().into()])).await.map_err(OrkiaError::internal)?;
    let id = existing
        .as_ref()
        .and_then(|row| row.try_get("", "entity_id").ok())
        .unwrap_or_else(Uuid::new_v4);
    if let Some(row) = existing.as_ref() {
        let sync_state: String = get(row, "sync_state")?;
        if matches!(sync_state.as_str(), "pending" | "retrying" | "failed") {
            let revision: i64 = get(row, "revision")?;
            let orkia_snapshot: Value = get(row, "snapshot")?;
            let conflict = connection.query_one_raw(stmt(
                "INSERT INTO sync_conflicts (id, connector, entity_type, entity_id, base_revision, base_snapshot, orkia_snapshot, external_snapshot) VALUES ($1, 'github', 'issue', $2, $3, COALESCE((SELECT snapshot FROM entity_versions WHERE entity_type = 'issue' AND entity_id = $2 AND revision < $3 ORDER BY revision DESC LIMIT 1), '{}'::jsonb), $4, $5) ON CONFLICT DO NOTHING RETURNING id",
                vec![Uuid::new_v4().into(), id.into(), revision.into(), orkia_snapshot.into(), issue.clone().into()],
            )).await.map_err(OrkiaError::internal)?;
            connection
                .execute_raw(stmt(
                    "UPDATE issues SET sync_state = 'conflict', updated_at = now() WHERE id = $1",
                    vec![id.into()],
                ))
                .await
                .map_err(OrkiaError::internal)?;
            if let Some(conflict) = conflict {
                let conflict_id: Uuid = get(&conflict, "id")?;
                let thread_id = Uuid::new_v4();
                connection.execute_raw(stmt("INSERT INTO inbox_threads (id, kind, repository_id, subject_type, subject_id, title, summary, payload) VALUES ($1, 'sync_conflict', $2, 'issue', $3, $4, 'GitHub and Orkia changed concurrently', $5)", vec![thread_id.into(), repository_id.into(), id.into(), issue.get("title").and_then(Value::as_str).unwrap_or("Issue conflict").to_owned().into(), json!({"conflict_id": conflict_id}).into()])).await.map_err(OrkiaError::internal)?;
                connection.execute_raw(stmt("INSERT INTO inbox_items (id, thread_id, user_id, priority) SELECT gen_random_uuid(), $1, m.user_id, 100 FROM memberships m JOIN repositories r ON r.namespace_id = m.namespace_id WHERE r.id = $2 ON CONFLICT DO NOTHING", vec![thread_id.into(), repository_id.into()])).await.map_err(OrkiaError::internal)?;
            }
            upsert_binding(
                connection,
                "issue",
                id,
                &external_id,
                issue.get("html_url").and_then(Value::as_str),
                observation_id,
            )
            .await?;
            return Ok(());
        }
    }
    connection.execute_raw(stmt(
        r#"INSERT INTO issues (id, repository_id, number, title, body, state, origin, sync_state, data)
           VALUES ($1, $2, $3, $4, $5, $6, 'github', 'synced', $7)
           ON CONFLICT (id) DO UPDATE SET title = EXCLUDED.title, body = EXCLUDED.body, state = EXCLUDED.state,
           revision = issues.revision + 1, sync_state = 'synced', data = EXCLUDED.data, updated_at = now()"#,
        vec![id.into(), repository_id.into(), issue.get("number").and_then(Value::as_i64).into(), issue.get("title").and_then(Value::as_str).unwrap_or("").to_owned().into(), issue.get("body").and_then(Value::as_str).unwrap_or("").to_owned().into(), issue.get("state").and_then(Value::as_str).unwrap_or("open").to_owned().into(), issue.clone().into()]
    )).await.map_err(OrkiaError::internal)?;
    connection.execute_raw(stmt("INSERT INTO entity_versions (id, entity_type, entity_id, revision, origin, snapshot) SELECT $1, 'issue', id, revision, 'github', $3 FROM issues WHERE id = $2 ON CONFLICT DO NOTHING", vec![Uuid::new_v4().into(), id.into(), issue.clone().into()])).await.map_err(OrkiaError::internal)?;
    upsert_binding(
        connection,
        "issue",
        id,
        &external_id,
        issue.get("html_url").and_then(Value::as_str),
        observation_id,
    )
    .await
}

async fn upsert_pull_request<C: ConnectionTrait>(
    connection: &C,
    repository_id: Uuid,
    pull: &Value,
    observation_id: Uuid,
) -> Result<()> {
    let external_id = pull
        .get("id")
        .and_then(Value::as_i64)
        .ok_or_else(|| OrkiaError::Validation("pull request id missing".into()))?
        .to_string();
    let existing = connection.query_one_raw(stmt("SELECT entity_id FROM external_bindings WHERE provider = 'github' AND entity_type = 'pull_request' AND external_id = $1", vec![external_id.clone().into()])).await.map_err(OrkiaError::internal)?;
    let id = existing
        .and_then(|row| row.try_get("", "entity_id").ok())
        .unwrap_or_else(Uuid::new_v4);
    connection.execute_raw(stmt(
        r#"INSERT INTO pull_requests (id, repository_id, number, title, body, state, head_sha, base_sha, author_external_id, origin, data)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'github', $10)
           ON CONFLICT (id) DO UPDATE SET title = EXCLUDED.title, body = EXCLUDED.body, state = EXCLUDED.state,
           head_sha = EXCLUDED.head_sha, base_sha = EXCLUDED.base_sha, revision = pull_requests.revision + 1,
           sync_state = 'synced', data = EXCLUDED.data, updated_at = now()"#,
        vec![id.into(), repository_id.into(), pull.get("number").and_then(Value::as_i64).into(), pull.get("title").and_then(Value::as_str).unwrap_or("").to_owned().into(), pull.get("body").and_then(Value::as_str).unwrap_or("").to_owned().into(), pull.get("state").and_then(Value::as_str).unwrap_or("open").to_owned().into(), pull.pointer("/head/sha").and_then(Value::as_str).map(str::to_owned).into(), pull.pointer("/base/sha").and_then(Value::as_str).map(str::to_owned).into(), pull.pointer("/user/id").and_then(Value::as_i64).map(|v| v.to_string()).into(), pull.clone().into()]
    )).await.map_err(OrkiaError::internal)?;
    connection.execute_raw(stmt("INSERT INTO entity_versions (id, entity_type, entity_id, revision, origin, snapshot) SELECT $1, 'pull_request', id, revision, 'github', $3 FROM pull_requests WHERE id = $2 ON CONFLICT DO NOTHING", vec![Uuid::new_v4().into(), id.into(), pull.clone().into()])).await.map_err(OrkiaError::internal)?;
    upsert_binding(
        connection,
        "pull_request",
        id,
        &external_id,
        pull.get("html_url").and_then(Value::as_str),
        observation_id,
    )
    .await
}

async fn upsert_release<C: ConnectionTrait>(
    connection: &C,
    repository_id: Uuid,
    release: &Value,
    observation_id: Uuid,
) -> Result<()> {
    let external_id = release
        .get("id")
        .and_then(Value::as_i64)
        .ok_or_else(|| OrkiaError::Validation("release id missing".into()))?
        .to_string();
    let id = Uuid::new_v4();
    connection.execute_raw(stmt(
        r#"INSERT INTO releases (id, repository_id, tag_name, name, body, published_at, data) VALUES ($1, $2, $3, $4, $5, $6::timestamptz, $7)
           ON CONFLICT (repository_id, tag_name) DO UPDATE SET name = EXCLUDED.name, body = EXCLUDED.body, published_at = EXCLUDED.published_at, data = EXCLUDED.data, updated_at = now()"#,
        vec![id.into(), repository_id.into(), release.get("tag_name").and_then(Value::as_str).unwrap_or("").to_owned().into(), release.get("name").and_then(Value::as_str).map(str::to_owned).into(), release.get("body").and_then(Value::as_str).map(str::to_owned).into(), release.get("published_at").and_then(Value::as_str).map(str::to_owned).into(), release.clone().into()]
    )).await.map_err(OrkiaError::internal)?;
    upsert_binding(
        connection,
        "release",
        id,
        &external_id,
        release.get("html_url").and_then(Value::as_str),
        observation_id,
    )
    .await
}

async fn upsert_external_comment<C: ConnectionTrait>(
    connection: &C,
    repository_id: Uuid,
    subject_type: &str,
    subject_id: Uuid,
    comment: &Value,
    observation_id: Uuid,
) -> Result<Uuid> {
    let external_id = comment
        .get("id")
        .and_then(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .or_else(|| value.as_i64().map(|id| id.to_string()))
        })
        .ok_or_else(|| OrkiaError::Validation("comment id missing".into()))?;
    let existing = connection.query_one_raw(stmt("SELECT entity_id FROM external_bindings WHERE provider = 'github' AND entity_type = 'comment' AND external_id = $1", vec![external_id.clone().into()])).await.map_err(OrkiaError::internal)?;
    let id = existing
        .and_then(|row| row.try_get("", "entity_id").ok())
        .unwrap_or_else(Uuid::new_v4);
    connection.execute_raw(stmt("INSERT INTO comments (id, repository_id, subject_type, subject_id, body, origin, sync_state, data) VALUES ($1, $2, $3, $4, $5, 'github', 'synced', $6) ON CONFLICT (id) DO UPDATE SET body = EXCLUDED.body, revision = comments.revision + 1, sync_state = 'synced', data = EXCLUDED.data, updated_at = now()", vec![id.into(), repository_id.into(), subject_type.to_owned().into(), subject_id.into(), comment.get("body").and_then(Value::as_str).unwrap_or("").to_owned().into(), comment.clone().into()])).await.map_err(OrkiaError::internal)?;
    connection.execute_raw(stmt("INSERT INTO entity_versions (id, entity_type, entity_id, revision, origin, snapshot) SELECT $1, 'comment', id, revision, 'github', $3 FROM comments WHERE id = $2 ON CONFLICT DO NOTHING", vec![Uuid::new_v4().into(), id.into(), comment.clone().into()])).await.map_err(OrkiaError::internal)?;
    upsert_binding(
        connection,
        "comment",
        id,
        &external_id,
        comment
            .get("url")
            .or_else(|| comment.get("html_url"))
            .and_then(Value::as_str),
        observation_id,
    )
    .await?;
    Ok(id)
}

async fn connection_subject<C: ConnectionTrait>(
    connection: &C,
    kind: &str,
    repository_id: Uuid,
    number: i64,
) -> Result<(Uuid, String)> {
    let sql = match kind {
        "issue_comments" => {
            "SELECT id, 'issue'::text AS subject_type FROM issues WHERE repository_id = $1 AND number = $2 UNION ALL SELECT id, 'pull_request'::text FROM pull_requests WHERE repository_id = $1 AND number = $2 LIMIT 1"
        }
        "pull_request_comments" => {
            "SELECT id, 'pull_request'::text AS subject_type FROM pull_requests WHERE repository_id = $1 AND number = $2"
        }
        _ => return Err(OrkiaError::Validation("unsupported comment subject".into())),
    };
    let row = connection
        .query_one_raw(stmt(sql, vec![repository_id.into(), number.into()]))
        .await
        .map_err(OrkiaError::internal)?
        .ok_or(OrkiaError::NotFound)?;
    Ok((get(&row, "id")?, get(&row, "subject_type")?))
}

async fn upsert_binding<C: ConnectionTrait>(
    connection: &C,
    entity_type: &str,
    entity_id: Uuid,
    external_id: &str,
    external_url: Option<&str>,
    observation_id: Uuid,
) -> Result<()> {
    connection.execute_raw(stmt(
        "INSERT INTO external_bindings (id, provider, entity_type, entity_id, external_id, external_url, last_observation_id) VALUES ($1, 'github', $2, $3, $4, $5, $6) ON CONFLICT (provider, entity_type, external_id) DO UPDATE SET entity_id = EXCLUDED.entity_id, external_url = EXCLUDED.external_url, last_observation_id = EXCLUDED.last_observation_id, updated_at = now()",
        vec![Uuid::new_v4().into(), entity_type.to_owned().into(), entity_id.into(), external_id.to_owned().into(), external_url.map(str::to_owned).into(), observation_id.into()]
    )).await.map_err(OrkiaError::internal)?;
    Ok(())
}

async fn project_event<C: ConnectionTrait>(
    connection: &C,
    repository_id: Uuid,
    payload: &Value,
) -> Result<()> {
    let action = payload
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("updated");
    let (kind, title) = if let Some(pull) = payload.get("pull_request") {
        (
            "pull_request",
            pull.get("title")
                .and_then(Value::as_str)
                .unwrap_or("Pull request updated"),
        )
    } else if let Some(issue) = payload.get("issue") {
        (
            "issue",
            issue
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("Issue updated"),
        )
    } else if let Some(release) = payload.get("release") {
        (
            "release",
            release
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("Release published"),
        )
    } else {
        ("repository", "Repository updated")
    };
    let external = external_payload_id(payload).unwrap_or_else(|| repository_id.to_string());
    connection.execute_raw(stmt(
        "INSERT INTO feed_entries (id, repository_id, kind, title, summary, dedupe_key, payload) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
        vec![Uuid::new_v4().into(), repository_id.into(), kind.into(), title.to_owned().into(), Some(action.to_owned()).into(), format!("github:{kind}:{external}:{action}").into(), payload.clone().into()]
    )).await.map_err(OrkiaError::internal)?;
    Ok(())
}

async fn append_mutation<C: ConnectionTrait>(
    connection: &C,
    viewer_id: Uuid,
    entity_type: &str,
    entity_id: Uuid,
    event_type: &str,
    snapshot: &Value,
) -> Result<()> {
    connection.execute_raw(stmt("INSERT INTO entity_versions (id, entity_type, entity_id, revision, origin, actor_user_id, snapshot) VALUES ($1, $2, $3, 1, 'orkia', $4, $5)", vec![Uuid::new_v4().into(), entity_type.to_owned().into(), entity_id.into(), viewer_id.into(), snapshot.clone().into()])).await.map_err(OrkiaError::internal)?;
    connection.execute_raw(stmt("INSERT INTO audit_events (id, event_type, actor_user_id, entity_type, entity_id, payload) VALUES ($1, $2, $3, $4, $5, $6)", vec![Uuid::new_v4().into(), event_type.to_owned().into(), viewer_id.into(), entity_type.to_owned().into(), entity_id.into(), snapshot.clone().into()])).await.map_err(OrkiaError::internal)?;
    Ok(())
}

async fn queue_connector_operation<C: ConnectionTrait>(
    connection: &C,
    operation: &str,
    entity_type: &str,
    entity_id: Uuid,
    revision: i64,
    payload: &Value,
) -> Result<Uuid> {
    let operation_id = Uuid::new_v4();
    connection.execute_raw(stmt("INSERT INTO sync_operations (id, connector, operation, entity_type, entity_id, requested_revision) VALUES ($1, 'github', $2, $3, $4, $5)", vec![operation_id.into(), operation.to_owned().into(), entity_type.to_owned().into(), entity_id.into(), revision.into()])).await.map_err(OrkiaError::internal)?;
    connection.execute_raw(stmt("INSERT INTO outbox_messages (id, subject, aggregate_type, aggregate_id, payload) VALUES ($1, $2, $3, $4, $5)", vec![Uuid::new_v4().into(), format!("orkia.connector.github.{operation}").into(), entity_type.to_owned().into(), entity_id.into(), json!({"operation_id": operation_id, "entity_type": entity_type, "entity_id": entity_id, "revision": revision, "payload": payload}).into()])).await.map_err(OrkiaError::internal)?;
    Ok(operation_id)
}

async fn queue_gate_check<C: ConnectionTrait>(
    connection: &C,
    gate_run_id: Uuid,
    repository_id: Uuid,
) -> Result<()> {
    connection.execute_raw(stmt(
        "INSERT INTO outbox_messages (id, subject, aggregate_type, aggregate_id, payload) VALUES ($1, 'orkia.connector.github.update_gate_check', 'gate_run', $2, $3)",
        vec![Uuid::new_v4().into(), gate_run_id.into(), json!({"gate_run_id": gate_run_id, "repository_id": repository_id}).into()],
    )).await.map_err(OrkiaError::internal)?;
    Ok(())
}

async fn load_issue<C: ConnectionTrait>(connection: &C, id: Uuid) -> Result<Issue> {
    let row = connection
        .query_one_raw(stmt(ISSUE_JSON_BY_ID, vec![id.into()]))
        .await
        .map_err(OrkiaError::internal)?
        .ok_or(OrkiaError::NotFound)?;
    json_row(row)
}

async fn load_comment<C: ConnectionTrait>(connection: &C, id: Uuid) -> Result<Comment> {
    let row = connection
        .query_one_raw(stmt(COMMENT_JSON_BY_ID, vec![id.into()]))
        .await
        .map_err(OrkiaError::internal)?
        .ok_or(OrkiaError::NotFound)?;
    json_row(row)
}

async fn load_gate_run<C: ConnectionTrait>(connection: &C, id: Uuid) -> Result<GateRun> {
    let row = connection
        .query_one_raw(stmt(GATE_JSON_BY_ID, vec![id.into()]))
        .await
        .map_err(OrkiaError::internal)?
        .ok_or(OrkiaError::NotFound)?;
    json_row(row)
}

async fn load_conflict<C: ConnectionTrait>(connection: &C, id: Uuid) -> Result<SyncConflict> {
    let row = connection
        .query_one_raw(stmt(
            format!("{CONFLICT_JSON_BASE} WHERE sc.id = $1"),
            vec![id.into()],
        ))
        .await
        .map_err(OrkiaError::internal)?
        .ok_or(OrkiaError::NotFound)?;
    json_row(row)
}

async fn idempotent_response<C: ConnectionTrait>(
    connection: &C,
    user_id: Uuid,
    operation: &str,
    key: &str,
) -> Result<Option<Value>> {
    connection.query_one_raw(stmt("SELECT response FROM idempotency_keys WHERE user_id = $1 AND operation = $2 AND key = $3", vec![user_id.into(), operation.to_owned().into(), key.to_owned().into()])).await.map_err(OrkiaError::internal)?.map(|row| get(&row, "response")).transpose()
}

async fn save_idempotent_response<C: ConnectionTrait>(
    connection: &C,
    user_id: Uuid,
    operation: &str,
    key: &str,
    entity_id: Uuid,
    response: &Value,
) -> Result<()> {
    connection.execute_raw(stmt("INSERT INTO idempotency_keys (user_id, operation, key, entity_id, response) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING", vec![user_id.into(), operation.to_owned().into(), key.to_owned().into(), entity_id.into(), response.clone().into()])).await.map_err(OrkiaError::internal)?;
    Ok(())
}

const PROFILE_JSON_SELECT: &str = r#"
SELECT jsonb_build_object(
  'id', u.id,
  'login', u.login,
  'display_name', u.display_name,
  'avatar_url', u.avatar_url,
  'headline', COALESCE(u.profile->>'headline', u.profile->>'bio'),
  'bio', u.profile->>'bio',
  'location', u.profile->>'location',
  'website', u.profile->>'website',
  'followers', COALESCE((u.profile->>'followers')::bigint, 0),
  'following', COALESCE((u.profile->>'following')::bigint, 0),
  'stars', COALESCE((u.profile->>'stars')::bigint, 0),
  'note', COALESCE(u.profile->'note', '{}'::jsonb),
  'focus', COALESCE(u.profile->'focus', '[]'::jsonb),
  'collaboration', COALESCE(u.profile->'collaboration', '[]'::jsonb),
  'organizations', COALESCE((
    SELECT jsonb_agg(jsonb_build_object(
      'id', n.id, 'slug', n.slug, 'display_name', n.display_name, 'role', m.role, 'source', m.source
    ) ORDER BY n.slug)
    FROM memberships m JOIN namespaces n ON n.id = m.namespace_id
    WHERE m.user_id = u.id
  ), '[]'::jsonb),
  'projects', COALESCE((
    SELECT jsonb_agg(project.data ORDER BY project.namespace, project.slug)
    FROM (
      SELECT n.slug AS namespace, r.slug, jsonb_build_object(
        'id', r.id, 'namespace', n.slug, 'slug', r.slug, 'display_name', r.display_name,
        'description', r.description, 'visibility', r.visibility, 'languages', r.languages,
        'sync_state', r.sync_state, 'role', m.role
      ) AS data
      FROM memberships m
      JOIN namespaces n ON n.id = m.namespace_id
      JOIN repositories r ON r.namespace_id = n.id AND r.tombstoned_at IS NULL
      WHERE m.user_id = u.id
      LIMIT 12
    ) project
  ), '[]'::jsonb),
  'roles', COALESCE((
    SELECT jsonb_agg(role.data ORDER BY role.namespace, role.slug)
    FROM (
      SELECT n.slug AS namespace, r.slug, jsonb_build_object(
        'repository_id', r.id, 'namespace', n.slug, 'repository', r.slug,
        'role', m.role, 'source', m.source, 'description', r.description
      ) AS data
      FROM memberships m
      JOIN namespaces n ON n.id = m.namespace_id
      JOIN repositories r ON r.namespace_id = n.id AND r.tombstoned_at IS NULL
      WHERE m.user_id = u.id
      LIMIT 20
    ) role
  ), '[]'::jsonb),
  'activity', COALESCE((
    SELECT jsonb_agg(activity.data ORDER BY activity.occurred_at DESC)
    FROM (
      SELECT ae.occurred_at, jsonb_build_object(
        'id', ae.id, 'kind', ae.event_type, 'entity_type', ae.entity_type,
        'entity_id', ae.entity_id, 'payload', ae.payload, 'occurred_at', ae.occurred_at
      ) AS data
      FROM audit_events ae
      WHERE ae.actor_user_id = u.id
      ORDER BY ae.occurred_at DESC
      LIMIT 30
    ) activity
  ), '[]'::jsonb),
  'contribution_rhythm', (
    WITH github_identity AS (
      SELECT external_id, login
      FROM external_identities
      WHERE user_id = u.id AND provider = 'github'
      LIMIT 1
    ), contribution_candidates AS (
      SELECT ae.occurred_at::date AS day, ae.entity_type || ':' || ae.entity_id::text AS contribution_key, 'orkia' AS source
      FROM audit_events ae
      WHERE ae.actor_user_id = u.id AND ae.occurred_at >= current_date - 90
      UNION ALL
      SELECT COALESCE(rc.authored_at, rc.committed_at)::date, 'commit:' || rc.sha, 'github'
      FROM repository_commits rc CROSS JOIN github_identity gi
      WHERE COALESCE(rc.authored_at, rc.committed_at) >= current_date - 90
        AND (rc.data #>> '{author,login}' = gi.login OR rc.data #>> '{author,id}' = gi.external_id)
      UNION ALL
      SELECT (i.data->>'created_at')::timestamptz::date, 'issue:' || i.id::text, 'github'
      FROM issues i CROSS JOIN github_identity gi
      WHERE i.origin = 'github' AND i.data #>> '{user,id}' = gi.external_id
        AND (i.data->>'created_at')::timestamptz >= current_date - 90
      UNION ALL
      SELECT (pr.data->>'created_at')::timestamptz::date, 'pull_request:' || pr.id::text, 'github'
      FROM pull_requests pr CROSS JOIN github_identity gi
      WHERE pr.origin = 'github' AND pr.author_external_id = gi.external_id
        AND (pr.data->>'created_at')::timestamptz >= current_date - 90
      UNION ALL
      SELECT (c.data->>'created_at')::timestamptz::date, 'comment:' || c.id::text, 'github'
      FROM comments c CROSS JOIN github_identity gi
      WHERE c.origin = 'github' AND c.data #>> '{user,id}' = gi.external_id
        AND (c.data->>'created_at')::timestamptz >= current_date - 90
      UNION ALL
      SELECT r.submitted_at::date, 'review:' || r.id::text, 'github'
      FROM reviews r CROSS JOIN github_identity gi
      WHERE r.author_external_id = gi.external_id AND r.submitted_at >= current_date - 90
      UNION ALL
      SELECT (d.data->>'createdAt')::timestamptz::date, 'discussion:' || d.id::text, 'github'
      FROM discussions d CROSS JOIN github_identity gi
      WHERE d.origin = 'github' AND d.data #>> '{author,login}' = gi.login
        AND (d.data->>'createdAt')::timestamptz >= current_date - 90
    ), contributions AS (
      SELECT day, contribution_key,
        CASE WHEN bool_or(source = 'orkia') THEN 'orkia' ELSE 'github' END AS source
      FROM contribution_candidates
      WHERE day BETWEEN current_date - 90 AND current_date
      GROUP BY day, contribution_key
    ), daily AS (
      SELECT day,
        count(*) FILTER (WHERE source = 'orkia') AS orkia_count,
        count(*) FILTER (WHERE source = 'github') AS github_count
      FROM contributions
      GROUP BY day
    )
    SELECT jsonb_agg(jsonb_build_object(
      'date', days.day::date,
      'orkia', COALESCE(daily.orkia_count, 0),
      'github', COALESCE(daily.github_count, 0)
    ) ORDER BY days.day)
    FROM generate_series(current_date - 90, current_date, interval '1 day') days(day)
    LEFT JOIN daily ON daily.day = days.day::date
  )
) AS data
FROM users u
WHERE u.id = $1
"#;

fn verify_changeset_submission(submission: &ChangeSetSubmission) -> Result<(Value, String)> {
    if submission.wire_version != 1 {
        return Err(OrkiaError::Validation(format!(
            "unsupported ChangeSet wire version {}",
            submission.wire_version
        )));
    }
    let payload_bytes = STANDARD_NO_PAD
        .decode(&submission.payload_base64)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(&submission.payload_base64))
        .map_err(|_| OrkiaError::Validation("payload_base64 is not valid base64".into()))?;
    let public_key = STANDARD_NO_PAD
        .decode(&submission.signer.public_key)
        .or_else(|_| {
            base64::engine::general_purpose::STANDARD.decode(&submission.signer.public_key)
        })
        .map_err(|_| OrkiaError::Validation("signer public key is not valid base64".into()))?;
    let public_key: [u8; 32] = public_key
        .try_into()
        .map_err(|_| OrkiaError::Validation("signer public key must be 32 bytes".into()))?;
    let signature = STANDARD_NO_PAD
        .decode(&submission.signature)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(&submission.signature))
        .map_err(|_| OrkiaError::Validation("signature is not valid base64".into()))?;
    let signature: [u8; 64] = signature
        .try_into()
        .map_err(|_| OrkiaError::Validation("signature must be 64 bytes".into()))?;
    VerifyingKey::from_bytes(&public_key)
        .map_err(|_| OrkiaError::Validation("invalid Ed25519 public key".into()))?
        .verify(&payload_bytes, &Signature::from_bytes(&signature))
        .map_err(|_| OrkiaError::Validation("ChangeSet signature verification failed".into()))?;
    let payload: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|error| OrkiaError::Validation(format!("invalid ChangeSet payload: {error}")))?;
    let payload_signer = payload
        .get("signer_id")
        .and_then(Value::as_str)
        .ok_or_else(|| OrkiaError::Validation("ChangeSet payload signer_id is required".into()))?;
    if payload_signer != submission.signer.id.to_string() {
        return Err(OrkiaError::Validation(
            "payload signer_id does not match envelope signer".into(),
        ));
    }
    Ok((payload, sha256_hex(&payload_bytes)))
}

fn payload_uuid(payload: &Value, field: &str) -> Result<Uuid> {
    payload
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| OrkiaError::Validation(format!("ChangeSet payload {field} is required")))?
        .parse::<Uuid>()
        .map_err(|_| OrkiaError::Validation(format!("invalid ChangeSet payload {field}")))
}

const REPOSITORY_JSON_SELECT: &str = r#"SELECT jsonb_build_object(
  'id', r.id, 'namespace', n.slug, 'slug', r.slug, 'display_name', r.display_name,
  'visibility', r.visibility, 'default_branch', r.default_branch, 'description', r.description,
  'readme_markdown', r.readme_markdown, 'license_spdx', r.license_spdx, 'languages', r.languages,
  'counters', r.counters, 'revision', r.revision, 'sync_state', r.sync_state, 'last_synced_at', r.last_synced_at
) AS data FROM repositories r JOIN namespaces n ON n.id = r.namespace_id
WHERE r.tombstoned_at IS NULL AND (r.visibility = 'public' OR EXISTS (SELECT 1 FROM memberships m WHERE m.namespace_id = r.namespace_id AND m.user_id = $1)) ORDER BY n.slug, r.slug"#;
const REPOSITORY_JSON_BASE: &str = r#"SELECT jsonb_build_object(
  'id', r.id, 'namespace', n.slug, 'slug', r.slug, 'display_name', r.display_name,
  'visibility', r.visibility, 'default_branch', r.default_branch, 'description', r.description,
  'readme_markdown', r.readme_markdown, 'license_spdx', r.license_spdx, 'languages', r.languages,
  'counters', r.counters, 'revision', r.revision, 'sync_state', r.sync_state, 'last_synced_at', r.last_synced_at
) AS data FROM repositories r JOIN namespaces n ON n.id = r.namespace_id"#;
const REPOSITORY_JSON_BY_ID: &str = concat!(
    r#"SELECT jsonb_build_object(
  'id', r.id, 'namespace', n.slug, 'slug', r.slug, 'display_name', r.display_name,
  'visibility', r.visibility, 'default_branch', r.default_branch, 'description', r.description,
  'readme_markdown', r.readme_markdown, 'license_spdx', r.license_spdx, 'languages', r.languages,
  'counters', r.counters, 'revision', r.revision, 'sync_state', r.sync_state, 'last_synced_at', r.last_synced_at
) AS data FROM repositories r JOIN namespaces n ON n.id = r.namespace_id"#,
    " WHERE r.id = $1 AND r.tombstoned_at IS NULL"
);
const ISSUE_JSON_BY_ID: &str = r#"SELECT jsonb_build_object('id', id, 'repository_id', repository_id, 'number', number, 'title', title, 'body', body, 'state', state, 'revision', revision, 'sync_state', sync_state, 'created_at', created_at, 'updated_at', updated_at) AS data FROM issues WHERE id = $1"#;
const COMMENT_JSON_BY_ID: &str = r#"SELECT jsonb_build_object('id', id, 'subject_type', subject_type, 'subject_id', subject_id, 'body', body, 'revision', revision, 'sync_state', sync_state, 'created_at', created_at) AS data FROM comments WHERE id = $1"#;
const INBOX_JSON_BASE: &str = r#"SELECT jsonb_build_object('id', ii.id, 'thread_id', it.id, 'kind', it.kind, 'title', it.title, 'summary', it.summary, 'state', ii.state, 'priority', ii.priority, 'repository_id', it.repository_id, 'subject', it.payload, 'created_at', ii.created_at, 'updated_at', ii.updated_at) AS data FROM inbox_items ii JOIN inbox_threads it ON it.id = ii.thread_id WHERE ii.user_id = $1 AND ($2::text IS NULL OR ii.state = $2)"#;
const INBOX_JSON_SELECT: &str = concat!(
    r#"SELECT jsonb_build_object('id', ii.id, 'thread_id', it.id, 'kind', it.kind, 'title', it.title, 'summary', it.summary, 'state', ii.state, 'priority', ii.priority, 'repository_id', it.repository_id, 'subject', it.payload, 'created_at', ii.created_at, 'updated_at', ii.updated_at) AS data FROM inbox_items ii JOIN inbox_threads it ON it.id = ii.thread_id WHERE ii.user_id = $1 AND ($2::text IS NULL OR ii.state = $2)"#,
    " ORDER BY ii.priority DESC, ii.updated_at DESC LIMIT 200"
);
const FEED_JSON_SELECT: &str = r#"SELECT jsonb_build_object('id', id, 'kind', kind, 'title', title, 'summary', summary, 'repository_id', repository_id, 'payload', payload, 'occurred_at', occurred_at) AS data FROM feed_entries ORDER BY occurred_at DESC LIMIT 200"#;
const GATE_JSON_BY_ID: &str = r#"SELECT jsonb_build_object('id', id, 'repository_id', repository_id, 'subject_type', subject_type, 'subject_id', subject_id, 'gate_kind', gate_kind, 'state', state, 'required_count', required_count, 'current_count', current_count, 'evidence', evidence, 'revision', revision) AS data FROM gate_runs WHERE id = $1"#;
const CONFLICT_JSON_BASE: &str = r#"SELECT jsonb_build_object('id', sc.id, 'entity_type', sc.entity_type, 'entity_id', sc.entity_id, 'base_revision', sc.base_revision, 'base_snapshot', sc.base_snapshot, 'orkia_snapshot', sc.orkia_snapshot, 'external_snapshot', sc.external_snapshot, 'state', sc.state, 'created_at', sc.created_at) AS data FROM sync_conflicts sc JOIN issues i ON sc.entity_type = 'issue' AND i.id = sc.entity_id"#;
