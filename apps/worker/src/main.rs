use anyhow::{Context, Result};
use orkia_infrastructure::{GithubClient, NatsRuntime, PostgresStore, Settings, TokenCipher};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("orkia=debug")),
        )
        .init();
    let settings = Settings::from_env()?;
    let token_key = settings
        .token_encryption_key
        .as_deref()
        .context("ORKIA_TOKEN_ENCRYPTION_KEY is required")?;
    let store = Arc::new(
        PostgresStore::connect(&settings.database_url, TokenCipher::from_base64(token_key)?)
            .await?,
    );
    let nats = NatsRuntime::connect(&settings.nats_url, settings.scan_root.clone()).await?;
    let (client_id, client_secret) = settings.require_github_oauth()?;
    let github = GithubClient::new(client_id, client_secret)?.with_app_credentials(
        settings.github_app_id,
        settings.github_private_key_pem.clone(),
    );
    tracing::info!("Orkia worker started");

    tokio::try_join!(
        nats.publish_outbox_forever(store.clone()),
        nats.schedule_reconciliation_forever(store.clone()),
        nats.consume_webhooks_forever(store.clone()),
        nats.consume_connector_commands_forever(store, github),
    )?;
    Ok(())
}
