use anyhow::{Context, Result};
use orkia_api::{ApiState, router};
use orkia_application::OrkiaService;
use orkia_infrastructure::{GithubClient, NatsRuntime, PostgresStore, Settings, TokenCipher};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let settings = Settings::from_env()?;
    let token_key = settings
        .token_encryption_key
        .as_deref()
        .context("ORKIA_TOKEN_ENCRYPTION_KEY is required")?;
    let cipher = TokenCipher::from_base64(token_key)?;
    let store = Arc::new(PostgresStore::connect(&settings.database_url, cipher).await?);
    let nats = NatsRuntime::connect(&settings.nats_url, settings.scan_root.clone()).await?;
    let (client_id, client_secret) = settings.require_github_oauth()?;
    let github = GithubClient::new(client_id, client_secret)?.with_app_credentials(
        settings.github_app_id,
        settings.github_private_key_pem.clone(),
    );
    let service = OrkiaService::new(store);
    let app = router(ApiState {
        service,
        settings: settings.clone(),
        github,
        nats: nats.client,
    });
    let listener = tokio::net::TcpListener::bind(settings.bind_addr).await?;
    tracing::info!(address = %settings.bind_addr, "Orkia API listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown())
        .await?;
    Ok(())
}

fn init_tracing() {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("orkia=debug,tower_http=info")),
        )
        .init();
}

async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutdown signal received");
}
