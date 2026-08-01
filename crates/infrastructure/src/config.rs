use anyhow::{Context, Result, bail};
use std::{env, net::SocketAddr};

#[derive(Clone, Debug)]
pub struct Settings {
    pub database_url: String,
    pub nats_url: String,
    pub bind_addr: SocketAddr,
    pub frontend_url: String,
    pub public_url: String,
    pub github_app_id: Option<u64>,
    pub github_client_id: Option<String>,
    pub github_client_secret: Option<String>,
    pub github_app_slug: Option<String>,
    pub github_webhook_secret: Option<String>,
    pub github_private_key_pem: Option<String>,
    pub token_encryption_key: Option<String>,
    /// Root containing one read-only, pre-provisioned clone per repository UUID.
    pub scan_root: Option<std::path::PathBuf>,
    pub cookie_secure: bool,
}

impl Settings {
    pub fn from_env() -> Result<Self> {
        let get = |name: &str| env::var(name).ok().filter(|value| !value.is_empty());
        let bind_addr = get("ORKIA_BIND_ADDR")
            .unwrap_or_else(|| "127.0.0.1:8080".into())
            .parse()
            .context("ORKIA_BIND_ADDR must be a socket address")?;
        Ok(Self {
            database_url: get("ORKIA_DATABASE_URL")
                .unwrap_or_else(|| "postgres://orkia:orkia@127.0.0.1:5438/orkia".into()),
            nats_url: get("ORKIA_NATS_URL").unwrap_or_else(|| "nats://127.0.0.1:4223".into()),
            bind_addr,
            frontend_url: get("ORKIA_FRONTEND_URL")
                .unwrap_or_else(|| "http://127.0.0.1:4174".into()),
            public_url: get("ORKIA_PUBLIC_URL").unwrap_or_else(|| "http://127.0.0.1:8080".into()),
            github_app_id: get("ORKIA_GITHUB_APP_ID").and_then(|value| value.parse().ok()),
            github_client_id: get("ORKIA_GITHUB_CLIENT_ID"),
            github_client_secret: get("ORKIA_GITHUB_CLIENT_SECRET"),
            github_app_slug: get("ORKIA_GITHUB_APP_SLUG"),
            github_webhook_secret: get("ORKIA_GITHUB_WEBHOOK_SECRET"),
            github_private_key_pem: get("ORKIA_GITHUB_PRIVATE_KEY_PEM")
                .map(|value| value.replace("\\n", "\n")),
            token_encryption_key: get("ORKIA_TOKEN_ENCRYPTION_KEY"),
            scan_root: get("ORKIA_SCAN_ROOT").map(Into::into),
            cookie_secure: get("ORKIA_COOKIE_SECURE")
                .is_some_and(|value| matches!(value.as_str(), "1" | "true" | "yes")),
        })
    }

    pub fn require_github_oauth(&self) -> Result<(&str, &str)> {
        match (&self.github_client_id, &self.github_client_secret) {
            (Some(id), Some(secret)) => Ok((id, secret)),
            _ => bail!("GitHub OAuth credentials are not configured"),
        }
    }
}
