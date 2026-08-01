use anyhow::{Context, Result};
use chrono::{Duration, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use orkia_domain::OAuthIdentity;
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone)]
pub struct GithubClient {
    http: Client,
    client_id: String,
    client_secret: String,
    app_id: Option<u64>,
    private_key_pem: Option<String>,
}

pub struct GithubObservation {
    pub payload: Value,
    pub headers: Value,
}

impl GithubClient {
    pub fn new(client_id: impl Into<String>, client_secret: impl Into<String>) -> Result<Self> {
        Ok(Self {
            http: Client::builder()
                .user_agent("Orkia/0.1")
                .build()
                .context("build GitHub HTTP client")?,
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            app_id: None,
            private_key_pem: None,
        })
    }

    pub fn with_app_credentials(
        mut self,
        app_id: Option<u64>,
        private_key_pem: Option<String>,
    ) -> Self {
        self.app_id = app_id;
        self.private_key_pem = private_key_pem;
        self
    }

    pub fn has_app_credentials(&self) -> bool {
        self.app_id.is_some() && self.private_key_pem.is_some()
    }

    pub async fn installation_access_token(&self, installation_id: i64) -> Result<String> {
        let app_id = self.app_id.context("GitHub App id is not configured")?;
        let private_key = self
            .private_key_pem
            .as_deref()
            .context("GitHub App private key is not configured")?;
        let now = Utc::now().timestamp();
        let jwt = encode(
            &Header::new(Algorithm::RS256),
            &AppClaims {
                iat: now - 60,
                exp: now + 9 * 60,
                iss: app_id.to_string(),
            },
            &EncodingKey::from_rsa_pem(private_key.as_bytes())
                .context("invalid GitHub App private key")?,
        )?;
        let response = self
            .http
            .post(format!(
                "https://api.github.com/app/installations/{installation_id}/access_tokens"
            ))
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .bearer_auth(jwt)
            .send()
            .await
            .context("request GitHub installation token")?;
        let response: InstallationTokenResponse = ensure_github_status(response)?
            .json()
            .await
            .context("decode GitHub installation token")?;
        Ok(response.token)
    }

    pub async fn exchange_code(&self, code: &str) -> Result<OAuthIdentity> {
        let token: TokenResponse = self
            .http
            .post("https://github.com/login/oauth/access_token")
            .header("Accept", "application/json")
            .json(&TokenRequest {
                client_id: &self.client_id,
                client_secret: &self.client_secret,
                code,
            })
            .send()
            .await
            .context("exchange GitHub OAuth code")?
            .error_for_status()
            .context("GitHub rejected OAuth code")?
            .json()
            .await
            .context("decode GitHub OAuth token")?;

        let user: GithubUser = self
            .request(&token.access_token, "https://api.github.com/user")
            .await?
            .json()
            .await
            .context("decode GitHub user")?;
        let now = Utc::now();
        Ok(OAuthIdentity {
            github_id: user.id,
            login: user.login.clone(),
            display_name: user.name.clone(),
            avatar_url: user.avatar_url.clone(),
            profile: serde_json::json!({
                "bio": user.bio,
                "location": user.location,
                "website": user.blog.filter(|value| !value.is_empty()),
                "company": user.company,
                "followers": user.followers,
                "following": user.following,
                "public_repositories": user.public_repos,
                "github_url": user.html_url,
                "headline": user.bio,
            }),
            access_token: token.access_token,
            refresh_token: token.refresh_token,
            expires_at: token
                .expires_in
                .map(|seconds| now + Duration::seconds(seconds)),
            refresh_expires_at: token
                .refresh_token_expires_in
                .map(|seconds| now + Duration::seconds(seconds)),
        })
    }

    pub async fn refresh_access_token(&self, refresh_token: &str) -> Result<RefreshedToken> {
        let token: TokenResponse = self
            .http
            .post("https://github.com/login/oauth/access_token")
            .header("Accept", "application/json")
            .json(&RefreshTokenRequest {
                client_id: &self.client_id,
                client_secret: &self.client_secret,
                grant_type: "refresh_token",
                refresh_token,
            })
            .send()
            .await
            .context("refresh GitHub OAuth token")?
            .error_for_status()?
            .json()
            .await?;
        let now = Utc::now();
        Ok(RefreshedToken {
            access_token: token.access_token,
            refresh_token: token.refresh_token,
            expires_at: token
                .expires_in
                .map(|seconds| now + Duration::seconds(seconds)),
            refresh_expires_at: token
                .refresh_token_expires_in
                .map(|seconds| now + Duration::seconds(seconds)),
        })
    }

    pub async fn get_json(&self, access_token: &str, url: &str) -> Result<Value> {
        Ok(self.get_observation(access_token, url).await?.payload)
    }

    pub async fn get_observation(
        &self,
        access_token: &str,
        url: &str,
    ) -> Result<GithubObservation> {
        let response = self.request(access_token, url).await?;
        let headers = functional_headers(&response);
        Ok(GithubObservation {
            payload: response.json().await?,
            headers,
        })
    }

    pub async fn get_json_optional(&self, access_token: &str, url: &str) -> Result<Option<Value>> {
        Ok(self
            .get_observation_optional(access_token, url)
            .await?
            .map(|item| item.payload))
    }

    pub async fn get_observation_optional(
        &self,
        access_token: &str,
        url: &str,
    ) -> Result<Option<GithubObservation>> {
        let response = self
            .http
            .get(url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .bearer_auth(access_token)
            .send()
            .await
            .context("call GitHub")?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let response = ensure_github_status(response)?;
        let headers = functional_headers(&response);
        Ok(Some(GithubObservation {
            payload: response.json().await?,
            headers,
        }))
    }

    pub async fn get_paginated(&self, access_token: &str, url: &str) -> Result<Vec<Value>> {
        Ok(self
            .get_paginated_observations(access_token, url)
            .await?
            .into_iter()
            .map(|item| item.payload)
            .collect())
    }

    pub async fn get_paginated_observations(
        &self,
        access_token: &str,
        url: &str,
    ) -> Result<Vec<GithubObservation>> {
        let separator = if url.contains('?') { '&' } else { '?' };
        let mut pages = Vec::new();
        for page in 1..=100 {
            let observation = self
                .get_observation(
                    access_token,
                    &format!("{url}{separator}per_page=100&page={page}"),
                )
                .await?;
            let count = observation.payload.as_array().map_or(0, Vec::len);
            pages.push(observation);
            if count < 100 {
                return Ok(pages);
            }
        }
        anyhow::bail!("GitHub pagination exceeded 100 pages")
    }

    pub async fn post_json(&self, access_token: &str, url: &str, body: &Value) -> Result<Value> {
        Ok(self
            .post_observation(access_token, url, body)
            .await?
            .payload)
    }

    pub async fn post_observation(
        &self,
        access_token: &str,
        url: &str,
        body: &Value,
    ) -> Result<GithubObservation> {
        let response = self
            .http
            .post(url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .bearer_auth(access_token)
            .json(body)
            .send()
            .await
            .context("call GitHub")?;
        let response = ensure_github_status(response)?;
        let headers = functional_headers(&response);
        Ok(GithubObservation {
            payload: response.json().await?,
            headers,
        })
    }

    pub async fn patch_json(&self, access_token: &str, url: &str, body: &Value) -> Result<Value> {
        let response = self
            .http
            .patch(url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .bearer_auth(access_token)
            .json(body)
            .send()
            .await
            .context("call GitHub")?;
        Ok(ensure_github_status(response)?.json().await?)
    }

    async fn request(&self, access_token: &str, url: &str) -> Result<reqwest::Response> {
        let response = self
            .http
            .get(url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .bearer_auth(access_token)
            .send()
            .await
            .context("call GitHub")?;
        ensure_github_status(response)
    }
}

fn ensure_github_status(response: reqwest::Response) -> Result<reqwest::Response> {
    let rate_limited = response.status() == StatusCode::TOO_MANY_REQUESTS
        || (response.status() == StatusCode::FORBIDDEN
            && response
                .headers()
                .get("x-ratelimit-remaining")
                .and_then(|value| value.to_str().ok())
                == Some("0"));
    if rate_limited {
        let retry_at = response
            .headers()
            .get("retry-after")
            .or_else(|| response.headers().get("x-ratelimit-reset"))
            .and_then(|value| value.to_str().ok())
            .unwrap_or("unknown");
        anyhow::bail!("GitHub rate limit exceeded; retry at {retry_at}");
    }
    Ok(response.error_for_status()?)
}

fn functional_headers(response: &reqwest::Response) -> Value {
    let mut headers = serde_json::Map::new();
    for name in [
        "etag",
        "last-modified",
        "x-github-request-id",
        "x-ratelimit-limit",
        "x-ratelimit-remaining",
        "x-ratelimit-reset",
        "retry-after",
    ] {
        if let Some(value) = response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
        {
            headers.insert(name.into(), Value::String(value.into()));
        }
    }
    Value::Object(headers)
}

#[derive(Serialize)]
struct TokenRequest<'a> {
    client_id: &'a str,
    client_secret: &'a str,
    code: &'a str,
}

#[derive(Serialize)]
struct RefreshTokenRequest<'a> {
    client_id: &'a str,
    client_secret: &'a str,
    grant_type: &'static str,
    refresh_token: &'a str,
}

pub struct RefreshedToken {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: Option<chrono::DateTime<Utc>>,
    pub refresh_expires_at: Option<chrono::DateTime<Utc>>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: Option<i64>,
    refresh_token: Option<String>,
    refresh_token_expires_in: Option<i64>,
}

#[derive(Deserialize)]
struct GithubUser {
    id: i64,
    login: String,
    name: Option<String>,
    avatar_url: Option<String>,
    bio: Option<String>,
    location: Option<String>,
    blog: Option<String>,
    company: Option<String>,
    followers: i64,
    following: i64,
    public_repos: i64,
    html_url: Option<String>,
}

#[derive(Serialize)]
struct AppClaims {
    iat: i64,
    exp: i64,
    iss: String,
}

#[derive(Deserialize)]
struct InstallationTokenResponse {
    token: String,
}
