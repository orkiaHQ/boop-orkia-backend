use axum::{Json, http::StatusCode, response::IntoResponse};
use orkia_domain::OrkiaError;
use serde::Serialize;

#[derive(Debug)]
pub struct ApiError(pub OrkiaError);

#[derive(Serialize)]
struct Problem {
    r#type: &'static str,
    title: &'static str,
    status: u16,
    detail: String,
}

impl From<OrkiaError> for ApiError {
    fn from(value: OrkiaError) -> Self {
        Self(value)
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(value: anyhow::Error) -> Self {
        Self(OrkiaError::internal(value))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        let (status, title, kind) = match &self.0 {
            OrkiaError::NotFound => (StatusCode::NOT_FOUND, "Not found", "not-found"),
            OrkiaError::Unauthorized => (StatusCode::UNAUTHORIZED, "Unauthorized", "unauthorized"),
            OrkiaError::Forbidden => (StatusCode::FORBIDDEN, "Forbidden", "forbidden"),
            OrkiaError::Conflict => (StatusCode::CONFLICT, "Conflict", "conflict"),
            OrkiaError::Validation(_) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "Invalid request",
                "validation",
            ),
            OrkiaError::Unavailable(_) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "Dependency unavailable",
                "unavailable",
            ),
            OrkiaError::Internal(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
                "internal",
            ),
        };
        let detail = if status == StatusCode::INTERNAL_SERVER_ERROR {
            tracing::error!(error = %self.0, "request failed");
            "The request could not be completed".to_owned()
        } else {
            self.0.to_string()
        };
        (
            status,
            [(axum::http::header::CONTENT_TYPE, "application/problem+json")],
            Json(Problem {
                r#type: match kind {
                    "not-found" => "https://orkia.dev/problems/not-found",
                    "unauthorized" => "https://orkia.dev/problems/unauthorized",
                    "forbidden" => "https://orkia.dev/problems/forbidden",
                    "conflict" => "https://orkia.dev/problems/conflict",
                    "validation" => "https://orkia.dev/problems/validation",
                    "unavailable" => "https://orkia.dev/problems/unavailable",
                    _ => "https://orkia.dev/problems/internal",
                },
                title,
                status: status.as_u16(),
                detail,
            }),
        )
            .into_response()
    }
}
