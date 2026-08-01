use thiserror::Error;

pub type EngineResult<T> = Result<T, EngineError>;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("invalid evidence: {0}")]
    InvalidEvidence(String),
    #[error("repository baseline cannot be empty")]
    EmptyBaseline,
    #[error("serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
}
