//! Deterministic, product-ready core for PR Shape v2.
//!
//! Collectors and LLM clients live outside this crate. They provide versioned
//! evidence and typed semantic assessments; this crate owns replayable feature,
//! baseline, and shape contracts.

mod analysis;
mod baseline;
mod breaking_guard;
mod canonical;
mod change_signal;
mod change_signal_guard;
mod chunking;
mod error;
mod features;
mod file_role;
mod manifest_signal;
mod model;
mod path_baseline;
mod primary_positive_proof;
mod semantic;
mod shape;
mod synthesis;

pub use analysis::{V1ErrorAnalysis, analyze_v1_errors};
pub use baseline::{BaselineBuilder, empirical_percentile};
pub use breaking_guard::*;
pub use canonical::{canonical_json_bytes, canonical_sha256};
pub use change_signal::*;
pub use change_signal_guard::*;
pub use chunking::*;
pub use error::{EngineError, EngineResult};
pub use features::{FeatureExtractor, module_key};
pub use file_role::*;
pub use manifest_signal::*;
pub use model::*;
pub use path_baseline::*;
pub use primary_positive_proof::*;
pub use semantic::*;
pub use shape::*;
pub use synthesis::*;
