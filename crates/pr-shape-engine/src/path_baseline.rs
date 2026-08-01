//! Frozen path-only control for the external-contract classifier.
//!
//! This intentionally simple classifier is a scientific baseline, not a
//! replacement for semantic assessment. Keeping it in the engine crate makes
//! experiment and product replays use the exact same implementation.

use schemars::JsonSchema;
use serde::Serialize;

use crate::{EngineResult, canonical_sha256};

pub const PATH_BASELINE_VERSION: &str = "path-contract-v0";

const EXCLUDED_SEGMENTS: [&str; 11] = [
    "test", "tests", "testing", "spec", "specs", "fixtures", "examples", "doc", "docs", "golden",
    "goldens",
];

const CONTRACT_SEGMENTS: [&str; 31] = [
    "api",
    "apis",
    "route",
    "routes",
    "controller",
    "controllers",
    "migration",
    "migrations",
    "schema",
    "schemas",
    "proto",
    "protos",
    "graphql",
    "openapi",
    "swagger",
    "config",
    "configs",
    "deploy",
    "deployment",
    "helm",
    "chart",
    "charts",
    "terraform",
    "k8s",
    "kubernetes",
    "auth",
    "security",
    "event",
    "events",
    "webhook",
    "webhooks",
];

const EXACT_MANIFESTS: [&str; 5] = [
    "cargo.toml",
    "go.mod",
    "go.work",
    "package.json",
    "pyproject.toml",
];

const CONTRACT_EXTENSIONS: [&str; 5] = ["proto", "graphql", "gql", "sql", "tf"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PathBaselinePolicy {
    pub version: &'static str,
    pub excluded_segments: &'static [&'static str],
    pub contract_segments: &'static [&'static str],
    pub exact_manifests: &'static [&'static str],
    pub contract_extensions: &'static [&'static str],
    pub requirements_manifest_pattern: &'static str,
    pub dockerfile_pattern: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PathBaselineDecision {
    pub external_contract_change: bool,
    pub matched_paths: Vec<String>,
}

pub fn path_baseline_policy() -> PathBaselinePolicy {
    PathBaselinePolicy {
        version: PATH_BASELINE_VERSION,
        excluded_segments: &EXCLUDED_SEGMENTS,
        contract_segments: &CONTRACT_SEGMENTS,
        exact_manifests: &EXACT_MANIFESTS,
        contract_extensions: &CONTRACT_EXTENSIONS,
        requirements_manifest_pattern: "requirements*.txt",
        dockerfile_pattern: "Dockerfile*",
    }
}

pub fn path_baseline_policy_sha256() -> EngineResult<String> {
    canonical_sha256(&path_baseline_policy())
}

pub fn classify_external_contract_paths<I, S>(paths: I) -> PathBaselineDecision
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut matched_paths: Vec<String> = paths
        .into_iter()
        .filter_map(|path| {
            let original = path.as_ref();
            path_is_contract_signal(original).then(|| original.to_owned())
        })
        .collect();
    matched_paths.sort();
    matched_paths.dedup();
    PathBaselineDecision {
        external_contract_change: !matched_paths.is_empty(),
        matched_paths,
    }
}

fn path_is_contract_signal(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let segments: Vec<&str> = lower
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    if segments
        .iter()
        .any(|segment| EXCLUDED_SEGMENTS.contains(segment))
    {
        return false;
    }
    if segments
        .iter()
        .any(|segment| CONTRACT_SEGMENTS.contains(segment))
    {
        return true;
    }
    let Some(file_name) = segments.last().copied() else {
        return false;
    };
    EXACT_MANIFESTS.contains(&file_name)
        || (file_name.starts_with("requirements") && file_name.ends_with(".txt"))
        || file_name.starts_with("dockerfile")
        || file_name
            .rsplit_once('.')
            .is_some_and(|(_, extension)| CONTRACT_EXTENSIONS.contains(&extension))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_contract_directories_and_manifests() {
        let decision =
            classify_external_contract_paths(["src/routes/users.rs", "Cargo.toml", "README.md"]);
        assert!(decision.external_contract_change);
        assert_eq!(
            decision.matched_paths,
            vec!["Cargo.toml", "src/routes/users.rs"]
        );
    }

    #[test]
    fn excludes_test_documentation_and_golden_trees() {
        let decision = classify_external_contract_paths([
            "tests/routes/users.rs",
            "docs/openapi/schema.yaml",
            "goldens/api/public.md",
        ]);
        assert!(!decision.external_contract_change);
        assert!(decision.matched_paths.is_empty());
    }

    #[test]
    fn recognizes_special_file_patterns_case_insensitively() {
        let decision = classify_external_contract_paths([
            "build/Dockerfile.release",
            "deps/requirements-dev.txt",
            "wire/service.PROTO",
        ]);
        assert_eq!(decision.matched_paths.len(), 3);
    }

    #[test]
    fn ignores_ordinary_implementation_paths() {
        let decision = classify_external_contract_paths([
            "src/domain/user.rs",
            "README.md",
            "assets/logo.svg",
        ]);
        assert!(!decision.external_contract_change);
    }

    #[test]
    fn policy_hash_is_frozen() {
        let Ok(hash) = path_baseline_policy_sha256() else {
            panic!("path baseline policy must serialize");
        };
        assert_eq!(
            hash,
            "489e022d9c143ca030d2931e6ba6e14c46a336d07680c8c4ba0313083c12e215"
        );
    }
}
