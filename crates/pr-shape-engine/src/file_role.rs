//! Deterministic file-role policy used by evidence-adequacy measurements.
//!
//! This is intentionally path based and versioned. It does not infer whether a
//! test is good; it only distinguishes implementation, test evidence, and
//! documentation that has no runtime test obligation.

use serde::{Deserialize, Serialize};

pub const FILE_ROLE_POLICY_VERSION: &str = "file-role-v1";

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileRole {
    Implementation,
    Test,
    NonRuntime,
}

pub fn classify_file_role(path: &str) -> FileRole {
    let lower = path.to_ascii_lowercase();
    let segments: Vec<_> = lower
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    let file_name = segments.last().copied().unwrap_or_default();
    let original_file_name = path.rsplit('/').next().unwrap_or_default();
    let test_segment = segments.iter().any(|segment| {
        matches!(
            *segment,
            "test" | "tests" | "testing" | "spec" | "specs" | "__tests__" | "testdata" | "fixtures"
        )
    });
    let test_name = [
        ".test.", ".tests.", ".spec.", ".specs.", "_test.", "_tests.", "_spec.", "_specs.",
        "-test.", "-tests.", "-spec.", "-specs.",
    ]
    .iter()
    .any(|pattern| file_name.contains(pattern))
        || file_name.starts_with("test_")
        || file_name.starts_with("spec_")
        || original_file_name
            .rsplit_once('.')
            .is_some_and(|(stem, extension)| {
                matches!(extension, "java" | "kt" | "scala" | "cs" | "php")
                    && (stem.ends_with("Test") || stem.ends_with("Tests"))
            });
    if test_segment || test_name {
        return FileRole::Test;
    }
    let documentation_segment = segments
        .iter()
        .any(|segment| matches!(*segment, "doc" | "docs" | "documentation"));
    let documentation_name = [".md", ".mdx", ".rst", ".adoc", ".asciidoc"]
        .iter()
        .any(|extension| file_name.ends_with(extension))
        || matches!(
            file_name,
            "readme" | "license" | "licence" | "changelog" | "contributing"
        );
    if documentation_segment || documentation_name {
        FileRole::NonRuntime
    } else {
        FileRole::Implementation
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_common_test_conventions() {
        for path in [
            "pkg/server/server_test.go",
            "src/UserServiceTest.java",
            "spec/models/user_spec.rb",
            "integration/error-boundary-test.ts",
            "testdata/golden.json",
        ] {
            assert_eq!(classify_file_role(path), FileRole::Test, "{path}");
        }
    }

    #[test]
    fn separates_documentation_from_implementation() {
        for path in ["docs/api.md", "README.mdx"] {
            assert_eq!(classify_file_role(path), FileRole::NonRuntime, "{path}");
        }
        assert_eq!(
            classify_file_role("src/server.rs"),
            FileRole::Implementation
        );
    }
}
