//! Deterministic dependency and toolchain candidates for semantic synthesis.
//!
//! These signals are evidence, never final external-contract decisions. A
//! semantic synthesis stage must still establish consumer visibility.

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{PullRequestEvidence, Surface};

pub const MANIFEST_SIGNAL_CONTRACT: &str = "pr-shape-manifest-signal-v1";

const MAX_EVIDENCE_LINES: usize = 24;
const MAX_LINE_CHARS: usize = 300;

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
pub struct ManifestSignalCandidate {
    pub contract_version: String,
    pub candidate_id: String,
    pub surface: Surface,
    pub files: Vec<String>,
    pub removed_lines: Vec<String>,
    pub added_lines: Vec<String>,
    pub rationale: String,
}

pub fn detect_manifest_signal_candidates(
    evidence: &PullRequestEvidence,
) -> Vec<ManifestSignalCandidate> {
    let mut dependency = SignalAccumulator::default();
    let mut toolchain = SignalAccumulator::default();
    for file in &evidence.files {
        if excluded_path(&file.path) {
            continue;
        }
        let Some(patch) = file
            .patch
            .as_deref()
            .filter(|patch| !patch.trim().is_empty())
        else {
            continue;
        };
        let manifest = dependency_manifest(&file.path);
        let exact_toolchain = toolchain_manifest(&file.path);
        if !manifest && !exact_toolchain {
            continue;
        }
        let (removed, added) = changed_lines(patch);
        if removed.is_empty() && added.is_empty() {
            continue;
        }
        if manifest {
            dependency.add(&file.path, &removed, &added);
        }
        if exact_toolchain || patch_has_toolchain_delta(&removed, &added) {
            toolchain.add(&file.path, &removed, &added);
        }
    }

    let mut candidates = Vec::new();
    if !dependency.files.is_empty() {
        candidates.push(dependency.finish(
            "M:DEPENDENCY",
            Surface::Dependency,
            "Changed dependency or package manifest; semantic synthesis must determine whether the resolved requirement or published integration contract is observable outside the changed implementation unit.",
        ));
    }
    if !toolchain.files.is_empty() {
        candidates.push(toolchain.finish(
            "M:PLATFORM_TOOLCHAIN_COMPATIBILITY",
            Surface::PlatformToolchainCompatibility,
            "Changed toolchain, runtime, language edition, engine, or supported-version evidence; semantic synthesis must determine whether consumer compatibility changes.",
        ));
    }
    candidates
}

#[derive(Default)]
struct SignalAccumulator {
    files: BTreeSet<String>,
    removed_lines: BTreeSet<String>,
    added_lines: BTreeSet<String>,
}

impl SignalAccumulator {
    fn add(&mut self, path: &str, removed: &[String], added: &[String]) {
        self.files.insert(path.into());
        add_bounded(&mut self.removed_lines, path, removed);
        add_bounded(&mut self.added_lines, path, added);
    }

    fn finish(
        self,
        candidate_id: &str,
        surface: Surface,
        rationale: &str,
    ) -> ManifestSignalCandidate {
        ManifestSignalCandidate {
            contract_version: MANIFEST_SIGNAL_CONTRACT.into(),
            candidate_id: candidate_id.into(),
            surface,
            files: self.files.into_iter().collect(),
            removed_lines: self.removed_lines.into_iter().collect(),
            added_lines: self.added_lines.into_iter().collect(),
            rationale: rationale.into(),
        }
    }
}

fn add_bounded(target: &mut BTreeSet<String>, path: &str, lines: &[String]) {
    for line in lines {
        if target.len() >= MAX_EVIDENCE_LINES {
            break;
        }
        target.insert(format!("{path}: {line}"));
    }
}

fn changed_lines(patch: &str) -> (Vec<String>, Vec<String>) {
    let mut removed = Vec::new();
    let mut added = Vec::new();
    for line in patch.lines() {
        if let Some(value) = line.strip_prefix('-').filter(|_| !line.starts_with("---")) {
            push_line(&mut removed, value);
        } else if let Some(value) = line.strip_prefix('+').filter(|_| !line.starts_with("+++")) {
            push_line(&mut added, value);
        }
    }
    (removed, added)
}

fn push_line(target: &mut Vec<String>, value: &str) {
    let value = value.trim();
    if value.is_empty() || target.len() >= MAX_EVIDENCE_LINES {
        return;
    }
    target.push(value.chars().take(MAX_LINE_CHARS).collect());
}

fn excluded_path(path: &str) -> bool {
    path.to_ascii_lowercase()
        .split('/')
        .filter(|segment| !segment.is_empty())
        .any(|segment| {
            [
                "test", "tests", "testing", "spec", "specs", "fixtures", "examples", "doc", "docs",
                "golden", "goldens",
            ]
            .contains(&segment)
        })
}

fn dependency_manifest(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let file = lower.rsplit('/').next().unwrap_or(lower.as_str());
    [
        "cargo.toml",
        "go.mod",
        "go.work",
        "package.json",
        "pyproject.toml",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "composer.json",
        "gemfile",
        "mix.exs",
    ]
    .contains(&file)
        || (file.starts_with("requirements") && file.ends_with(".txt"))
}

fn toolchain_manifest(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let file = lower.rsplit('/').next().unwrap_or(lower.as_str());
    ["rust-toolchain", "rust-toolchain.toml", ".tool-versions"].contains(&file)
}

fn patch_has_toolchain_delta(removed: &[String], added: &[String]) -> bool {
    removed.iter().chain(added).any(|line| {
        let lower = line.to_ascii_lowercase();
        [
            "rust-version",
            "rust_version",
            "rustversion",
            "toolchain",
            "msrv",
            "edition",
            "engines",
            "requires-python",
            "python_requires",
            "go 1.",
        ]
        .iter()
        .any(|pattern| lower.contains(pattern))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CoordinationEvidence, EvidenceCompleteness, FileEvidence, PullRequestStats};

    #[test]
    fn emits_dependency_and_toolchain_candidates_with_bounded_evidence() {
        let evidence = evidence(vec![file(
            "crates/core/Cargo.toml",
            "@@ -1,2 +1,2 @@\n-rust-version = \"1.75\"\n+rust-version = \"1.81\"\n-foo = \"1\"\n+foo = \"2\"",
        )]);
        let candidates = detect_manifest_signal_candidates(&evidence);
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].candidate_id, "M:DEPENDENCY");
        assert_eq!(
            candidates[1].candidate_id,
            "M:PLATFORM_TOOLCHAIN_COMPATIBILITY"
        );
        assert!(candidates.iter().all(|candidate| {
            candidate.added_lines.len() <= MAX_EVIDENCE_LINES
                && candidate.removed_lines.len() <= MAX_EVIDENCE_LINES
        }));
    }

    #[test]
    fn ignores_lockfiles_test_manifests_and_missing_patches() {
        let mut missing_patch = file("package.json", "");
        missing_patch.patch = None;
        let evidence = evidence(vec![
            file("Cargo.lock", "@@\n-foo\n+bar"),
            file(
                "tests/fixture/package.json",
                "@@\n-\"x\": \"1\"\n+\"x\": \"2\"",
            ),
            missing_patch,
        ]);
        assert!(detect_manifest_signal_candidates(&evidence).is_empty());
    }

    fn evidence(files: Vec<FileEvidence>) -> PullRequestEvidence {
        PullRequestEvidence {
            contract_version: "test".into(),
            id: "repo#1".into(),
            repository: "repo".into(),
            number: 1,
            head_sha: "sha".into(),
            title: "title".into(),
            body: String::new(),
            author_is_bot: Some(false),
            stats: PullRequestStats::default(),
            files,
            commits: Vec::new(),
            checks: Vec::new(),
            linked_issues: Vec::new(),
            coordination: CoordinationEvidence::default(),
            reach: Default::default(),
            completeness: EvidenceCompleteness::default(),
        }
    }

    fn file(path: &str, patch: &str) -> FileEvidence {
        FileEvidence {
            path: path.into(),
            additions: None,
            deletions: None,
            change_type: Some("MODIFIED".into()),
            patch: Some(patch.into()),
        }
    }
}
