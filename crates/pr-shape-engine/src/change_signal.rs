//! High-recall deterministic candidates for consumer-effect synthesis.
//!
//! These candidates deliberately do not decide whether a PR changes an
//! external contract. They preserve exact changed lines for families the local
//! semantic extractor historically discarded before PR-level synthesis could
//! judge the consumer effect.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{PullRequestEvidence, Surface};

pub const CHANGE_SIGNAL_CONTRACT: &str = "pr-shape-change-signal-v3-dev1";

const MAX_EVIDENCE_LINES: usize = 24;
const MAX_LINE_CHARS: usize = 300;

#[derive(
    Clone, Copy, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum ChangeSignalKind {
    DependencyResolution,
    RuntimeBehavior,
    DiagnosticOrDocumentation,
    ReleaseArtifact,
    Automation,
    PersistedData,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
pub struct ChangeSignalCandidate {
    pub contract_version: String,
    pub candidate_id: String,
    pub surface: Surface,
    pub kind: ChangeSignalKind,
    pub files: Vec<String>,
    pub removed_lines: Vec<String>,
    pub added_lines: Vec<String>,
    pub rationale: String,
}

pub fn detect_change_signal_candidates(
    evidence: &PullRequestEvidence,
) -> Vec<ChangeSignalCandidate> {
    let mut signals: BTreeMap<(ChangeSignalKind, Surface), SignalAccumulator> = BTreeMap::new();
    for file in &evidence.files {
        let path = file.path.to_ascii_lowercase();
        if test_or_fixture_path(&path) {
            continue;
        }
        let Some(patch) = file
            .patch
            .as_deref()
            .filter(|patch| !patch.trim().is_empty())
        else {
            continue;
        };
        let (removed, added) = changed_lines(patch);
        if removed.is_empty() && added.is_empty() {
            continue;
        }

        if dependency_lockfile(&path) {
            add_signal(
                &mut signals,
                ChangeSignalKind::DependencyResolution,
                Surface::Dependency,
                &file.path,
                &removed,
                &added,
            );
        }

        if source_file(&path)
            && !documentation_path(&path)
            && !example_path(&path)
            && executable_lines_present(&removed, &added)
        {
            add_signal(
                &mut signals,
                ChangeSignalKind::RuntimeBehavior,
                Surface::PublicApi,
                &file.path,
                &removed,
                &added,
            );
        }

        if source_file(&path)
            && !documentation_path(&path)
            && !example_path(&path)
            && diagnostic_change(&path, &removed, &added)
        {
            add_signal(
                &mut signals,
                ChangeSignalKind::DiagnosticOrDocumentation,
                diagnostic_surface(&path),
                &file.path,
                &removed,
                &added,
            );
        }

        if !dependency_lockfile(&path) && release_artifact_change(&path, &removed, &added) {
            add_signal(
                &mut signals,
                ChangeSignalKind::ReleaseArtifact,
                Surface::PublicApi,
                &file.path,
                &removed,
                &added,
            );
        }

        if automation_path(&path) {
            add_signal(
                &mut signals,
                ChangeSignalKind::Automation,
                Surface::Deployment,
                &file.path,
                &removed,
                &added,
            );
        }

        if persisted_data_change(&path, &removed, &added) {
            add_signal(
                &mut signals,
                ChangeSignalKind::PersistedData,
                Surface::Database,
                &file.path,
                &removed,
                &added,
            );
        }
    }

    signals
        .into_iter()
        .map(|((kind, surface), accumulator)| accumulator.finish(kind, surface))
        .collect()
}

fn add_signal(
    signals: &mut BTreeMap<(ChangeSignalKind, Surface), SignalAccumulator>,
    kind: ChangeSignalKind,
    surface: Surface,
    path: &str,
    removed: &[String],
    added: &[String],
) {
    signals
        .entry((kind, surface))
        .or_default()
        .add(path, removed, added);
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

    fn finish(self, kind: ChangeSignalKind, surface: Surface) -> ChangeSignalCandidate {
        ChangeSignalCandidate {
            contract_version: CHANGE_SIGNAL_CONTRACT.into(),
            candidate_id: candidate_id(kind, surface).into(),
            surface,
            kind,
            files: self.files.into_iter().collect(),
            removed_lines: self.removed_lines.into_iter().collect(),
            added_lines: self.added_lines.into_iter().collect(),
            rationale: rationale(kind).into(),
        }
    }
}

fn candidate_id(kind: ChangeSignalKind, surface: Surface) -> &'static str {
    match (kind, surface) {
        (ChangeSignalKind::DependencyResolution, _) => "R:DEPENDENCY_RESOLUTION",
        (ChangeSignalKind::RuntimeBehavior, _) => "R:RUNTIME_BEHAVIOR",
        (ChangeSignalKind::DiagnosticOrDocumentation, Surface::Cli) => "R:CLI_DIAGNOSTIC",
        (ChangeSignalKind::DiagnosticOrDocumentation, _) => "R:USER_DIAGNOSTIC_OR_DOCUMENTATION",
        (ChangeSignalKind::ReleaseArtifact, _) => "R:RELEASE_ARTIFACT",
        (ChangeSignalKind::Automation, _) => "R:AUTOMATION",
        (ChangeSignalKind::PersistedData, _) => "R:PERSISTED_DATA",
    }
}

fn rationale(kind: ChangeSignalKind) -> &'static str {
    match kind {
        ChangeSignalKind::DependencyResolution => {
            "A resolved dependency changed. Lockfile presence is not an external effect; synthesis must prove a shipped runtime or compatibility outcome from the supplied PR evidence."
        }
        ChangeSignalKind::RuntimeBehavior => {
            "Executable source lines changed outside tests. Private code is not automatically external; synthesis must prove a changed returned, rendered, persisted, logged, generated, or otherwise consumed outcome."
        }
        ChangeSignalKind::DiagnosticOrDocumentation => {
            "A shipped diagnostic, message, URL, or documentation destination may have changed. Synthesis must identify the actual recipient and current observable outcome."
        }
        ChangeSignalKind::ReleaseArtifact => {
            "Version or release-artifact evidence changed. Repository bookkeeping is not external; synthesis must prove that the changed artifact is itself published or consumed."
        }
        ChangeSignalKind::Automation => {
            "Automation changed. Validation-only CI is repository maintenance; synthesis must prove an externally observed side effect such as publication, deployment, or contributor interaction."
        }
        ChangeSignalKind::PersistedData => {
            "Model, schema, serialization, or migration-shaped lines changed. Synthesis must prove a persisted or externally serialized outcome rather than a local declaration."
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

fn source_file(path: &str) -> bool {
    [
        ".rs", ".go", ".py", ".rb", ".java", ".kt", ".scala", ".cs", ".php", ".c", ".cc", ".cpp",
        ".h", ".hpp", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".swift",
    ]
    .iter()
    .any(|extension| path.ends_with(extension))
}

fn dependency_lockfile(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    [
        "cargo.lock",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "uv.lock",
        "gemfile.lock",
        "go.sum",
        "composer.lock",
        "mix.lock",
    ]
    .contains(&file)
}

fn test_or_fixture_path(path: &str) -> bool {
    path.split('/').any(|segment| {
        matches!(
            segment,
            "test"
                | "tests"
                | "testing"
                | "spec"
                | "specs"
                | "__tests__"
                | "fixtures"
                | "testdata"
                | "golden"
                | "goldens"
        )
    })
}

fn documentation_path(path: &str) -> bool {
    path.split('/')
        .any(|segment| matches!(segment, "doc" | "docs" | "documentation"))
        || [".md", ".mdx", ".rst", ".adoc", ".asciidoc"]
            .iter()
            .any(|extension| path.ends_with(extension))
}

fn example_path(path: &str) -> bool {
    path.split('/')
        .any(|segment| matches!(segment, "example" | "examples" | "demo" | "demos"))
}

fn executable_lines_present(removed: &[String], added: &[String]) -> bool {
    removed.iter().chain(added).any(|line| {
        let line = line.trim_start();
        !(line.starts_with("//")
            || line.starts_with("/*")
            || line.starts_with('*')
            || line.starts_with("*/")
            || (line.starts_with("# ") && !line.starts_with("#![")))
    })
}

fn diagnostic_change(path: &str, removed: &[String], added: &[String]) -> bool {
    let path_signal = [
        "error",
        "diagnostic",
        "message",
        "warning",
        "errors-data",
        "exception",
    ]
    .iter()
    .any(|signal| path.contains(signal));
    path_signal
        || removed.iter().chain(added).any(|line| {
            let lower = line.to_ascii_lowercase();
            [
                "abort!(", "bail!(", "panic!(", "error!(", "warn!(", "stderr", "stdout",
                "message:", "hint:", "http://", "https://",
            ]
            .iter()
            .any(|signal| lower.contains(signal))
        })
}

fn diagnostic_surface(path: &str) -> Surface {
    if ["cli", "command", "clap", "argparse"]
        .iter()
        .any(|signal| path.contains(signal))
    {
        Surface::Cli
    } else {
        Surface::PublicApi
    }
}

fn release_artifact_change(path: &str, removed: &[String], added: &[String]) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    let version_source = [
        "version.rs",
        "version.go",
        "version.py",
        "version.ts",
        "version.js",
    ]
    .contains(&file);
    version_source
        || removed.iter().chain(added).any(|line| {
            let lower = line.to_ascii_lowercase();
            (lower.contains("version") || lower.contains("__version__"))
                && (lower.contains("const")
                    || lower.contains("static")
                    || lower.contains('=')
                    || lower.contains("release"))
        })
}

fn automation_path(path: &str) -> bool {
    path.starts_with(".github/workflows/")
        || path.contains("/.github/workflows/")
        || path.starts_with("scripts/")
        || path.contains("/scripts/")
        || path.ends_with(".github/action.yml")
        || path.ends_with(".github/action.yaml")
}

fn persisted_data_change(path: &str, removed: &[String], added: &[String]) -> bool {
    let path_signal = [
        "migration",
        "schema",
        "model",
        "entity",
        "serializer",
        "serialization",
    ]
    .iter()
    .any(|signal| path.contains(signal));
    path_signal
        && removed.iter().chain(added).any(|line| {
            let lower = line.to_ascii_lowercase();
            [
                "field",
                "column",
                "table",
                "serialize",
                "json",
                "nullable",
                "required",
                "default",
            ]
            .iter()
            .any(|signal| lower.contains(signal))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CoordinationEvidence, EvidenceCompleteness, FileEvidence, PullRequestStats};

    #[test]
    fn recovers_every_historical_zero_candidate_family_without_deciding_externality() {
        let cases = [
            ("Cargo.lock", "-version = \"1\"\n+version = \"2\""),
            (
                "src/walk.rs",
                "-left.iter().rev()\n+right.iter().chain(left.iter())",
            ),
            (
                "clap_derive/src/attr.rs",
                "-\"string litersl\"\n+\"string literals\"",
            ),
            (
                "version.go",
                "-const Version = \"v1.8.1\"\n+const Version = \"v1.8.2\"",
            ),
            (
                "apps/hooks/use-mobile.ts",
                "-window.innerWidth\n+globalThis.innerWidth",
            ),
            (
                "packages/core/errors-data.ts",
                "-hint: 'https://docs/old'\n+hint: 'https://docs/new'",
            ),
        ];
        for (path, patch) in cases {
            let candidates = detect_change_signal_candidates(&evidence(vec![file(path, patch)]));
            assert!(!candidates.is_empty(), "{path}");
            assert!(candidates.iter().all(|candidate| {
                !candidate.removed_lines.is_empty() || !candidate.added_lines.is_empty()
            }));
        }
    }

    #[test]
    fn ignores_test_only_and_patchless_changes() {
        let mut patchless = file("src/main.rs", "");
        patchless.patch = None;
        let candidates = detect_change_signal_candidates(&evidence(vec![
            file("tests/main_test.rs", "-old\n+new"),
            patchless,
        ]));
        assert!(candidates.is_empty());
    }

    #[test]
    fn ignores_documentation_examples_and_comment_only_source_changes() {
        let candidates = detect_change_signal_candidates(&evidence(vec![
            file("README.md", "-https://old.example\n+https://new.example"),
            file(
                "examples/error-handling/src/main.rs",
                "-println!(\"old\")\n+println!(\"new\")",
            ),
            file("src/lib.rs", "-/// old public docs\n+/// new public docs"),
            file("CHANGELOG.md", "+## Version 2"),
        ]));
        assert!(candidates.is_empty());
    }

    #[test]
    fn keeps_executable_diagnostics_and_version_assignments() {
        let candidates = detect_change_signal_candidates(&evidence(vec![
            file(
                "src/errors.rs",
                "-bail!(\"old diagnostic\")\n+bail!(\"new diagnostic\")",
            ),
            file(
                ".vivendi/export-variables",
                "-METABASE_VERSION=\"1\"\n+METABASE_VERSION=\"2\"",
            ),
        ]));
        assert!(
            candidates
                .iter()
                .any(|candidate| candidate.kind == ChangeSignalKind::DiagnosticOrDocumentation)
        );
        assert!(
            candidates
                .iter()
                .any(|candidate| candidate.kind == ChangeSignalKind::ReleaseArtifact)
        );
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
