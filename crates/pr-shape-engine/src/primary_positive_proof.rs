//! Deterministic proof gate for positive primary-classifier decisions.
//!
//! The classifier remains responsible for semantic extraction. This gate only
//! recognizes narrow repository-maintenance families for which the supplied
//! patch does not establish a product or operational contract delta. A
//! positive in one of those families abstains; it is never rewritten as a
//! negative.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{FileEvidence, PullRequestEvidence};

pub const PRIMARY_POSITIVE_PROOF_CONTRACT: &str = "pr-shape-primary-positive-proof-v4";

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
pub struct PrimaryPositiveProofDecision {
    pub contract_version: String,
    pub decision: Option<bool>,
    pub reason: String,
}

pub fn guard_primary_external_contract_decision(
    evidence: &PullRequestEvidence,
    decision: Option<bool>,
) -> PrimaryPositiveProofDecision {
    match decision {
        None => abstain("primary_decision_missing"),
        Some(false) => retain(false),
        Some(true) => {
            let reason = maintenance_only_reason(evidence);
            match reason {
                Some(reason) => abstain(reason),
                None => retain(true),
            }
        }
    }
}

pub fn maintenance_only_reason(evidence: &PullRequestEvidence) -> Option<&'static str> {
    if issue_template_only(&evidence.files) {
        return Some("issue_template_only_requires_review");
    }
    if ci_runtime_matrix_only(&evidence.files) {
        return Some("ci_runtime_matrix_only_requires_review");
    }
    if workflow_read_permissions_only(&evidence.files) {
        return Some("workflow_read_permissions_only_requires_review");
    }
    if workflow_tool_version_pin_only(&evidence.files) {
        return Some("workflow_tool_version_pin_only_requires_review");
    }
    if storybook_fixture_only(&evidence.files) {
        return Some("storybook_fixture_only_requires_review");
    }
    if example_manifest_only(&evidence.files) {
        return Some("example_manifest_only_requires_review");
    }
    if release_bookkeeping_only(evidence) {
        return Some("release_bookkeeping_only_requires_review");
    }
    if distributed_documentation_spelling_only(&evidence.files) {
        return Some("distributed_documentation_spelling_only_requires_review");
    }
    if mechanical_pin_projection_refactor_only(&evidence.files) {
        return Some("mechanical_pin_projection_refactor_only_requires_review");
    }
    if go_default_int_interface_guard_only(&evidence.files) {
        return Some("go_default_int_interface_guard_only_requires_review");
    }
    None
}

fn retain(decision: bool) -> PrimaryPositiveProofDecision {
    PrimaryPositiveProofDecision {
        contract_version: PRIMARY_POSITIVE_PROOF_CONTRACT.into(),
        decision: Some(decision),
        reason: "primary_decision_has_no_maintenance_only_exclusion".into(),
    }
}

fn abstain(reason: &str) -> PrimaryPositiveProofDecision {
    PrimaryPositiveProofDecision {
        contract_version: PRIMARY_POSITIVE_PROOF_CONTRACT.into(),
        decision: None,
        reason: reason.into(),
    }
}

fn issue_template_only(files: &[FileEvidence]) -> bool {
    non_empty_all(files, |file| {
        let path = normalized_path(&file.path);
        path.starts_with(".github/issue_template/") || path.contains("/.github/issue_template/")
    })
}

fn ci_runtime_matrix_only(files: &[FileEvidence]) -> bool {
    non_empty_all(files, |file| {
        let path = normalized_path(&file.path);
        let eligible_path = matches!(
            filename(&path),
            "appveyor.yml" | "appveyor.yaml" | ".travis.yml"
        ) || path.starts_with(".github/workflows/ci.")
            || path.contains("/.github/workflows/ci.");
        eligible_path && {
            let lines = meaningful_changed_lines(file);
            !lines.is_empty()
                && lines
                    .iter()
                    .all(|line| line.to_ascii_lowercase().contains("node"))
        }
    })
}

fn workflow_read_permissions_only(files: &[FileEvidence]) -> bool {
    non_empty_all(files, |file| {
        is_workflow(&file.path) && {
            let lines = meaningful_changed_lines(file);
            !lines.is_empty()
                && lines.iter().all(|line| {
                    matches!(
                        line.trim().to_ascii_lowercase().as_str(),
                        "permissions:" | "contents: read"
                    )
                })
        }
    })
}

fn workflow_tool_version_pin_only(files: &[FileEvidence]) -> bool {
    non_empty_all(files, |file| {
        if !is_workflow(&file.path) {
            return false;
        }
        let (removed, added) = changed_line_sides(file);
        !removed.is_empty()
            && removed.len() == added.len()
            && removed.iter().chain(added.iter()).any(|line| {
                let lower = line.to_ascii_lowercase();
                lower.contains("install") && lower.contains("version")
            })
            && normalized_version_lines(&removed) == normalized_version_lines(&added)
    })
}

fn storybook_fixture_only(files: &[FileEvidence]) -> bool {
    if files.is_empty()
        || !files
            .iter()
            .any(|file| filename(&normalized_path(&file.path)).contains(".stories."))
    {
        return false;
    }
    files.iter().all(|file| {
        let path = normalized_path(&file.path);
        filename(&path).contains(".stories.")
            || path.starts_with(".storybook/")
            || path.contains("/.storybook/")
            || path.starts_with("code/ui/blocks/src/examples/")
            || path.contains("/code/ui/blocks/src/examples/")
    })
}

fn example_manifest_only(files: &[FileEvidence]) -> bool {
    non_empty_all(files, |file| {
        let path = normalized_path(&file.path);
        has_segment(&path, "example") || has_segment(&path, "examples")
    }) && files.iter().all(|file| {
        matches!(
            filename(&normalized_path(&file.path)),
            "cargo.toml"
                | "package.json"
                | "package-lock.json"
                | "requirements.txt"
                | "pyproject.toml"
        )
    })
}

fn release_bookkeeping_only(evidence: &PullRequestEvidence) -> bool {
    if evidence.files.is_empty()
        || !evidence.title.to_ascii_lowercase().contains("release")
        || !evidence.files.iter().any(|file| is_changelog(&file.path))
        || !evidence.files.iter().any(|file| is_manifest(&file.path))
    {
        return false;
    }
    evidence.files.iter().all(|file| {
        if is_changelog(&file.path) {
            let (removed, added) = changed_line_sides(file);
            return !removed.is_empty() || !added.is_empty();
        }
        let lines = meaningful_changed_lines(file);
        if lines.is_empty() {
            return false;
        }
        if is_manifest(&file.path) {
            return lines.iter().all(|line| {
                let lower = line.to_ascii_lowercase();
                lower.contains("version") || lower.contains("docs.rs")
            });
        }
        lines.iter().all(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("docs.rs") || lower.contains("html_root_url")
        })
    })
}

fn distributed_documentation_spelling_only(files: &[FileEvidence]) -> bool {
    if files.len() < 10 {
        return false;
    }
    let mut changed_pairs = 0;
    let mut diagnostic_string_pairs = 0;
    for file in files {
        let (removed, added) = changed_line_sides(file);
        if removed.is_empty() || removed.len() != added.len() {
            return false;
        }
        for (before, after) in removed.iter().zip(&added) {
            if !spelling_only_pair(before, after) {
                return false;
            }
            if !documentation_like_line(&file.path, before)
                || !documentation_like_line(&file.path, after)
            {
                if !quoted_string_line(before) || !quoted_string_line(after) {
                    return false;
                }
                diagnostic_string_pairs += 1;
            }
            changed_pairs += 1;
        }
    }
    changed_pairs >= 20 && diagnostic_string_pairs <= 1
}

fn mechanical_pin_projection_refactor_only(files: &[FileEvidence]) -> bool {
    if files.len() < 2
        || files
            .iter()
            .filter(|file| filename(&normalized_path(&file.path)) == "cargo.toml")
            .count()
            != 1
        || !files
            .iter()
            .any(|file| normalized_path(&file.path).ends_with(".rs"))
        || files.iter().any(|file| {
            let path = normalized_path(&file.path);
            filename(&path) != "cargo.toml" && !path.ends_with(".rs")
        })
    {
        return false;
    }

    let mut saw_manifest_feature_addition = false;
    let mut saw_projection_macro = false;
    let mut saw_projection_binding = false;
    let mut saw_manual_unpin_removal = false;
    for file in files {
        let (removed, added) = changed_line_sides(file);
        if filename(&normalized_path(&file.path)) == "cargo.toml" {
            if removed.len() != 1 || added.len() != 1 {
                return false;
            }
            let added_without_pin_project = added[0]
                .replace(", \"pin-project-lite\"", "")
                .replace("\"pin-project-lite\", ", "");
            if added_without_pin_project != removed[0] || !added[0].contains("\"pin-project-lite\"")
            {
                return false;
            }
            saw_manifest_feature_addition = true;
            continue;
        }

        saw_projection_macro |= added
            .iter()
            .any(|line| line.contains("pin_project_lite::pin_project!"));
        saw_projection_binding |= added
            .iter()
            .any(|line| line.contains("let this = self.project()"));
        saw_manual_unpin_removal |= removed
            .iter()
            .any(|line| line.contains("impl") && line.contains("Unpin for"));
        if normalized_pin_projection_lines(&removed) != normalized_pin_projection_lines(&added) {
            return false;
        }
    }
    saw_manifest_feature_addition
        && saw_projection_macro
        && saw_projection_binding
        && saw_manual_unpin_removal
}

fn go_default_int_interface_guard_only(files: &[FileEvidence]) -> bool {
    if files.len() != 1 || !normalized_path(&files[0].path).ends_with(".go") {
        return false;
    }
    let (removed, added) = changed_line_sides(&files[0]);
    if removed.len() != 1 || added.len() != 1 {
        return false;
    }
    let removed = normalized_space(&removed[0]);
    let tokens = removed.split_whitespace().collect::<Vec<_>>();
    if tokens.len() != 5
        || tokens[0] != "if"
        || tokens[2] != "=="
        || tokens[3].parse::<i64>().is_err()
        || tokens[4] != "{"
        || !go_identifier(tokens[1])
    {
        return false;
    }
    normalized_space(&added[0])
        == format!(
            "if _, ok := {}.(int); ok && {} == {} {{",
            tokens[1], tokens[1], tokens[3]
        )
}

fn normalized_space(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn go_identifier(value: &str) -> bool {
    let mut characters = value.chars();
    characters
        .next()
        .is_some_and(|character| character == '_' || character.is_ascii_alphabetic())
        && characters.all(|character| character == '_' || character.is_ascii_alphanumeric())
}

fn normalized_pin_projection_lines(lines: &[String]) -> Vec<String> {
    let mut result = lines
        .iter()
        .filter_map(|line| {
            let trimmed = line.trim();
            if matches!(trimmed, "{" | "}")
                || trimmed.contains("pin_project_lite::pin_project!")
                || trimmed.contains("let this = self.project()")
                || trimmed.to_ascii_lowercase().starts_with("// safety:")
                || (trimmed.contains("impl")
                    && trimmed.contains("Unpin for")
                    && trimmed.ends_with("{}"))
            {
                return None;
            }
            Some(
                trimmed
                    .replace("this.", "self.")
                    .replace("match this", "match self")
                    .replace("mut self: Pin<&mut Self>", "self: Pin<&mut Self>"),
            )
        })
        .collect::<Vec<_>>();
    result.sort();
    result
}

fn documentation_like_line(path: &str, line: &str) -> bool {
    let path = normalized_path(path);
    let documentation_path = path.split('/').any(|segment| {
        matches!(
            segment,
            "doc" | "docs" | "documentation" | "site" | "guide" | "guides" | "example" | "examples"
        )
    }) || path.starts_with(".github/issue_template/")
        || path.contains("/.github/issue_template/")
        || [".md", ".mdx", ".rst", ".adoc", ".asciidoc"]
            .iter()
            .any(|extension| path.ends_with(extension));
    let line = line.trim_start();
    documentation_path
        || line.starts_with("//")
        || line.starts_with("/*")
        || line.starts_with('*')
        || line.starts_with('#')
        || line.starts_with("@[")
}

fn spelling_only_pair(before: &str, after: &str) -> bool {
    if non_word_skeleton(before) != non_word_skeleton(after) {
        return false;
    }
    let before_words = alphabetic_words(before);
    let after_words = alphabetic_words(after);
    if before_words.len() != after_words.len() {
        return false;
    }
    let changed = before_words
        .iter()
        .zip(&after_words)
        .filter(|(left, right)| !left.eq_ignore_ascii_case(right))
        .collect::<Vec<_>>();
    changed.len() == 1 && levenshtein(changed[0].0, changed[0].1) <= 4
}

fn quoted_string_line(value: &str) -> bool {
    value.contains('"') || value.contains('\'')
}

fn alphabetic_words(value: &str) -> Vec<String> {
    value
        .split(|character: char| !character.is_alphabetic())
        .filter(|word| !word.is_empty())
        .map(|word| word.to_ascii_lowercase())
        .collect()
}

fn non_word_skeleton(value: &str) -> String {
    let mut result = String::new();
    let mut in_word = false;
    for character in value.trim().chars() {
        if character.is_alphabetic() {
            if !in_word {
                result.push('#');
            }
            in_word = true;
        } else {
            in_word = false;
            result.push(character);
        }
    }
    result
}

fn levenshtein(left: &str, right: &str) -> usize {
    let right = right.chars().collect::<Vec<_>>();
    let mut previous = (0..=right.len()).collect::<Vec<_>>();
    for (left_index, left_character) in left.chars().enumerate() {
        let mut current = vec![left_index + 1];
        for (right_index, right_character) in right.iter().enumerate() {
            current.push(
                (previous[right_index + 1] + 1)
                    .min(current[right_index] + 1)
                    .min(previous[right_index] + usize::from(left_character != *right_character)),
            );
        }
        previous = current;
    }
    previous[right.len()]
}

fn non_empty_all(files: &[FileEvidence], predicate: impl Fn(&FileEvidence) -> bool) -> bool {
    !files.is_empty() && files.iter().all(predicate)
}

fn meaningful_changed_lines(file: &FileEvidence) -> Vec<String> {
    let (removed, added) = changed_line_sides(file);
    removed
        .into_iter()
        .chain(added)
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && trimmed != "#" && !trimmed.starts_with("# ")
        })
        .collect()
}

fn changed_line_sides(file: &FileEvidence) -> (Vec<String>, Vec<String>) {
    let mut removed = Vec::new();
    let mut added = Vec::new();
    for line in file.patch.as_deref().unwrap_or_default().lines() {
        if line.starts_with("---") || line.starts_with("+++") {
            continue;
        }
        if let Some(value) = line.strip_prefix('-') {
            if !value.trim().is_empty() {
                removed.push(value.trim().to_owned());
            }
        } else if let Some(value) = line.strip_prefix('+') {
            if !value.trim().is_empty() {
                added.push(value.trim().to_owned());
            }
        }
    }
    (removed, added)
}

fn normalized_version_lines(lines: &[String]) -> Vec<String> {
    let mut normalized = lines
        .iter()
        .map(|line| {
            let mut result = String::with_capacity(line.len());
            let mut in_numeric_version = false;
            for character in line.chars() {
                if character.is_ascii_digit() || (in_numeric_version && character == '.') {
                    if !in_numeric_version {
                        result.push('#');
                    }
                    in_numeric_version = true;
                } else {
                    in_numeric_version = false;
                    result.push(character);
                }
            }
            result
        })
        .collect::<Vec<_>>();
    normalized.sort();
    normalized
}

fn normalized_path(path: &str) -> String {
    path.replace('\\', "/").to_ascii_lowercase()
}

fn filename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or_default()
}

fn has_segment(path: &str, expected: &str) -> bool {
    path.split('/').any(|segment| segment == expected)
}

fn is_workflow(path: &str) -> bool {
    let path = normalized_path(path);
    path.starts_with(".github/workflows/") || path.contains("/.github/workflows/")
}

fn is_changelog(path: &str) -> bool {
    let path = normalized_path(path);
    filename(&path).starts_with("changelog") || path.contains("/changelog/")
}

fn is_manifest(path: &str) -> bool {
    matches!(
        filename(&normalized_path(path)),
        "cargo.toml" | "package.json" | "pyproject.toml" | "setup.py" | "setup.cfg" | "pom.xml"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CoordinationEvidence, EvidenceCompleteness, PullRequestStats};

    #[test]
    fn abstains_on_narrow_repository_maintenance_families() {
        let cases = [
            (
                "issue",
                "change template",
                vec![file(
                    ".github/ISSUE_TEMPLATE/bug.yml",
                    "@@\n+  required: true",
                )],
                "issue_template_only_requires_review",
            ),
            (
                "matrix",
                "add node",
                vec![
                    file("appveyor.yml", "@@\n+ - nodejs_version: 19.7"),
                    file(".github/workflows/ci.yml", "@@\n+ - Node.js 19.x"),
                ],
                "ci_runtime_matrix_only_requires_review",
            ),
            (
                "permission",
                "harden workflows",
                vec![file(
                    ".github/workflows/lock.yml",
                    "@@\n+permissions:\n+  contents: read",
                )],
                "workflow_read_permissions_only_requires_review",
            ),
            (
                "pin",
                "bump workflow tool",
                vec![file(
                    ".github/workflows/publish.yml",
                    "@@\n- run: cargo install wasm-bindgen-cli --version=0.2.81\n+ run: cargo install wasm-bindgen-cli --version=0.2.83",
                )],
                "workflow_tool_version_pin_only_requires_review",
            ),
            (
                "story",
                "update stories",
                vec![
                    file("ui/Button.stories.tsx", "@@\n-old\n+new"),
                    file("code/ui/blocks/src/examples/Button.tsx", "@@\n-old\n+new"),
                ],
                "storybook_fixture_only_requires_review",
            ),
            (
                "example manifest",
                "clarify examples",
                vec![file("examples/Cargo.toml", "@@\n-old\n+new")],
                "example_manifest_only_requires_review",
            ),
            (
                "release",
                "tower: prepare to release 0.4.8",
                vec![
                    file(
                        "tower/Cargo.toml",
                        "@@\n-version = \"0.4.7\"\n+version = \"0.4.8\"",
                    ),
                    file("tower/CHANGELOG.md", "@@\n+# 0.4.8"),
                ],
                "release_bookkeeping_only_requires_review",
            ),
        ];
        for (id, title, files, reason) in cases {
            let decision =
                guard_primary_external_contract_decision(&evidence(id, title, files), Some(true));
            assert_eq!(decision.decision, None, "{id}");
            assert_eq!(decision.reason, reason, "{id}");
        }
    }

    #[test]
    fn retains_operational_workflows_and_product_examples() {
        for (id, files) in [
            (
                "publish",
                vec![file(
                    ".github/workflows/release.yml",
                    "@@\n- run: npm publish pkg\n+ run: npm publish pkg --provenance",
                )],
            ),
            (
                "label",
                vec![file(
                    ".github/workflows/export.yml",
                    "@@\n- if: github.event.label.name == 'old'\n+ if: github.event.label.name == 'new'",
                )],
            ),
            (
                "tutorial",
                vec![
                    file("examples/tutorial/Dockerfile", "@@\n+EXPOSE 5000"),
                    file("examples/tutorial/deploy.sh", "@@\n+docker run app"),
                ],
            ),
        ] {
            assert_eq!(
                guard_primary_external_contract_decision(
                    &evidence(id, "behavior change", files),
                    Some(true)
                )
                .decision,
                Some(true),
                "{id}"
            );
        }
    }

    #[test]
    fn never_changes_a_negative_into_an_abstention() {
        let result = guard_primary_external_contract_decision(
            &evidence(
                "negative",
                "release",
                vec![file(".github/ISSUE_TEMPLATE/bug.yml", "@@\n+required")],
            ),
            Some(false),
        );
        assert_eq!(result.decision, Some(false));
    }

    #[test]
    fn recognizes_large_distributed_spelling_only_documentation_edits() {
        let files = (0..10)
            .map(|index| {
                file(
                    &format!("src/module_{index}.rs"),
                    "@@\n-/// An erorr occured here.\n+/// An error occured here.\n-// Another gaurd exists.\n+// Another guard exists.",
                )
            })
            .collect::<Vec<_>>();
        assert!(distributed_documentation_spelling_only(&files));
    }

    #[test]
    fn spelling_guard_rejects_executable_or_small_edits() {
        let mut files = (0..10)
            .map(|index| {
                file(
                    &format!("src/module_{index}.rs"),
                    "@@\n-/// An erorr occured here.\n+/// An error occured here.\n-// Another gaurd exists.\n+// Another guard exists.",
                )
            })
            .collect::<Vec<_>>();
        files[0] = file(
            "src/module_0.rs",
            "@@\n-let public_name = old_value;\n+let public_name = new_value;\n-// Another gaurd exists.\n+// Another guard exists.",
        );
        assert!(!distributed_documentation_spelling_only(&files));
        assert!(!distributed_documentation_spelling_only(&files[..9]));
    }

    #[test]
    fn recognizes_a_mechanical_pin_projection_refactor() {
        let files = vec![
            file(
                "crate/Cargo.toml",
                "@@\n-ready = [\"futures\", \"tracing\"]\n+ready = [\"futures\", \"tracing\", \"pin-project-lite\"]",
            ),
            file(
                "crate/src/cache.rs",
                "@@\n-struct Pending { value: Option<u8> }\n+pin_project_lite::pin_project! {\n+struct Pending { value: Option<u8> }\n+}\n-// Safety: no unsafe access, therefore Unpin is safe.\n-impl Unpin for Pending {}\n-fn poll(mut self: Pin<&mut Self>) {\n- let value = self.value.take();\n+fn poll(self: Pin<&mut Self>) {\n+ let this = self.project();\n+ let value = this.value.take();",
            ),
        ];
        assert!(mechanical_pin_projection_refactor_only(&files));
    }

    #[test]
    fn pin_projection_guard_rejects_a_behavior_change() {
        let files = vec![
            file(
                "crate/Cargo.toml",
                "@@\n-ready = [\"futures\", \"tracing\"]\n+ready = [\"futures\", \"tracing\", \"pin-project-lite\"]",
            ),
            file(
                "crate/src/cache.rs",
                "@@\n-impl Unpin for Pending {}\n-fn poll(mut self: Pin<&mut Self>) { return 1; }\n+pin_project_lite::pin_project! {\n+}\n+fn poll(self: Pin<&mut Self>) { return 2; }\n+let this = self.project();",
            ),
        ];
        assert!(!mechanical_pin_projection_refactor_only(&files));
    }

    #[test]
    fn recognizes_equivalent_go_default_int_interface_guard() {
        assert!(go_default_int_interface_guard_only(&[file(
            "context.go",
            "@@\n-\tif key == 0 {\n+\tif _, ok := key.(int); ok && key == 0 {",
        )]));
    }

    #[test]
    fn go_interface_guard_rejects_changed_literals_or_expressions() {
        assert!(!go_default_int_interface_guard_only(&[file(
            "context.go",
            "@@\n-\tif key == 0 {\n+\tif _, ok := key.(int); ok && key == 1 {",
        )]));
        assert!(!go_default_int_interface_guard_only(&[file(
            "context.go",
            "@@\n-\tif request.Key() == 0 {\n+\tif _, ok := request.Key().(int); ok && request.Key() == 0 {",
        )]));
    }

    fn evidence(id: &str, title: &str, files: Vec<FileEvidence>) -> PullRequestEvidence {
        PullRequestEvidence {
            contract_version: "test".into(),
            id: id.into(),
            repository: "repo".into(),
            number: 1,
            head_sha: "sha".into(),
            title: title.into(),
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
