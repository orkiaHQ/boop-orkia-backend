//! Pillar A — file + line collision between two pull requests, ported from
//! radar-by-orkia's collision pillar. We only have each side's own hunks (parsed
//! from the GitHub unified diff), not a merge-base projection, so line Jaccard is
//! an approximation that is exact when both PRs target the same base and a safe
//! over-estimate otherwise; a positive file overlap is always meaningful.

use super::{FileTouch, LineRange};

/// A file edited by two PRs, with the fraction of touched lines they share.
#[derive(Debug, Clone, PartialEq)]
pub struct FileCollision {
    pub path: String,
    pub line_jaccard: f64,
}

/// Files touched by both `a` and `b`, each scored by line Jaccard. Excluded and
/// non-shared files are dropped. Files with no line data still collide at file
/// granularity (`line_jaccard == 0.0`).
pub fn overlaps(a: &[FileTouch], b: &[FileTouch]) -> Vec<FileCollision> {
    a.iter()
        .filter(|c| !is_excluded(&c.path))
        .filter_map(|c| {
            let other = b
                .iter()
                .find(|o| !is_excluded(&o.path) && o.path == c.path)?;
            Some(FileCollision {
                path: c.path.clone(),
                line_jaccard: line_jaccard(&c.ranges, &other.ranges),
            })
        })
        .collect()
}

/// Lock, manifest, and generated files that many PRs touch mechanically (e.g.
/// dependabot bumps). Overlap here is churn, not concurrent work, so they never
/// form a collision — otherwise unrelated dependency PRs get chained into one
/// giant false change set through a shared `package.json`.
pub(super) fn is_excluded(path: &str) -> bool {
    const NAMES: [&str; 16] = [
        // Lock files.
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "cargo.lock",
        "composer.lock",
        "go.sum",
        "poetry.lock",
        "gemfile.lock",
        // Dependency manifests.
        "package.json",
        "cargo.toml",
        "go.mod",
        "pyproject.toml",
        "requirements.txt",
        "composer.json",
        "gemfile",
        "pom.xml",
    ];
    let lower = path.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    let generated_directory = lower.split('/').any(|component| {
        matches!(
            component,
            "dist"
                | "build"
                | "target"
                | "coverage"
                | "vendor"
                | "node_modules"
                | ".next"
                | ".generated"
                | "generated"
        )
    });
    let generated_name = base.ends_with(".snap")
        || base.ends_with(".min.js")
        || base.ends_with(".min.css")
        || base.ends_with(".map")
        || base.contains(".generated.")
        || base.ends_with(".g.dart")
        || base.ends_with(".pb.go")
        || base.ends_with("_pb2.py");
    let ambient_document = matches!(
        base.rsplit_once('.').map(|(_, extension)| extension),
        Some("md" | "txt" | "rst" | "png" | "jpg" | "jpeg" | "gif" | "svg" | "ico")
    );
    NAMES.contains(&base) || generated_directory || generated_name || ambient_document
}

/// Jaccard over touched lines, computed on merged `[start, end)` intervals so a
/// full-file rewrite costs O(hunks), not O(lines).
fn line_jaccard(a: &[LineRange], b: &[LineRange]) -> f64 {
    let (ia, ib) = (intervals(a), intervals(b));
    let (len_a, len_b) = (total_len(&ia), total_len(&ib));
    if len_a == 0 && len_b == 0 {
        return 0.0;
    }
    let inter = intersect_len(&ia, &ib);
    let union = len_a + len_b - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

/// Sorted, merged half-open intervals; drops empty ranges.
fn intervals(ranges: &[LineRange]) -> Vec<(u32, u32)> {
    let mut v: Vec<(u32, u32)> = ranges
        .iter()
        .filter(|r| r.count > 0)
        .map(|r| (r.start, r.start.saturating_add(r.count)))
        .collect();
    v.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(v.len());
    for (s, e) in v {
        match merged.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => merged.push((s, e)),
        }
    }
    merged
}

fn total_len(intervals: &[(u32, u32)]) -> u64 {
    intervals.iter().map(|(s, e)| u64::from(e - s)).sum()
}

fn intersect_len(a: &[(u32, u32)], b: &[(u32, u32)]) -> u64 {
    let (mut i, mut j, mut total) = (0, 0, 0u64);
    while i < a.len() && j < b.len() {
        let lo = a[i].0.max(b[j].0);
        let hi = a[i].1.min(b[j].1);
        if lo < hi {
            total += u64::from(hi - lo);
        }
        if a[i].1 < b[j].1 {
            i += 1;
        } else {
            j += 1;
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    fn touch(path: &str, ranges: &[(u32, u32)]) -> FileTouch {
        FileTouch {
            path: path.into(),
            ranges: ranges
                .iter()
                .map(|&(start, count)| LineRange { start, count })
                .collect(),
        }
    }

    #[test]
    fn shared_file_with_partial_line_overlap() {
        let a = vec![touch("src/a.rs", &[(1, 3)])];
        let b = vec![touch("src/a.rs", &[(2, 3)]), touch("src/b.rs", &[(1, 1)])];
        let result = overlaps(&a, &b);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].path, "src/a.rs");
        assert_eq!(result[0].line_jaccard, 0.5);
    }

    #[test]
    fn lock_files_never_collide() {
        let a = vec![touch("Cargo.lock", &[(1, 100)])];
        let b = vec![touch("Cargo.lock", &[(1, 100)])];
        assert!(overlaps(&a, &b).is_empty());
    }

    #[test]
    fn manifests_never_collide() {
        // Two dependabot PRs bumping deps in the same package.json is churn, not
        // concurrent work — they must not chain into a change set.
        let a = vec![touch("source/package.json", &[(1, 5)])];
        let b = vec![touch("source/package.json", &[(1, 5)])];
        assert!(overlaps(&a, &b).is_empty());
    }

    #[test]
    fn generated_outputs_and_docs_never_form_evidence() {
        for path in [
            "dist/app.js",
            "src/client.generated.ts",
            "coverage/index.html",
            "docs/design.md",
            "public/logo.svg",
        ] {
            let a = vec![touch(path, &[(1, 5)])];
            let b = vec![touch(path, &[(1, 5)])];
            assert!(overlaps(&a, &b).is_empty(), "{path}");
        }
    }

    #[test]
    fn disjoint_files_do_not_collide() {
        let a = vec![touch("src/a.rs", &[(1, 3)])];
        let b = vec![touch("src/b.rs", &[(1, 3)])];
        assert!(overlaps(&a, &b).is_empty());
    }
}
