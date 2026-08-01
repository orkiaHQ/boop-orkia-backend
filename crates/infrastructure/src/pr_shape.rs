use chrono::{DateTime, Utc};
use orkia_domain::{OrkiaError, Result};
use pr_shape_engine::{
    BaselineBuilder, CheckContextEvidence, CheckEvidence, CommitEvidence, EvidenceCompleteness,
    FileEvidence, PullRequestEvidence, PullRequestStats, ReachEvidence, ShapeBuilder,
};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, QueryResult, Statement};
use serde_json::Value;
use uuid::Uuid;

const BASELINE_SELECTION: &str = "closed pull requests observed before the target pull request; observed timestamps are the conservative fallback";

pub(crate) async fn recompute(db: &DatabaseConnection, pull_request_id: Uuid) -> Result<()> {
    let target = load_pull_request(db, pull_request_id).await?;
    let Some(head_sha) = target.head_sha.as_deref() else {
        return Ok(());
    };
    if head_sha.is_empty() {
        return Ok(());
    }

    let evidence = evidence_for(db, &target).await?;
    let history = historical_evidence(db, &target).await?;
    let baseline = (!history.is_empty())
        .then(|| {
            BaselineBuilder {
                selection: BASELINE_SELECTION.into(),
                observed_from: history
                    .iter()
                    .filter_map(|entry| {
                        entry
                            .commits
                            .first()
                            .and_then(|commit| commit.authored_at.clone())
                    })
                    .min(),
                observed_until: None,
            }
            .build(&target.repository, &history)
        })
        .transpose()
        .map_err(OrkiaError::internal)?;
    let shape = ShapeBuilder
        .build(&evidence, baseline.as_ref(), None)
        .map_err(OrkiaError::internal)?;
    let axes = serde_json::to_value(&shape.axes).map_err(OrkiaError::internal)?;
    let provenance = serde_json::to_value(&shape.provenance).map_err(OrkiaError::internal)?;
    let evidence_json = serde_json::to_value(&evidence).map_err(OrkiaError::internal)?;

    db.execute_raw(stmt(
        r#"INSERT INTO pull_request_shapes
             (id, pull_request_id, head_sha, formula_contract, evidence_sha256, baseline_sha256, axes, provenance, evidence)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
           ON CONFLICT (pull_request_id, head_sha, formula_contract)
           DO UPDATE SET evidence_sha256 = EXCLUDED.evidence_sha256,
                         baseline_sha256 = EXCLUDED.baseline_sha256,
                         axes = EXCLUDED.axes,
                         provenance = EXCLUDED.provenance,
                         evidence = EXCLUDED.evidence,
                         computed_at = now()"#,
        vec![
            Uuid::new_v4().into(),
            pull_request_id.into(),
            shape.head_sha.into(),
            shape.provenance.formula_contract.into(),
            shape.provenance.evidence_sha256.into(),
            shape.provenance.baseline_sha256.into(),
            axes.into(),
            provenance.into(),
            evidence_json.into(),
        ],
    ))
    .await
    .map_err(OrkiaError::internal)?;
    Ok(())
}

pub(crate) async fn latest(db: &DatabaseConnection, pull_request_id: Uuid) -> Result<Value> {
    let row = db
        .query_one_raw(stmt(
            r#"SELECT jsonb_build_object(
                  'id', id,
                  'pull_request_id', pull_request_id,
                  'head_sha', head_sha,
                  'formula_contract', formula_contract,
                  'evidence_sha256', evidence_sha256,
                  'baseline_sha256', baseline_sha256,
                  'axes', axes,
                  'provenance', provenance,
                  'computed_at', computed_at
                ) AS data
                FROM pull_request_shapes
                WHERE pull_request_id = $1
                ORDER BY computed_at DESC, id DESC
                LIMIT 1"#,
            vec![pull_request_id.into()],
        ))
        .await
        .map_err(OrkiaError::internal)?
        .ok_or(OrkiaError::NotFound)?;
    get(&row, "data")
}

struct StoredPullRequest {
    id: Uuid,
    repository_id: Uuid,
    repository: String,
    number: i64,
    title: String,
    body: String,
    head_sha: Option<String>,
    data: Value,
    created_at: DateTime<Utc>,
}

async fn load_pull_request(db: &DatabaseConnection, id: Uuid) -> Result<StoredPullRequest> {
    let row = db
        .query_one_raw(stmt(
            r#"SELECT p.id, p.repository_id, n.slug || '/' || r.slug AS repository,
                      p.number, p.title, p.body, p.head_sha, p.data, p.created_at
               FROM pull_requests p
               JOIN repositories r ON r.id = p.repository_id
               JOIN namespaces n ON n.id = r.namespace_id
               WHERE p.id = $1"#,
            vec![id.into()],
        ))
        .await
        .map_err(OrkiaError::internal)?
        .ok_or(OrkiaError::NotFound)?;
    Ok(StoredPullRequest {
        id: get(&row, "id")?,
        repository_id: get(&row, "repository_id")?,
        repository: get(&row, "repository")?,
        number: get::<Option<i64>>(&row, "number")?
            .ok_or_else(|| OrkiaError::Validation("pull request number missing".into()))?,
        title: get(&row, "title")?,
        body: get(&row, "body")?,
        head_sha: get(&row, "head_sha")?,
        data: get(&row, "data")?,
        created_at: get(&row, "created_at")?,
    })
}

async fn historical_evidence(
    db: &DatabaseConnection,
    target: &StoredPullRequest,
) -> Result<Vec<PullRequestEvidence>> {
    let rows = db
        .query_all_raw(stmt(
            r#"SELECT id FROM pull_requests
               WHERE repository_id = $1
                 AND id <> $2
                 AND state = 'closed'
                 AND updated_at < $3
               ORDER BY updated_at DESC
               LIMIT 200"#,
            vec![
                target.repository_id.into(),
                target.id.into(),
                target.created_at.into(),
            ],
        ))
        .await
        .map_err(OrkiaError::internal)?;
    let mut history = Vec::new();
    for row in rows {
        let id: Uuid = get(&row, "id")?;
        let candidate = load_pull_request(db, id).await?;
        if candidate
            .head_sha
            .as_deref()
            .is_some_and(|value| !value.is_empty())
        {
            history.push(evidence_for(db, &candidate).await?);
        }
    }
    Ok(history)
}

async fn evidence_for(
    db: &DatabaseConnection,
    pull_request: &StoredPullRequest,
) -> Result<PullRequestEvidence> {
    let files = db
        .query_all_raw(stmt(
            "SELECT path, status, additions, deletions, patch FROM pull_request_files WHERE pull_request_id = $1 ORDER BY path",
            vec![pull_request.id.into()],
        ))
        .await
        .map_err(OrkiaError::internal)?
        .into_iter()
        .map(|row| {
            Ok(FileEvidence {
                path: get(&row, "path")?,
                additions: get::<i32>(&row, "additions")?.try_into().ok(),
                deletions: get::<i32>(&row, "deletions")?.try_into().ok(),
                change_type: get(&row, "status")?,
                patch: get(&row, "patch")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let checks = db
        .query_all_raw(stmt(
            "SELECT name, status, conclusion FROM checks WHERE pull_request_id = $1 ORDER BY name",
            vec![pull_request.id.into()],
        ))
        .await
        .map_err(OrkiaError::internal)?
        .into_iter()
        .map(|row| {
            let name: String = get(&row, "name")?;
            let state: String =
                get::<Option<String>>(&row, "conclusion")?.unwrap_or(get(&row, "status")?);
            Ok(CheckEvidence {
                commit_oid: pull_request.head_sha.clone().unwrap_or_default(),
                state: state.clone(),
                context_count: 1,
                contexts: vec![CheckContextEvidence {
                    name,
                    kind: "check_run".into(),
                    conclusion: state,
                }],
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let commits = db
        .query_all_raw(stmt(
            "SELECT oid, message, authored_at FROM pull_request_commits WHERE pull_request_id = $1 AND head_sha = $2 ORDER BY authored_at NULLS LAST, oid",
            vec![
                pull_request.id.into(),
                pull_request.head_sha.clone().unwrap_or_default().into(),
            ],
        ))
        .await
        .map_err(OrkiaError::internal)?
        .into_iter()
        .map(|row| {
            Ok(CommitEvidence {
                oid: get(&row, "oid")?,
                message: get(&row, "message")?,
                authored_at: get::<Option<DateTime<Utc>>>(&row, "authored_at")?
                    .map(|value| value.to_rfc3339()),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let stats = PullRequestStats {
        additions: value_u64(&pull_request.data, "additions"),
        deletions: value_u64(&pull_request.data, "deletions"),
        changed_files: value_u64(&pull_request.data, "changed_files"),
        commits: value_u64(&pull_request.data, "commits"),
    };
    let stats_complete = stats.additions.is_some()
        && stats.deletions.is_some()
        && stats.changed_files.is_some()
        && stats.commits.is_some();
    let commits_complete = stats
        .commits
        .is_some_and(|expected| expected == commits.len() as u64);
    let files_complete = stats
        .changed_files
        .is_some_and(|count| count == files.len() as u64);
    let patches_complete = files_complete && files.iter().all(|file| file.patch.is_some());
    Ok(PullRequestEvidence {
        contract_version: pr_shape_engine::EVIDENCE_CONTRACT.into(),
        id: pull_request.id.to_string(),
        repository: pull_request.repository.clone(),
        number: pull_request.number,
        head_sha: pull_request.head_sha.clone().unwrap_or_default(),
        title: pull_request.title.clone(),
        body: pull_request.body.clone(),
        author_is_bot: pull_request
            .data
            .pointer("/user/type")
            .and_then(Value::as_str)
            .map(|kind| kind.eq_ignore_ascii_case("bot")),
        stats,
        files,
        commits,
        checks,
        linked_issues: Vec::new(),
        coordination: Default::default(),
        reach: ReachEvidence::default(),
        completeness: EvidenceCompleteness {
            stats_complete,
            files_complete,
            patches_complete,
            commits_complete,
            checks_complete: false,
            linked_issues_complete: false,
        },
    })
}

fn value_u64(value: &Value, key: &str) -> Option<u64> {
    value.get(key).and_then(Value::as_u64)
}

fn stmt(sql: impl Into<String>, values: Vec<sea_orm::Value>) -> Statement {
    Statement::from_sql_and_values(DbBackend::Postgres, sql.into(), values)
}

fn get<T: sea_orm::TryGetable>(row: &QueryResult, column: &str) -> Result<T> {
    row.try_get("", column).map_err(OrkiaError::internal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn data_stats_are_optional_and_never_default_to_zero() {
        assert_eq!(value_u64(&json!({"additions": 3}), "additions"), Some(3));
        assert_eq!(value_u64(&json!({}), "additions"), None);
    }
}
