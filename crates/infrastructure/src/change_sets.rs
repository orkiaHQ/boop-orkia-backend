use crate::crypto::sha256_hex;
use chrono::{DateTime, Utc};
use orkia_domain::{OrkiaError, Result};
use riftr_change_set_engine::{
    Artifact, ArtifactKind, ChangeSet, FileTouch, LineRange, derive_projection,
};
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DbBackend, QueryResult, Statement, TransactionTrait,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use uuid::Uuid;

const CONTRACT: &str = "riftr.change-set.v2";

pub(crate) async fn recompute_for_repository(
    db: &DatabaseConnection,
    repository_id: Uuid,
) -> Result<()> {
    let row = db
        .query_one_raw(stmt(
            "SELECT namespace_id FROM repositories WHERE id = $1",
            vec![repository_id.into()],
        ))
        .await
        .map_err(OrkiaError::internal)?
        .ok_or(OrkiaError::NotFound)?;
    recompute_namespace(db, get(&row, "namespace_id")?).await
}

async fn recompute_namespace(db: &DatabaseConnection, namespace_id: Uuid) -> Result<()> {
    let loaded = load_artifacts(db, namespace_id).await?;
    let input = Value::Array(loaded.snapshots);
    let input_sha256 = sha256_hex(serde_json::to_vec(&input).map_err(OrkiaError::internal)?);
    let projection = derive_projection(&loaded.artifacts);
    let evidence = Value::Array(projection.evidence.iter().map(evidence_json).collect());
    let tx = db.begin().await.map_err(OrkiaError::internal)?;
    let run_row = tx
        .query_one_raw(stmt(
            r#"INSERT INTO change_set_runs
              (id, namespace_id, algorithm_contract, input_sha256, status, artifact_count, evidence)
            VALUES ($1, $2, $3, $4, 'succeeded', $5, $6)
            ON CONFLICT (namespace_id, algorithm_contract, input_sha256) DO UPDATE
              SET status = 'succeeded', artifact_count = EXCLUDED.artifact_count,
                  evidence = EXCLUDED.evidence, error = NULL, computed_at = now()
            RETURNING id"#,
            vec![
                Uuid::new_v4().into(),
                namespace_id.into(),
                CONTRACT.into(),
                input_sha256.into(),
                (loaded.artifacts.len() as i32).into(),
                evidence.into(),
            ],
        ))
        .await
        .map_err(OrkiaError::internal)?
        .ok_or(OrkiaError::NotFound)?;
    let run_id: Uuid = get(&run_row, "id")?;
    tx.execute_raw(stmt(
        "DELETE FROM change_set_relations WHERE source_change_set_id IN (SELECT id FROM change_sets WHERE namespace_id = $1) OR target_change_set_id IN (SELECT id FROM change_sets WHERE namespace_id = $1)",
        vec![namespace_id.into()],
    )).await.map_err(OrkiaError::internal)?;
    tx.execute_raw(stmt(
        "UPDATE change_sets SET active = false WHERE namespace_id = $1",
        vec![namespace_id.into()],
    ))
    .await
    .map_err(OrkiaError::internal)?;
    let mut set_ids = HashMap::new();
    for set in &projection.sets {
        let id = persist_set(&tx, namespace_id, run_id, set, &loaded.pull_ids_by_external).await?;
        set_ids.insert(set.key.clone(), id);
    }
    for relation in &projection.relations {
        let (Some(source), Some(target)) = (
            set_ids.get(&relation.source_key),
            set_ids.get(&relation.target_key),
        ) else {
            continue;
        };
        tx.execute_raw(stmt(
            "INSERT INTO change_set_relations (source_change_set_id, target_change_set_id, kind, direction, evidence) VALUES ($1, $2, $3, $4, $5)",
            vec![(*source).into(), (*target).into(), relation.kind.as_str().into(), relation.direction.as_str().into(), Value::Array(relation.evidence.iter().map(evidence_json).collect()).into()],
        )).await.map_err(OrkiaError::internal)?;
    }
    tx.commit().await.map_err(OrkiaError::internal)?;
    Ok(())
}

struct LoadedArtifacts {
    artifacts: Vec<Artifact>,
    snapshots: Vec<Value>,
    pull_ids_by_external: HashMap<String, (Uuid, Uuid)>,
}

async fn load_artifacts(db: &DatabaseConnection, namespace_id: Uuid) -> Result<LoadedArtifacts> {
    let mut artifacts = Vec::new();
    let mut snapshots = Vec::new();
    let mut pull_ids_by_external = HashMap::new();
    let pulls = db.query_all_raw(stmt(
        r#"SELECT p.id, p.repository_id, p.number, p.title, p.body, p.state, p.data, p.created_at,
                  COALESCE(rc.full_name, n.slug || '/' || r.slug) AS full_name
           FROM pull_requests p
           JOIN repositories r ON r.id = p.repository_id
           JOIN namespaces n ON n.id = r.namespace_id
           LEFT JOIN repository_connections rc ON rc.repository_id = r.id AND rc.provider = 'github' AND rc.status = 'active'
           WHERE r.namespace_id = $1 AND p.tombstoned_at IS NULL AND p.state <> 'closed' AND p.number IS NOT NULL
           ORDER BY p.created_at, p.id"#,
        vec![namespace_id.into()],
    )).await.map_err(OrkiaError::internal)?;
    for row in pulls {
        let id: Uuid = get(&row, "id")?;
        let repository_id: Uuid = get(&row, "repository_id")?;
        let number: i64 = get(&row, "number")?;
        let full_name: String = get(&row, "full_name")?;
        let data: Value = get(&row, "data")?;
        let files = load_files(db, id).await?;
        let external_id = format!("{full_name}#{number}");
        snapshots.push(json!({"kind":"pull_request","id":id,"repository_id":repository_id,"external_id":external_id,"title":get::<String>(&row,"title")?,"body":get::<String>(&row,"body")?,"head":data.pointer("/head/ref").and_then(Value::as_str),"base":data.pointer("/base/ref").and_then(Value::as_str),"files":files.iter().map(|file| &file.path).collect::<Vec<_>>() }));
        pull_ids_by_external.insert(external_id.to_ascii_lowercase(), (id, repository_id));
        artifacts.push(Artifact {
            id: Some(id),
            repository_id: Some(repository_id),
            baseline_only: false,
            kind: ArtifactKind::PullRequest,
            external_id,
            title: get(&row, "title")?,
            body: get(&row, "body")?,
            head_ref: data
                .pointer("/head/ref")
                .and_then(Value::as_str)
                .map(str::to_owned),
            base_ref: data
                .pointer("/base/ref")
                .and_then(Value::as_str)
                .map(str::to_owned),
            created_at: get::<DateTime<Utc>>(&row, "created_at")?,
            closed_at: None,
            files,
        });
    }
    let issues = db.query_all_raw(stmt(
        r#"SELECT i.id, i.repository_id, i.number, i.title, i.body, i.state, i.created_at,
                  COALESCE(rc.full_name, n.slug || '/' || r.slug) AS full_name
           FROM issues i
           JOIN repositories r ON r.id = i.repository_id
           JOIN namespaces n ON n.id = r.namespace_id
           LEFT JOIN repository_connections rc ON rc.repository_id = r.id AND rc.provider = 'github' AND rc.status = 'active'
           WHERE r.namespace_id = $1 AND i.tombstoned_at IS NULL AND i.number IS NOT NULL
           ORDER BY i.created_at, i.id"#,
        vec![namespace_id.into()],
    )).await.map_err(OrkiaError::internal)?;
    for row in issues {
        let id: Uuid = get(&row, "id")?;
        let repository_id: Uuid = get(&row, "repository_id")?;
        let number: i64 = get(&row, "number")?;
        let full_name: String = get(&row, "full_name")?;
        let external_id = format!("{full_name}#{number}");
        snapshots.push(json!({"kind":"issue","id":id,"repository_id":repository_id,"external_id":external_id,"title":get::<String>(&row,"title")?,"body":get::<String>(&row,"body")?,"state":get::<String>(&row,"state")?}));
        artifacts.push(Artifact {
            id: Some(id),
            repository_id: Some(repository_id),
            baseline_only: false,
            kind: ArtifactKind::Issue,
            external_id,
            title: get(&row, "title")?,
            body: get(&row, "body")?,
            head_ref: None,
            base_ref: None,
            created_at: get::<DateTime<Utc>>(&row, "created_at")?,
            closed_at: None,
            files: Vec::new(),
        });
    }
    Ok(LoadedArtifacts {
        artifacts,
        snapshots,
        pull_ids_by_external,
    })
}

async fn load_files(db: &DatabaseConnection, pull_request_id: Uuid) -> Result<Vec<FileTouch>> {
    let rows = db
        .query_all_raw(stmt(
            "SELECT path, patch FROM pull_request_files WHERE pull_request_id = $1 ORDER BY path",
            vec![pull_request_id.into()],
        ))
        .await
        .map_err(OrkiaError::internal)?;
    rows.into_iter()
        .map(|row| {
            Ok(FileTouch {
                path: get(&row, "path")?,
                ranges: get::<Option<String>>(&row, "patch")?
                    .as_deref()
                    .map(hunk_ranges)
                    .unwrap_or_default(),
            })
        })
        .collect()
}

fn hunk_ranges(patch: &str) -> Vec<LineRange> {
    patch
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("@@ ")?;
            let plus = rest
                .split_whitespace()
                .find(|part| part.starts_with('+'))?
                .trim_start_matches('+');
            let (start, count) = plus.split_once(',').map_or((plus, "1"), |pair| pair);
            Some(LineRange {
                start: start.parse().ok()?,
                count: count.parse().ok()?,
            })
        })
        .collect()
}

async fn persist_set<C: ConnectionTrait>(
    connection: &C,
    namespace_id: Uuid,
    run_id: Uuid,
    set: &ChangeSet,
    pull_ids_by_external: &HashMap<String, (Uuid, Uuid)>,
) -> Result<Uuid> {
    let metrics = json!({
        "pr_count": count_json(set.metrics.pr_count), "repo_count": count_json(set.metrics.repo_count),
        "shared_file_count": count_json(set.metrics.shared_file_count), "dependency_count": count_json(set.metrics.dependency_count),
        "collision_count": count_json(set.metrics.collision_count),
    });
    let signals = Value::Array(set.grouping_signals.iter().map(|signal| json!({"kind":signal.kind.as_str(),"weight":signal.weight,"evidence":signal.evidence})).collect());
    let evidence = Value::Array(set.formative_evidence.iter().map(evidence_json).collect());
    let row = connection.query_one_raw(stmt(
        r#"INSERT INTO change_sets (id, namespace_id, run_id, detection_key, title, title_source, confidence, metrics, signals, evidence, active)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, true)
           ON CONFLICT (namespace_id, detection_key) DO UPDATE
             SET run_id = EXCLUDED.run_id, title = EXCLUDED.title, title_source = EXCLUDED.title_source,
                 confidence = EXCLUDED.confidence, metrics = EXCLUDED.metrics, signals = EXCLUDED.signals,
                 evidence = EXCLUDED.evidence, active = true, computed_at = now()
           RETURNING id"#,
        vec![Uuid::new_v4().into(), namespace_id.into(), run_id.into(), set.key.clone().into(), set.title.clone().into(), set.title_source.as_str().into(), set.confidence.as_str().into(), metrics.into(), signals.into(), evidence.into()],
    )).await.map_err(OrkiaError::internal)?.ok_or(OrkiaError::NotFound)?;
    let change_set_id: Uuid = get(&row, "id")?;
    connection
        .execute_raw(stmt(
            "DELETE FROM change_set_members WHERE change_set_id = $1",
            vec![change_set_id.into()],
        ))
        .await
        .map_err(OrkiaError::internal)?;
    connection
        .execute_raw(stmt(
            "DELETE FROM change_set_edges WHERE change_set_id = $1",
            vec![change_set_id.into()],
        ))
        .await
        .map_err(OrkiaError::internal)?;
    for (ordinal, member) in set.members.iter().enumerate() {
        let Some((pull_request_id, repository_id)) =
            pull_ids_by_external.get(&member.external_id.to_ascii_lowercase())
        else {
            continue;
        };
        connection.execute_raw(stmt("INSERT INTO change_set_members (change_set_id, pull_request_id, repository_id, role, ordinal) VALUES ($1, $2, $3, $4, $5)", vec![change_set_id.into(), (*pull_request_id).into(), (*repository_id).into(), member.role.clone().into(), (ordinal as i32).into()])).await.map_err(OrkiaError::internal)?;
    }
    for edge in &set.edges {
        let (Some((from, _)), Some((to, _))) = (
            pull_ids_by_external.get(&edge.from.to_ascii_lowercase()),
            pull_ids_by_external.get(&edge.to.to_ascii_lowercase()),
        ) else {
            continue;
        };
        connection.execute_raw(stmt("INSERT INTO change_set_edges (change_set_id, from_pull_request_id, to_pull_request_id, kind, evidence) VALUES ($1, $2, $3, $4, $5)", vec![change_set_id.into(), (*from).into(), (*to).into(), format!("{:?}", edge.kind).to_ascii_uppercase().into(), json!({"note":edge.note,"confidence":edge.confidence,"files":edge.files}).into()])).await.map_err(OrkiaError::internal)?;
    }
    Ok(change_set_id)
}

fn count_json(count: riftr_change_set_engine::metrics::Count) -> Value {
    json!({"value":count.value(), "state":format!("{:?}", count.state()).to_ascii_uppercase()})
}

fn evidence_json(edge: &riftr_change_set_engine::CoordinationEvidence) -> Value {
    json!({"from":edge.from,"to":edge.to,"kind":edge.kind.as_str(),"strength":edge.strength.as_str(),"direction":edge.direction.as_str(),"evidence_key":edge.evidence_key,"repository_id":edge.evidence_repository_id,"detail":edge.detail,"line_jaccard":edge.line_jaccard})
}

pub(crate) async fn for_repository(
    db: &DatabaseConnection,
    viewer_id: Uuid,
    repository_id: Uuid,
) -> Result<Value> {
    let row = db.query_one_raw(stmt(
        r#"SELECT COALESCE(jsonb_agg(item ORDER BY item->>'computed_at' DESC), '[]'::jsonb) AS data
           FROM (
             SELECT jsonb_build_object('id', cs.id, 'title', cs.title, 'title_source', cs.title_source,
               'confidence', cs.confidence, 'metrics', cs.metrics, 'signals', cs.signals,
               'evidence', cs.evidence, 'computed_at', cs.computed_at,
               'members', (SELECT jsonb_agg(jsonb_build_object('pull_request_id', m.pull_request_id, 'repository_id', m.repository_id, 'role', m.role, 'ordinal', m.ordinal, 'number', p.number, 'title', p.title) ORDER BY m.ordinal) FROM change_set_members m JOIN pull_requests p ON p.id = m.pull_request_id WHERE m.change_set_id = cs.id),
               'edges', (SELECT jsonb_agg(jsonb_build_object('from_pull_request_id', e.from_pull_request_id, 'to_pull_request_id', e.to_pull_request_id, 'kind', e.kind, 'evidence', e.evidence)) FROM change_set_edges e WHERE e.change_set_id = cs.id),
               'relations', (SELECT jsonb_agg(jsonb_build_object('source_change_set_id', rel.source_change_set_id, 'target_change_set_id', rel.target_change_set_id, 'kind', rel.kind, 'direction', rel.direction, 'evidence', rel.evidence)) FROM change_set_relations rel WHERE rel.source_change_set_id = cs.id OR rel.target_change_set_id = cs.id)) AS item
             FROM change_sets cs
             WHERE cs.active
               AND EXISTS (SELECT 1 FROM change_set_members mine WHERE mine.change_set_id = cs.id AND mine.repository_id = $1)
               AND NOT EXISTS (
                 SELECT 1 FROM change_set_members all_members
                 JOIN repositories r ON r.id = all_members.repository_id
                 LEFT JOIN memberships membership ON membership.namespace_id = r.namespace_id AND membership.user_id = $2
                 WHERE all_members.change_set_id = cs.id AND r.visibility <> 'public' AND membership.user_id IS NULL
               )
           ) visible"#,
        vec![repository_id.into(), viewer_id.into()],
    )).await.map_err(OrkiaError::internal)?.ok_or(OrkiaError::NotFound)?;
    get(&row, "data")
}

fn stmt(sql: impl Into<String>, values: Vec<sea_orm::Value>) -> Statement {
    Statement::from_sql_and_values(DbBackend::Postgres, sql.into(), values)
}
fn get<T: sea_orm::TryGetable>(row: &QueryResult, column: &str) -> Result<T> {
    row.try_get("", column).map_err(OrkiaError::internal)
}

#[cfg(test)]
mod tests {
    use super::hunk_ranges;

    #[test]
    fn parses_new_side_ranges_without_turning_missing_counts_into_zero() {
        let ranges = hunk_ranges("@@ -5,2 +8,3 @@\n-a\n+b\n@@ -20 +30 @@");
        assert_eq!(ranges.len(), 2);
        assert_eq!(ranges[0].start, 8);
        assert_eq!(ranges[0].count, 3);
        assert_eq!(ranges[1].start, 30);
        assert_eq!(ranges[1].count, 1);
    }
}
