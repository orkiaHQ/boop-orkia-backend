use orkia_domain::{OrkiaError, Result};
use riftr_scan_engine::scan_default_branch;
use riftr_scan_git::ShellGit;
use riftr_scan_model::RepoGraph;
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, QueryResult, Statement};
use serde_json::json;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const SCANNER_CONTRACT: &str = riftr_scan_model::SCHEMA_VERSION;

/// Scan an already-provisioned local clone and replace its durable projection.
///
/// The worker never receives a token here: provisioning the clone is an
/// infrastructure concern and the scanner has read-only Git access only.
pub(crate) async fn scan_repository(
    db: &DatabaseConnection,
    repository_id: Uuid,
    checkout: PathBuf,
) -> Result<()> {
    let label = repository_id.to_string();
    let outcome = tokio::task::spawn_blocking(move || scan_checkout(&checkout, &label))
        .await
        .map_err(OrkiaError::internal)?;
    match outcome {
        Ok(graph) => persist_graph(db, repository_id, &graph).await,
        Err(error) => persist_failure(db, repository_id, &error).await,
    }
}

fn scan_checkout(checkout: &Path, label: &str) -> std::result::Result<RepoGraph, String> {
    if !checkout.is_dir() {
        return Err(format!("checkout is not available: {}", checkout.display()));
    }
    scan_default_branch(&ShellGit::new(checkout), label).map_err(|error| error.to_string())
}

async fn persist_graph(
    db: &DatabaseConnection,
    repository_id: Uuid,
    graph: &RepoGraph,
) -> Result<()> {
    let run_id = Uuid::new_v4();
    let graph_sha256 = graph.content_hash();
    db.execute_raw(stmt(
        r#"INSERT INTO analysis_runs
             (id, repository_id, revision, scanner_contract, graph_sha256, status, limits, coverage, skipped, unresolved, finished_at)
           VALUES ($1, $2, $3, $4, $5, 'succeeded', $6, $7, $8, $9, now())
           ON CONFLICT (repository_id, revision, scanner_contract) DO UPDATE
             SET graph_sha256 = EXCLUDED.graph_sha256, status = EXCLUDED.status,
                 limits = EXCLUDED.limits, coverage = EXCLUDED.coverage, skipped = EXCLUDED.skipped,
                 unresolved = EXCLUDED.unresolved, error = NULL, started_at = now(), finished_at = now()"#,
        vec![
            run_id.into(), repository_id.into(), graph.rev.clone().into(),
            SCANNER_CONTRACT.into(), graph_sha256.into(),
            json!({"source": "preprovisioned_local_checkout"}).into(),
            serde_json::to_value(&graph.coverage).map_err(OrkiaError::internal)?.into(),
            serde_json::to_value(&graph.skipped).map_err(OrkiaError::internal)?.into(),
            serde_json::to_value(graph.unresolved).map_err(OrkiaError::internal)?.into(),
        ],
    )).await.map_err(OrkiaError::internal)?;
    let row = db.query_one_raw(stmt(
        "SELECT id FROM analysis_runs WHERE repository_id = $1 AND revision = $2 AND scanner_contract = $3",
        vec![repository_id.into(), graph.rev.clone().into(), SCANNER_CONTRACT.into()],
    )).await.map_err(OrkiaError::internal)?.ok_or(OrkiaError::NotFound)?;
    let run_id: Uuid = get(&row, "id")?;
    db.execute_raw(stmt(
        "DELETE FROM analysis_graph_nodes WHERE analysis_run_id = $1",
        vec![run_id.into()],
    ))
    .await
    .map_err(OrkiaError::internal)?;
    db.execute_raw(stmt(
        "DELETE FROM analysis_graph_edges WHERE analysis_run_id = $1",
        vec![run_id.into()],
    ))
    .await
    .map_err(OrkiaError::internal)?;
    for node in &graph.nodes {
        db.execute_raw(stmt(
            "INSERT INTO analysis_graph_nodes (analysis_run_id, node_id, kind, qualified_name, path, language, data) VALUES ($1, $2, $3, $4, $5, $6, $7)",
            vec![run_id.into(), node.id.0.clone().into(), node.kind.tag().into(), node.qualified_name.clone().into(), node.path.clone().into(), node.lang.clone().into(), serde_json::to_value(node).map_err(OrkiaError::internal)?.into()],
        )).await.map_err(OrkiaError::internal)?;
    }
    for edge in &graph.edges {
        db.execute_raw(stmt(
            "INSERT INTO analysis_graph_edges (analysis_run_id, from_node_id, to_node_id, relation, confidence, data) VALUES ($1, $2, $3, $4, $5, $6)",
            vec![run_id.into(), edge.from.0.clone().into(), edge.to.0.clone().into(), edge.rel.tag().into(), format!("{:?}", edge.confidence).to_ascii_lowercase().into(), serde_json::to_value(edge).map_err(OrkiaError::internal)?.into()],
        )).await.map_err(OrkiaError::internal)?;
    }
    Ok(())
}

async fn persist_failure(db: &DatabaseConnection, repository_id: Uuid, error: &str) -> Result<()> {
    db.execute_raw(stmt(
        r#"INSERT INTO analysis_runs (id, repository_id, revision, scanner_contract, status, error, finished_at)
           VALUES ($1, $2, 'unavailable', $3, 'failed', $4, now())
           ON CONFLICT (repository_id, revision, scanner_contract) DO UPDATE
             SET status = EXCLUDED.status, error = EXCLUDED.error,
                 started_at = now(), finished_at = now()"#,
        vec![Uuid::new_v4().into(), repository_id.into(), SCANNER_CONTRACT.into(), error.to_owned().into()],
    )).await.map_err(OrkiaError::internal)?;
    Ok(())
}

fn stmt(sql: impl Into<String>, values: Vec<sea_orm::Value>) -> Statement {
    Statement::from_sql_and_values(DbBackend::Postgres, sql.into(), values)
}

fn get<T: sea_orm::TryGetable>(row: &QueryResult, column: &str) -> Result<T> {
    row.try_get("", column).map_err(OrkiaError::internal)
}
