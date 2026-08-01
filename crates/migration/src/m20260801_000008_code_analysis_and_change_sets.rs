use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(UP_SQL).await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(DOWN_SQL)
            .await?;
        Ok(())
    }
}

const UP_SQL: &str = r#"
CREATE TABLE analysis_runs (
  id uuid PRIMARY KEY,
  repository_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  revision text NOT NULL,
  scanner_contract text NOT NULL,
  graph_sha256 text,
  status text NOT NULL,
  limits jsonb NOT NULL DEFAULT '{}'::jsonb,
  coverage jsonb NOT NULL DEFAULT '{}'::jsonb,
  skipped jsonb NOT NULL DEFAULT '[]'::jsonb,
  unresolved jsonb NOT NULL DEFAULT '{}'::jsonb,
  error text,
  started_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  UNIQUE(repository_id, revision, scanner_contract)
);
CREATE INDEX analysis_runs_latest_idx ON analysis_runs(repository_id, finished_at DESC);

CREATE TABLE analysis_graph_nodes (
  analysis_run_id uuid NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,
  node_id text NOT NULL,
  kind text NOT NULL,
  qualified_name text NOT NULL,
  path text,
  language text,
  data jsonb NOT NULL,
  PRIMARY KEY(analysis_run_id, node_id)
);
CREATE TABLE analysis_graph_edges (
  analysis_run_id uuid NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,
  from_node_id text NOT NULL,
  to_node_id text NOT NULL,
  relation text NOT NULL,
  confidence text NOT NULL,
  data jsonb NOT NULL,
  PRIMARY KEY(analysis_run_id, from_node_id, to_node_id, relation)
);

CREATE TABLE change_set_runs (
  id uuid PRIMARY KEY,
  namespace_id uuid NOT NULL REFERENCES namespaces(id) ON DELETE CASCADE,
  algorithm_contract text NOT NULL,
  input_sha256 text NOT NULL,
  status text NOT NULL,
  artifact_count integer NOT NULL DEFAULT 0,
  evidence jsonb NOT NULL DEFAULT '[]'::jsonb,
  error text,
  computed_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(namespace_id, algorithm_contract, input_sha256)
);
CREATE INDEX change_set_runs_latest_idx ON change_set_runs(namespace_id, computed_at DESC);

CREATE TABLE change_sets (
  id uuid PRIMARY KEY,
  namespace_id uuid NOT NULL REFERENCES namespaces(id) ON DELETE CASCADE,
  run_id uuid NOT NULL REFERENCES change_set_runs(id) ON DELETE CASCADE,
  detection_key text NOT NULL,
  title text NOT NULL,
  title_source text NOT NULL,
  confidence text NOT NULL,
  metrics jsonb NOT NULL,
  signals jsonb NOT NULL,
  evidence jsonb NOT NULL,
  active boolean NOT NULL DEFAULT true,
  computed_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(namespace_id, detection_key)
);
CREATE INDEX change_sets_active_idx ON change_sets(namespace_id, active, computed_at DESC);

CREATE TABLE change_set_members (
  change_set_id uuid NOT NULL REFERENCES change_sets(id) ON DELETE CASCADE,
  pull_request_id uuid NOT NULL REFERENCES pull_requests(id) ON DELETE CASCADE,
  repository_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  role text NOT NULL,
  ordinal integer NOT NULL,
  PRIMARY KEY(change_set_id, pull_request_id)
);
CREATE TABLE change_set_edges (
  change_set_id uuid NOT NULL REFERENCES change_sets(id) ON DELETE CASCADE,
  from_pull_request_id uuid NOT NULL REFERENCES pull_requests(id) ON DELETE CASCADE,
  to_pull_request_id uuid NOT NULL REFERENCES pull_requests(id) ON DELETE CASCADE,
  kind text NOT NULL,
  evidence jsonb NOT NULL,
  PRIMARY KEY(change_set_id, from_pull_request_id, to_pull_request_id, kind)
);
CREATE TABLE change_set_relations (
  source_change_set_id uuid NOT NULL REFERENCES change_sets(id) ON DELETE CASCADE,
  target_change_set_id uuid NOT NULL REFERENCES change_sets(id) ON DELETE CASCADE,
  kind text NOT NULL,
  direction text NOT NULL,
  evidence jsonb NOT NULL,
  PRIMARY KEY(source_change_set_id, target_change_set_id, kind, direction)
);
"#;

const DOWN_SQL: &str = r#"
DROP TABLE IF EXISTS change_set_edges;
DROP TABLE IF EXISTS change_set_relations;
DROP TABLE IF EXISTS change_set_members;
DROP TABLE IF EXISTS change_sets;
DROP TABLE IF EXISTS change_set_runs;
DROP TABLE IF EXISTS analysis_graph_edges;
DROP TABLE IF EXISTS analysis_graph_nodes;
DROP TABLE IF EXISTS analysis_runs;
"#;
