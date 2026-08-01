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
CREATE TABLE pull_request_shapes (
  id uuid PRIMARY KEY,
  pull_request_id uuid NOT NULL REFERENCES pull_requests(id) ON DELETE CASCADE,
  head_sha text NOT NULL,
  formula_contract text NOT NULL,
  evidence_sha256 text NOT NULL,
  baseline_sha256 text,
  axes jsonb NOT NULL,
  provenance jsonb NOT NULL,
  evidence jsonb NOT NULL,
  computed_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(pull_request_id, head_sha, formula_contract)
);
CREATE INDEX pull_request_shapes_latest_idx
  ON pull_request_shapes(pull_request_id, computed_at DESC);
"#;

const DOWN_SQL: &str = r#"
DROP TABLE IF EXISTS pull_request_shapes;
"#;
