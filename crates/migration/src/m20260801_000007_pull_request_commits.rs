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
CREATE TABLE pull_request_commits (
  pull_request_id uuid NOT NULL REFERENCES pull_requests(id) ON DELETE CASCADE,
  oid text NOT NULL,
  head_sha text NOT NULL,
  message text NOT NULL DEFAULT '',
  authored_at timestamptz,
  data jsonb NOT NULL DEFAULT '{}'::jsonb,
  observed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(pull_request_id, oid)
);
CREATE INDEX pull_request_commits_head_idx
  ON pull_request_commits(pull_request_id, head_sha);
"#;

const DOWN_SQL: &str = r#"
DROP TABLE IF EXISTS pull_request_commits;
"#;
