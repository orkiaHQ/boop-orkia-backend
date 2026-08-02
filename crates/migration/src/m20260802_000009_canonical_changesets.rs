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
CREATE TABLE canonical_changesets (
  changeset_id uuid NOT NULL,
  revision integer NOT NULL CHECK (revision >= 0),
  submission_id uuid NOT NULL UNIQUE,
  coordinator_repository_id uuid NOT NULL,
  signer_id uuid NOT NULL,
  signer_public_key text NOT NULL,
  payload_base64 text NOT NULL,
  payload_sha256 text NOT NULL,
  signature text NOT NULL,
  payload jsonb NOT NULL,
  status text NOT NULL DEFAULT 'proposed',
  submitted_by uuid REFERENCES users(id) ON DELETE SET NULL,
  submitted_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (changeset_id, revision),
  UNIQUE (changeset_id, payload_sha256)
);
CREATE INDEX canonical_changesets_latest_idx
  ON canonical_changesets(changeset_id, revision DESC);
CREATE INDEX canonical_changesets_repository_idx
  ON canonical_changesets(coordinator_repository_id, submitted_at DESC);
"#;

const DOWN_SQL: &str = r#"
DROP TABLE IF EXISTS canonical_changesets;
"#;
