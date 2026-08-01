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
CREATE TABLE github_installations (
  installation_external_id text PRIMARY KEY,
  account_external_id text,
  account_login text,
  target_type text,
  permissions jsonb NOT NULL DEFAULT '{}'::jsonb,
  events jsonb NOT NULL DEFAULT '[]'::jsonb,
  status text NOT NULL DEFAULT 'active',
  installed_by uuid REFERENCES users(id),
  installed_at timestamptz,
  suspended_at timestamptz,
  removed_at timestamptz,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX outbox_repository_sync_singleflight_idx
  ON outbox_messages(aggregate_id)
  WHERE subject = 'orkia.connector.github.sync_repository' AND state IN ('pending', 'publishing');

CREATE UNIQUE INDEX sync_conflicts_one_open_idx
  ON sync_conflicts(connector, entity_type, entity_id)
  WHERE state = 'open';

CREATE UNIQUE INDEX gate_policies_one_active_idx
  ON gate_policies(repository_id)
  WHERE state = 'active';

CREATE INDEX repository_connections_installation_idx
  ON repository_connections(provider, installation_external_id, status);
"#;

const DOWN_SQL: &str = r#"
DROP INDEX IF EXISTS repository_connections_installation_idx;
DROP INDEX IF EXISTS gate_policies_one_active_idx;
DROP INDEX IF EXISTS sync_conflicts_one_open_idx;
DROP INDEX IF EXISTS outbox_repository_sync_singleflight_idx;
DROP TABLE IF EXISTS github_installations;
"#;
