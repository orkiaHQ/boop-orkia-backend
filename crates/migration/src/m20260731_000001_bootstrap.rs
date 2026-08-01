use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(BOOTSTRAP_SQL)
            .await?;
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

const BOOTSTRAP_SQL: &str = r#"
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE users (
  id uuid PRIMARY KEY,
  login text NOT NULL UNIQUE,
  display_name text,
  avatar_url text,
  locale text NOT NULL DEFAULT 'en',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE external_identities (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider text NOT NULL,
  external_id text NOT NULL,
  login text NOT NULL,
  profile jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(provider, external_id)
);

CREATE TABLE github_credentials (
  user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  access_ciphertext bytea NOT NULL,
  access_nonce bytea NOT NULL,
  refresh_ciphertext bytea,
  refresh_nonce bytea,
  expires_at timestamptz,
  refresh_expires_at timestamptz,
  revoked_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash text NOT NULL UNIQUE,
  expires_at timestamptz NOT NULL,
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX sessions_user_idx ON sessions(user_id);

CREATE TABLE oauth_states (
  state_hash text PRIMARY KEY,
  return_to text NOT NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE namespaces (
  id uuid PRIMARY KEY,
  slug text NOT NULL UNIQUE,
  display_name text NOT NULL,
  kind text NOT NULL,
  visibility text NOT NULL DEFAULT 'public',
  revision bigint NOT NULL DEFAULT 1,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE memberships (
  namespace_id uuid NOT NULL REFERENCES namespaces(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role text NOT NULL,
  source text NOT NULL DEFAULT 'orkia',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(namespace_id, user_id)
);

CREATE TABLE repositories (
  id uuid PRIMARY KEY,
  namespace_id uuid NOT NULL REFERENCES namespaces(id),
  slug text NOT NULL,
  display_name text NOT NULL,
  description text,
  visibility text NOT NULL,
  default_branch text,
  readme_markdown text,
  license_spdx text,
  languages jsonb NOT NULL DEFAULT '{}'::jsonb,
  counters jsonb NOT NULL DEFAULT '{}'::jsonb,
  settings jsonb NOT NULL DEFAULT '{}'::jsonb,
  revision bigint NOT NULL DEFAULT 1,
  sync_state text NOT NULL DEFAULT 'pending',
  last_synced_at timestamptz,
  tombstoned_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(namespace_id, slug)
);

CREATE TABLE repository_connections (
  id uuid PRIMARY KEY,
  repository_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  provider text NOT NULL,
  installation_external_id text,
  repository_external_id text NOT NULL,
  owner_external_id text,
  full_name text NOT NULL,
  permissions jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'active',
  last_external_revision text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(provider, repository_external_id)
);

CREATE TABLE issues (
  id uuid PRIMARY KEY,
  repository_id uuid NOT NULL REFERENCES repositories(id),
  number bigint,
  title text NOT NULL,
  body text NOT NULL DEFAULT '',
  state text NOT NULL DEFAULT 'open',
  author_user_id uuid REFERENCES users(id),
  origin text NOT NULL,
  revision bigint NOT NULL DEFAULT 1,
  sync_state text NOT NULL DEFAULT 'pending',
  data jsonb NOT NULL DEFAULT '{}'::jsonb,
  tombstoned_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(repository_id, number)
);

CREATE TABLE comments (
  id uuid PRIMARY KEY,
  repository_id uuid REFERENCES repositories(id),
  subject_type text NOT NULL,
  subject_id uuid NOT NULL,
  body text NOT NULL,
  author_user_id uuid REFERENCES users(id),
  origin text NOT NULL,
  revision bigint NOT NULL DEFAULT 1,
  sync_state text NOT NULL DEFAULT 'pending',
  data jsonb NOT NULL DEFAULT '{}'::jsonb,
  tombstoned_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE pull_requests (
  id uuid PRIMARY KEY,
  repository_id uuid NOT NULL REFERENCES repositories(id),
  number bigint,
  title text NOT NULL,
  body text NOT NULL DEFAULT '',
  state text NOT NULL,
  head_sha text,
  base_sha text,
  author_external_id text,
  origin text NOT NULL,
  revision bigint NOT NULL DEFAULT 1,
  sync_state text NOT NULL DEFAULT 'synced',
  data jsonb NOT NULL DEFAULT '{}'::jsonb,
  tombstoned_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(repository_id, number)
);

CREATE TABLE pull_request_files (
  id uuid PRIMARY KEY,
  pull_request_id uuid NOT NULL REFERENCES pull_requests(id) ON DELETE CASCADE,
  path text NOT NULL,
  status text NOT NULL,
  additions integer NOT NULL DEFAULT 0,
  deletions integer NOT NULL DEFAULT 0,
  patch text,
  data jsonb NOT NULL DEFAULT '{}'::jsonb,
  UNIQUE(pull_request_id, path)
);

CREATE TABLE reviews (
  id uuid PRIMARY KEY,
  pull_request_id uuid NOT NULL REFERENCES pull_requests(id) ON DELETE CASCADE,
  state text NOT NULL,
  body text,
  author_external_id text,
  submitted_at timestamptz,
  data jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE discussions (
  id uuid PRIMARY KEY,
  repository_id uuid NOT NULL REFERENCES repositories(id),
  number bigint,
  title text NOT NULL,
  body text NOT NULL DEFAULT '',
  state text NOT NULL DEFAULT 'open',
  origin text NOT NULL,
  revision bigint NOT NULL DEFAULT 1,
  data jsonb NOT NULL DEFAULT '{}'::jsonb,
  tombstoned_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(repository_id, number)
);

CREATE TABLE checks (
  id uuid PRIMARY KEY,
  repository_id uuid NOT NULL REFERENCES repositories(id),
  pull_request_id uuid REFERENCES pull_requests(id),
  name text NOT NULL,
  status text NOT NULL,
  conclusion text,
  external_url text,
  data jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE releases (
  id uuid PRIMARY KEY,
  repository_id uuid NOT NULL REFERENCES repositories(id),
  tag_name text NOT NULL,
  name text,
  body text,
  published_at timestamptz,
  data jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(repository_id, tag_name)
);

CREATE TABLE entity_versions (
  id uuid PRIMARY KEY,
  entity_type text NOT NULL,
  entity_id uuid NOT NULL,
  revision bigint NOT NULL,
  origin text NOT NULL,
  actor_user_id uuid REFERENCES users(id),
  snapshot jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(entity_type, entity_id, revision)
);
CREATE INDEX entity_versions_lookup_idx ON entity_versions(entity_type, entity_id, revision DESC);

CREATE TABLE external_observations (
  id uuid PRIMARY KEY,
  provider text NOT NULL,
  kind text NOT NULL,
  request_id text NOT NULL,
  external_id text,
  checksum text NOT NULL,
  headers jsonb NOT NULL DEFAULT '{}'::jsonb,
  payload jsonb NOT NULL,
  observed_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(provider, request_id, checksum)
);

CREATE TABLE external_bindings (
  id uuid PRIMARY KEY,
  provider text NOT NULL,
  entity_type text NOT NULL,
  entity_id uuid NOT NULL,
  external_id text NOT NULL,
  external_url text,
  external_revision text,
  last_observation_id uuid REFERENCES external_observations(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(provider, entity_type, external_id),
  UNIQUE(provider, entity_type, entity_id)
);

CREATE TABLE audit_events (
  id uuid PRIMARY KEY,
  event_type text NOT NULL,
  actor_user_id uuid REFERENCES users(id),
  entity_type text NOT NULL,
  entity_id uuid NOT NULL,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  occurred_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE webhook_deliveries (
  id uuid PRIMARY KEY,
  provider text NOT NULL,
  delivery_id text NOT NULL,
  event text NOT NULL,
  action text,
  signature text NOT NULL,
  checksum text NOT NULL,
  headers jsonb NOT NULL,
  payload jsonb NOT NULL,
  processing_state text NOT NULL DEFAULT 'pending',
  error text,
  received_at timestamptz NOT NULL DEFAULT now(),
  processed_at timestamptz,
  UNIQUE(provider, delivery_id)
);

CREATE TABLE sync_operations (
  id uuid PRIMARY KEY,
  connector text NOT NULL,
  operation text NOT NULL,
  entity_type text NOT NULL,
  entity_id uuid NOT NULL,
  requested_revision bigint NOT NULL,
  state text NOT NULL DEFAULT 'pending',
  attempts integer NOT NULL DEFAULT 0,
  external_result jsonb,
  last_error text,
  next_attempt_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX sync_operations_pending_idx ON sync_operations(state, next_attempt_at);

CREATE TABLE sync_cursors (
  connector text NOT NULL,
  scope_type text NOT NULL,
  scope_id uuid NOT NULL,
  resource_kind text NOT NULL,
  cursor text,
  etag text,
  last_modified text,
  last_synced_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(connector, scope_type, scope_id, resource_kind)
);

CREATE TABLE sync_conflicts (
  id uuid PRIMARY KEY,
  connector text NOT NULL,
  entity_type text NOT NULL,
  entity_id uuid NOT NULL,
  base_revision bigint NOT NULL,
  base_snapshot jsonb NOT NULL,
  orkia_snapshot jsonb NOT NULL,
  external_snapshot jsonb NOT NULL,
  state text NOT NULL DEFAULT 'open',
  resolved_by uuid REFERENCES users(id),
  resolution jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  resolved_at timestamptz
);

CREATE TABLE outbox_messages (
  id uuid PRIMARY KEY,
  subject text NOT NULL,
  aggregate_type text NOT NULL,
  aggregate_id uuid NOT NULL,
  payload jsonb NOT NULL,
  state text NOT NULL DEFAULT 'pending',
  attempts integer NOT NULL DEFAULT 0,
  available_at timestamptz NOT NULL DEFAULT now(),
  locked_at timestamptz,
  published_at timestamptz,
  last_error text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX outbox_pending_idx ON outbox_messages(state, available_at, created_at);

CREATE TABLE consumer_receipts (
  consumer text NOT NULL,
  message_id text NOT NULL,
  processed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(consumer, message_id)
);

CREATE TABLE idempotency_keys (
  user_id uuid NOT NULL REFERENCES users(id),
  operation text NOT NULL,
  key text NOT NULL,
  entity_id uuid NOT NULL,
  response jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(user_id, operation, key)
);

CREATE TABLE feed_entries (
  id uuid PRIMARY KEY,
  namespace_id uuid REFERENCES namespaces(id),
  repository_id uuid REFERENCES repositories(id),
  kind text NOT NULL,
  title text NOT NULL,
  summary text,
  dedupe_key text,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  occurred_at timestamptz NOT NULL DEFAULT now(),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX feed_dedupe_idx ON feed_entries(dedupe_key) WHERE dedupe_key IS NOT NULL;

CREATE TABLE inbox_threads (
  id uuid PRIMARY KEY,
  kind text NOT NULL,
  repository_id uuid REFERENCES repositories(id),
  subject_type text NOT NULL,
  subject_id uuid,
  title text NOT NULL,
  summary text,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE inbox_items (
  id uuid PRIMARY KEY,
  thread_id uuid NOT NULL REFERENCES inbox_threads(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  state text NOT NULL DEFAULT 'unread',
  priority smallint NOT NULL DEFAULT 0,
  snoozed_until timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(thread_id, user_id)
);

CREATE TABLE gate_policies (
  id uuid PRIMARY KEY,
  repository_id uuid NOT NULL REFERENCES repositories(id),
  version integer NOT NULL,
  state text NOT NULL DEFAULT 'active',
  definition jsonb NOT NULL,
  created_by uuid NOT NULL REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(repository_id, version)
);

CREATE TABLE gate_runs (
  id uuid PRIMARY KEY,
  policy_id uuid NOT NULL REFERENCES gate_policies(id),
  repository_id uuid NOT NULL REFERENCES repositories(id),
  subject_type text NOT NULL,
  subject_id uuid NOT NULL,
  gate_kind text NOT NULL,
  state text NOT NULL DEFAULT 'pending',
  required_count integer NOT NULL DEFAULT 1,
  current_count integer NOT NULL DEFAULT 0,
  evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
  revision bigint NOT NULL DEFAULT 1,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE vouches (
  id uuid PRIMARY KEY,
  gate_run_id uuid NOT NULL REFERENCES gate_runs(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id),
  note text,
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  UNIQUE(gate_run_id, user_id)
);
"#;

const DOWN_SQL: &str = r#"
DROP TABLE IF EXISTS vouches, gate_runs, gate_policies, inbox_items, inbox_threads,
feed_entries, idempotency_keys, consumer_receipts, outbox_messages, sync_conflicts,
sync_cursors, sync_operations, webhook_deliveries, audit_events, external_bindings,
external_observations, entity_versions, releases, checks, discussions, reviews,
pull_request_files, pull_requests, comments, issues, repository_connections,
repositories, memberships, namespaces, oauth_states, sessions, github_credentials,
external_identities, users CASCADE;
"#;
