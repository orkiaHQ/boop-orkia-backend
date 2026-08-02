# Orkia backend

Orkia's source-of-record backend. GitHub is a connector: every received observation and every Orkia-authored mutation is persisted before asynchronous replication.

The workspace tracks the latest stable Rust toolchain and current stable crate releases.

## Local development

```bash
cp .env.example .env
docker compose up -d
cargo run -p orkia-migration
cargo run -p orkia-worker
cargo run -p orkia-server
```

To run the complete local stack with the existing riftr GitHub App without copying its secrets:

```bash
zsh scripts/dev-stack.zsh
```

The API listens on `http://127.0.0.1:8080`. GraphQL and GraphiQL are available at `/graphql`.
`GET /version` publishes the API package version and ChangeSet wire version.

Configure a GitHub App with repository metadata, issues, pull requests, discussions, checks and administration read access, plus checks write access. OAuth user tokens are used for human-attributed writes; installation tokens are used for imports, reconciliation and Orkia gate checks.

## Runtime

- `orkia-server` owns GraphQL, OAuth, webhooks, sessions and SSE.
- `orkia-worker` owns the transactional outbox publisher, durable JetStream consumers, scheduled reconciliation, projections, connector writes and DLQ routing.
- With `ORKIA_SCAN_ROOT` configured, the worker scans the read-only clone at
  `<root>/<repository_uuid>` after hydration and persists the graph as an
  `analysis_runs` projection. Clone provisioning is intentionally outside the
  application, so a GitHub credential never appears in a Git command line.
- PR hydration also recalculates the deterministic Change Set Detector V2 in
  the repository namespace. GraphQL exposes authorized projections through
  `repositoryChangeSets(repositoryId:)` and `repositoryAnalysis(repositoryId:)`.
- Reconciliation is single-flight per repository. Active repositories are reconsidered every 15 minutes; a full hydration is selected after six hours.
- GitHub observations retain the raw JSON, checksum and functional response headers. Credentials are encrypted and never copied into observations.

The product API is available at `/graphql`; a GraphiQL explorer is served by `GET /graphql` and the SDL by `/graphql/schema`. OAuth redirects, signed GitHub webhooks, health checks and the SSE event stream remain protocol-specific HTTP endpoints.

The frontend uses operation-based GraphQL types generated with the client preset. Refresh them from a running API with:

```bash
cd ../frontend
npm run generate:api
```

## Tests

```bash
ORKIA_TEST_DATABASE_URL=postgres://orkia:orkia@127.0.0.1:5438/orkia cargo test --workspace
```

The persistence integration test creates and drops its own uniquely named database. It verifies command idempotence, canonical persistence, revision/audit creation, sync/outbox creation, webhook deduplication and consumer receipts.

## Guarantees

- PostgreSQL is the permanent source of truth.
- NATS JetStream provides at-least-once delivery.
- The transactional outbox prevents a NATS outage from losing work.
- Consumer receipts make replay idempotent.
- GitHub failures never roll back an Orkia mutation.
- GitHub delivery payloads and API observations are retained as immutable JSONB.

No Git server, clone provisioner, LFS mirror, archive, or object storage is included in V1.
The optional scanner consumes pre-provisioned local clones only.
