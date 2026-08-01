# Contributing to Orkia backend

Contributions target `main` through pull requests. Use branches under
`boop/e2e/` for local end-to-end experiments and never merge an automated E2E
branch into `main`.

Before opening a pull request, run:

```bash
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

The backend is the source of record for multi-repository ChangeSets. Keep
wire contracts backward compatible and add an integration test for every
new ingestion or projection path.
