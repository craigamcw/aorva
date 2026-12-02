# Persistence (executed)

`storage/schema.sql` has been executed on PostgreSQL 16.4 (disposable local cluster, Zonky binaries): three tables, three functions, all function semantics verified live. The authoritative accessor is the SQLx store in `crates/aorva-store` with integration tests (`tests/store.rs`) covering idempotency, conflict, over-cap denial, reconciliation, the fail-closed incident freeze, the release-check negative matrix, 100-task concurrent reservations under cap 10, and crash behaviour (open-transaction abort; committed state survives session termination). CI runs the same tests against a PostgreSQL 16 service.

Run locally: `export DATABASE_URL=postgres://postgres@127.0.0.1:54329/postgres` (point at any disposable cluster), then `cargo test -p aorva-store`.

Still outstanding for a production deployment: operator authentication and roles, immutable artifact storage behind `release_check`, a durable release outbox, and deployment validation. Do not deploy with sensitive data. Reconciliation values remain trusted operator inputs.
