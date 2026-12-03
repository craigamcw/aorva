# Development instructions

Maintainer Craig Allan-McWilliams (craigamcw). AI-assisted development is disclosed. Every security invariant must be enforced across all reachable interfaces, not merely the intended happy path, and every security fix must include a negative regression test. Do not commit or push automatically, add AI co-author trailers, or change Git identity. Maintainer reviews and commits locally with verified email. Do not claim tests, proofs, benchmark results or guarantees that have not been established. Link work to issues; use public/synthetic data. Review privacy specification and threat model before code. Do not log raw records, gradients or sensitive telemetry. Use established privacy mechanisms, fail closed, test negative cases and concurrency. Migration policy: published migrations are immutable; every change lands as a new numbered migration; the installer records and verifies SHA-256 checksums (storage/migrations/README.md). Document assumptions and limitations.

## Guardrails for security fixes under CI pressure

When a CI failure invites a change that would weaken, bypass or complicate an
architectural decision already made (trust-root anchoring, least privilege,
append-only accounting), the agent must surface the conflict and the design
question in the report instead of "fixing" it locally. CI is a signal that the
design is incomplete; it is not more important than the boundary. Test-only
mechanisms (fixtures, harness identities, test logins, debug switches) never
belong in authoritative schema migrations, library APIs or CI workflows: they
are provisioned exclusively by the test harness and removed afterwards.

Every schema change must be validated against both a fresh installation and an existing installation of the previous published version. Replaced functions must have their obsolete signatures explicitly removed.

## Authoritative-boundary rule

Never duplicate authoritative database mutations in application-layer fast paths. Every optimisation must preserve the same privilege checks, transaction boundaries and invariants as the normal path: if a SQL definer already performs an operation securely under the installer's role, the application layer may read (for classification or snapshotting) but must route every mutation through that definer, even at the cost of a redundant round trip.

## Race-safe cluster-level role provisioning rule

PostgreSQL roles are cluster-level objects, while migration locks are
database-local: two concurrent installers can both observe a role absent and
both attempt CREATE ROLE. The `IF NOT EXISTS (...) THEN CREATE ROLE ...`
probe is therefore a known race, never acceptable. Every CREATE ROLE in a
migration uses the established pattern: BEGIN ... CREATE ROLE ... EXCEPTION
WHEN duplicate_object THEN NULL ... END, followed by an explicit attribute
verification (e.g. NOLOGIN) that fails closed.

## Negative-control evidence rule

A negative-control test or benchmark control is EVIDENCE only when it has
reached the intended enforcement boundary and observed the SPECIFIC expected
security rejection. A missing configuration key, connection failure,
timeout, migration error or any unrelated failure must fail the experiment;
it must never be counted as a successful adversarial refusal. Controls
assert the refusal reason and the post-state (for a refused disclosure: no
bytes released, no disclosure record, the permit not consumed by the
refused attempt).
