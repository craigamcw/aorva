# Security invariants x interfaces

For every invariant below: all interfaces capable of violating it, where it is
enforced, and the negative regression test that pins it. Interfaces: R (Rust
store API), C (CLI), P (Python pipeline/verifier), S (raw SQL with an
unrestricted role), F (file/fixture artifacts), T (third-party verifier run).

| Invariant | Interfaces that can violate it | Enforcement | Negative test |
|---|---|---|---|
| Reconciliation only through the verified chain | R, C, S, P | reconcile removed from transition(); SQL transition_job refuses reconcile without an evidence digest; reconcile refuses a session without the aorva_verify membership (survives definer context); release needs a committed event with a digest | unsigned_reconcile_denied_and_release_requires_evidence (R + S); pipeline PASS RT1 runs a live application-identity reconcile attempt that must fail |
| Trust root never chosen by callers | R, C, P, T | key parsed from trusted configuration at connect; CLI reads AORVA_OPERATOR_VK_HEX from its process environment; the verifier requires an independently provisioned key and ignores bundle copies | token trust-root anchors (R); A1/A2 in test_verifier.py (P/T) |
| Signed token claims cover reservations | R, S | policy exact match, caps cover the reservation, checked before the binding match | token_claims_and_noncanonical_bytes_rejected (R) |
| Authorisation is unique and bound at start | R, C, S, P | plain start denied; bind_execution consumes the auth id once; reconcile must settle the bound auth id and token digest, re-checked in SQL | execution_requires_bound_authorisation; least_privilege_reconcile_restricted_to_verify_boundary |
| Execution replay cannot accrue privacy loss | R, S, C, P | binding is one-time; further execution requires a fresh reservation and authorisation inside the accounting caps | execution_requires_bound_authorisation (distinct from settlement) |
| Signed, hashed and stored bytes are identical | R, S, P, T | non-canonical submissions rejected before signature checks; the SQL boundary stores the digest of the submitted bytes; the verifier re-verifies over the authenticated bytes | token_claims_and_noncanonical_bytes_rejected (R); A5 (T) |
| Evidence is worker-signed under the token-pinned key | R, S, P, T | the store verifies the worker signature under the token's pinned key; the verifier restores the same check over the authenticated bytes | signed_evidence_chain tests (R); A5/A7 (T) |
| Independent verification precedes release | S (release_check), P, C | the legacy unsigned record_receipt path is REMOVED; release_check accepts only the LATEST receipt row per (job, evidence digest) carrying signature, verifier key, matching token digest and bounds agreeing with the reservation and reconciled values | release_requires_independent_verification_receipt; unsigned_receipts_cannot_unlock_release; pipeline release assertions under restricted identities |
| Receipts cannot be fabricated by the accounting side | S, C | the unsigned record_receipt function is dropped; the only receipt path is store_authenticated_receipt, a definer INSERT carrying the signature, verifier key, token digest and the hash of the authenticated canonical bytes; EXECUTE granted to aorva_verify only | unsigned_receipts_cannot_unlock_release; least_privilege_reconcile_restricted_to_verify_boundary |
| Tokens cannot be replayed or forged in time | R, C, P, T | exp/iat window enforced at binding and reconciliation; future-dated tokens rejected beyond skew; audit mode separates historical validity | future_dated_tokens_rejected (R); A4 (T) |
| Credentials stay out of evidence artifacts | F, P | the generator refuses to write a bundle containing db_url; CI guard fails on any tracked *.json with db_url; the stale fixture was removed | CI guard job |
| Evidence artifacts cannot be tampered in transit | P, T | verifier derives everything from the authenticated bytes; the bundle copy must equal the parsed record | A5/A6 (T) |
| Schema changes cannot regress the boundary | R, S | versioned migrations run in order inside transactions; the migration files carry the constraints, not the bootstrap skip | bootstrap_conflicts_rejected_and_migrations_upgrade |
| Bootstrap cannot silently diverge | R, S | seed() rejects conflicting caps or policy | bootstrap_conflicts_rejected_and_migrations_upgrade |
| Authoritative schema never provisions usable logins | S, C | migrations create only NOLOGIN owner/group roles; migration 011 drops or disables accounts left by earlier schemas (best-effort cross-database drop, NOLOGIN fallback); the remediation is covered by the no-login regression test against a database upgraded from the legacy state | no_login_roles_in_authoritative_schema |
| Receipt ingestion works with restricted verification credentials | R, S, P | the store's reconcile reads are SELECT-only at the verification boundary; all mutations remain definer-only; the pipeline's receipt step runs under the aorva_verify member with no admin connection | full pipeline run in CI (bootstrap is the only admin step) |
| Receipt replay cannot undo revocation | R, S | submissions are append-only; the hash of the authenticated canonical bytes is UNIQUE (byte-identical replay refused); verified_at is monotonic across verifiers for the evidence; release reads the LATEST row and any newer failure/revocation dominates | replay_cannot_undo_revocation |
| SECURITY DEFINER cannot be shadowed via pg_temp | S | search_path pins pg_catalog, public, pg_temp EXPLICITLY last on every privileged function; every authoritative relation and function reference is schema-qualified; runtime roles hold no CREATE on the schema | reviewed manually; migrations 013 redefines every privileged function with the hardened path |
| Verifier trust root cannot be chosen by a receipt | R, C | record_signed_receipt takes NO key argument; the verifying key comes from StoreConfig (validated loudly at connect); the CLI wires AORVA_VERIFIER_VK_HEX from its environment; receipts without an anchored key fail with NotConfigured | receipt_trust_root_anchored_in_config (R) |
| Cleanup cannot touch foreign databases | C | run_drop accepts only aorva_-prefixed names | reviewed manually; format + prefix validation in validate_db_name path |

Known limits (documented, not hidden): signature authenticity is not execution
provenance (A3.1 in specifications/ACCOUNTING_COMPLETENESS.md); the accountant
estimate remains an untrusted input (A4); the release artifact binds the
serialised results digest, not persisted checkpoint bytes (checkpoint-artifact
provenance remains on the roadmap); Store::pool_ref is a tooling accessor and
the operator and database remain trusted per the threat model, so a compromised
store process is out of scope until the trust-boundary milestone.
