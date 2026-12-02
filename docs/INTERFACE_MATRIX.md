# Security invariants x interfaces

For every invariant below: all interfaces capable of violating it, where it is
enforced, and the negative regression test that pins it. Interfaces: R (Rust
store API), C (CLI), P (Python pipeline/verifier), S (raw SQL with an
unrestricted role), F (file/fixture artifacts), T (third-party verifier run).

| Invariant | Interfaces that can violate it | Enforcement | Negative test |
|---|---|---|---|
| Reconciliation only through the verified chain | R, C, S, P | reconcile removed from transition(); SQL transition_job refuses reconcile without an evidence digest; release needs a committed event with a digest | unsigned_reconcile_denied_and_release_requires_evidence (R + S) |
| Trust root never chosen by callers | R, C, P, T | key parsed from trusted configuration at connect; CLI reads AORVA_OPERATOR_VK_HEX from its process environment; the verifier requires an independently provisioned key and ignores bundle copies | token trust-root anchors (R); A1/A2 in test_verifier.py (P/T) |
| Signed token claims cover reservations | R, S | policy exact match, caps cover the reservation, checked before the binding match | token_claims_and_noncanonical_bytes_rejected (R) |
| Authorisation is unique and bound at start | R, C, S, P | plain start denied; bind_execution consumes the auth id once; reconcile must settle the bound auth id and token digest, re-checked in SQL | execution_requires_bound_authorisation; least_privilege_reconcile_restricted_to_verify_boundary |
| Execution replay cannot accrue privacy loss | R, S, C, P | binding is one-time; further execution requires a fresh reservation and authorisation inside the accounting caps | execution_requires_bound_authorisation (distinct from settlement) |
| Signed, hashed and stored bytes are identical | R, S, P, T | non-canonical submissions rejected before signature checks; the SQL boundary stores the digest of the submitted bytes; the verifier re-verifies over the authenticated bytes | token_claims_and_noncanonical_bytes_rejected (R); A5 (T) |
| Evidence is worker-signed under the token-pinned key | R, S, P, T | the store verifies the worker signature under the token's pinned key; the verifier restores the same check over the authenticated bytes | signed_evidence_chain tests (R); A5/A7 (T) |
| Independent verification precedes release | S (release_check), P, C | release_check requires a pass receipt bound to the committed event's evidence digest; the pipeline asserts blocked-without-then-eligible-with | release_requires_independent_verification_receipt; pipeline release assertions |
| Receipts cannot be fabricated by the accounting side | S, C | record_receipt executable only by the verification-boundary role | least_privilege_reconcile_restricted_to_verify_boundary |
| Tokens cannot be replayed or forged in time | R, C, P, T | exp/iat window enforced at binding and reconciliation; future-dated tokens rejected beyond skew; audit mode separates historical validity | future_dated_tokens_rejected (R); A4 (T) |
| Credentials stay out of evidence artifacts | F, P | the generator refuses to write a bundle containing db_url; CI guard fails on any tracked *.json with db_url; the stale fixture was removed | CI guard job |
| Evidence artifacts cannot be tampered in transit | P, T | verifier derives everything from the authenticated bytes; the bundle copy must equal the parsed record | A5/A6 (T) |
| Schema changes cannot regress the boundary | R, S | versioned migrations run in order inside transactions; the migration files carry the constraints, not the bootstrap skip | bootstrap_conflicts_rejected_and_migrations_upgrade |
| Bootstrap cannot silently diverge | R, S | seed() rejects conflicting caps or policy | bootstrap_conflicts_rejected_and_migrations_upgrade |
| Cleanup cannot touch foreign databases | C | run_drop accepts only aorva_-prefixed names | reviewed manually; format + prefix validation in validate_db_name path |

Known limits (documented, not hidden): signature authenticity is not execution
provenance (A3.1 in specifications/ACCOUNTING_COMPLETENESS.md); the accountant
estimate remains an untrusted input (A4); the release artifact binds the
serialised results digest, not persisted checkpoint bytes (checkpoint-artifact
provenance remains on the roadmap); Store::pool_ref is a tooling accessor and
the operator and database remain trusted per the threat model, so a compromised
store process is out of scope until the trust-boundary milestone.
