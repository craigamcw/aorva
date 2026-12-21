# Transparency ledger

Aorva's transparency ledger: an append-only, RFC 6962-style Merkle tree of
authenticated receipt events with signed tree checkpoints and independently
verifiable inclusion and consistency proofs.

Status: research prototype (alpha). Nothing in this document claims
production readiness, execution provenance or an end-to-end differential
privacy guarantee.

## The five properties (keep them separate)

Conflating these five is the quickest way to overclaim. Each has its own
guarantee and its own trust assumptions:

1. **Receipt authenticity** — was this receipt signed by an authorised
   verifier?
   *Guarantee*: the store verifies the receipt's Ed25519 signature against
   the verifier key anchored in trusted configuration before the receipt
   persists; release eligibility requires authenticated metadata.
   *Assumption*: the verification service and its database credentials are
   in the trusted computing base (receipt ingestion carries assertions, it
   does not re-verify signatures inside PostgreSQL — documented residual).
2. **Receipt existence** — was a receipt for this job/evidence committed to
   the ledger?
   *Guarantee*: ledger events derive from authoritative persisted receipt
   rows in the same database transaction; an event cannot be created for a
   receipt the store does not hold, and the event's committed receipt hash
   equals the referenced row's hash.
   *Assumption*: the ledger service is honest at append time; existence in
   an unobserved ledger says nothing about what happened outside it.
3. **Ledger consistency** — has an observed history been extended without
   modification?
   *Guarantee*: RFC 9162 section 2.1.4.2 verification over the ledger's
   tree; one walk reconstructs BOTH the trusted old root and the claimed
   new root from the same proof elements; the auditor additionally re-hashes
   the presented history against the trusted old checkpoint before applying
   the proof.
   *Assumption*: the auditor has witnessed the old checkpoint outside the
   ledger service; the operator's signing key was not misused at witness
   time.
4. **Receipt-to-ledger completeness (property B)** — has every accepted
   receipt left a durable commitment, exactly once?
   *Guarantee* (mechanised by migrations 022 and 023): receipt ingestion
   writes a durable OBLIGATION row in the same transaction as the receipt;
   the authoritative append consumes the obligation in the same transaction
   that inserts the event. Invariant: at every instant, every accepted
   receipt durably has EXACTLY ONE of {a ledger event, a pending outbox
   obligation}. The ledger's `deliver_pending()` drain closes the gap after
   a crash; delivery and consumption are idempotent and serialised. This is
   a RELATIONAL guarantee about one PostgreSQL database - it holds as long
   as that database is durable and the ingestion path is the definer
   function, not a claim against a hostile database.
   *Assumption*: the store's honest-service assumption (receipt ingestion
   is the definer path); PostgreSQL durability; the crash window between
   this migration and later schema versions fails ingestion closed (a
   deployment is either pre-outbox without the guarantee or fully upgraded
   with it - see migration 022's comment).
5. **Accounting completeness (property D)** — have all relevant
   privacy-consuming executions been accounted for?
   *Status*: NOT established. The reserve -> execution -> receipt chain
   covers only reserved runs (specifications/ACCOUNTING_COMPLETENESS.md,
   A3.1). IMPORTANT DISTINCTION: receipt-to-ledger completeness (property 4)
   is about receipts the system ACCEPTED; accounting completeness is about
   executions that SHOULD have produced receipts. Property B is mechanised;
   property D is the open research problem and is NOT implied by B.
6. **Execution provenance** — did the actual computation obey the authorised
   privacy mechanism?
   *Status*: NOT established. The ledger commits receipt existence only. It
   cannot establish that an authorised execution actually happened, nor
   that physical training runs are bounded by what the accounting recorded.
   Neither property B nor property D claims provenance.

A Merkle tree is conventional engineering. Property B is now mechanised
relationally; the distinctive research contribution would be a formally
justified connection between authenticated execution evidence (toward
property D) and externally witnessed transparency; that connection is not
implemented here.

## What the ledger proves

1. **Inclusion**: a given authenticated receipt event exists in the tree at
   a given size, with a signed checkpoint binding the tree root.
2. **Consistency**: the ledger was only ever extended — any two snapshots
   (smaller m, larger n) can be proven consistent, so history cannot be
   silently rewritten between two observed points.
3. **Authoritative binding**: every event names the authoritative receipt
   hash it commits; one receipt commits at most once per ledger; the event
   fields are read from the persisted receipt row inside the commit
   transaction, so a caller-supplied commitment cannot enter the tree.

## What it does NOT prove

- **Tamper prevention.** The ledger is tamper-*evident*, not tamper-proof.
  Anyone with database access can delete or modify rows. Tampering is only
  ever detected when an auditor holds a prior signed checkpoint (or gossip)
  and compares it with the present tree. An unobserved ledger can be
  rewritten wholesale: an attacker who controls the ledger service may
  reproduce a complete, internally consistent history from any point it
  chooses, present different views to different auditors, or simply delete
  the ledger. Prevention requires that checkpoints are witnessed outside the
  ledger's own service boundary (published elsewhere, countersigned, or
  verified regularly by multiple parties) — witnessing is future work.
  This limitation is not fixable by more cryptography inside the service:
  it is a structural property of self-reported append-only logs.
- **Execution provenance** (property 5 above) and **accounting
  completeness** (property 4 above).
- **Differential privacy guarantees.** The epsilon values carried by receipts
  are estimates computed from untrusted inputs (specifications/PRIVACY_MODEL.md).
  Nothing in the tree strengthens those estimates.

## Verification algorithm (RFC 9162 section 2.1.4.2, verbatim)

Consistency verification is the STANDARD algorithm, not a custom
construction: the iterative fn/sn walk consumes the proof front-first,
accumulating `fr` (the reconstructed OLD root) and `sr` (the reconstructed
NEW root) from the same consumed elements, so the same proof establishes
both the trusted old checkpoint and the claimed new checkpoint. When the
old size is an exact power of two the walk prepends the trusted old root as
the first element, per step 2 of the RFC. Aorva additionally re-hashes the
presented old history against the trusted old checkpoint before applying
the proof (a strengthening over a pure-RFC auditor that holds only root
values).

Cross-validation, so internal round-trips are not the only evidence:

- Published worked examples: RFC 9162 section 2.1.5's seven-leaf tree; our
  constructor's emitted proofs match the RFC letter sequences exactly
  (PROOF(3, D[7]) = [c, d, g, l], PROOF(4, D[7]) = [l], PROOF(6, D[7]) =
  [i, j, k]) and the inclusion proofs for d0, d3, d4, d6 match [b, h, l],
  [c, g, l], [f, j, k], [i, k].
- An independent second implementation (a recursive RFC 6962 SUBPROOF
  mirror, structurally unlike the library's iterative walk) must agree with
  the library on every (m, n) prefix pair up to n = 24, including
  truncated, extended and byte-flipped negative inputs.
- Property-based tests (proptest) drive random tree sizes, hashes and
  mutations: honest proofs verify, every truncation/extension/flip rejects,
  and arbitrary malformed proofs are pure panic-safety verdicts.

Remaining verification-residual honesty: RFC 9162 publishes no numeric
hash vectors (the worked examples are symbolic), so the strongest available
published cross-check is the structural shape of the section 2.1.5 tree;
numeric cross-checks would need a third-party RFC-compatible implementation
in the loop. Reviewer note honoured: no additional cryptographic protocols
are layered on until an external adversarial review has checked THIS
implementation.

## Malformed-input policy

Both verifiers are panic-free on arbitrary input: proof elements are read
by checked index (never `remove(0)`/`pop()` on a `Vec`), degenerate sizes
(zero, inverted ranges, oversized depth bounds) fail closed, and any proof
shorter than the tree structure demands, longer than a one-sibling-per-
level depth bound, or with unconsumed trailing elements is rejected as a
padded or foreign proof. The negative battery (empty, every truncation,
oversized, padded, degenerate-size cases) is pinned by a test that was
written red-first against the panicking predecessor.

## Event format (version 1)

Domain separation via a versioned prefix, canonical JSON (alphabetical keys,
compact separators, UTF-8). The canonical bytes are what the leaf commits;
all numeric values are encoded as DECIMAL STRINGS (not JSON numbers) so the
encoding is unambiguous across languages and future schema versions:

```
AORVA-LEDGER-EVENT-v1\n{"committed_at":"1700000000","evidence_digest":"...64-hex...","job_id":"job1","kind":"receipt-recorded","receipt_hash":"...64-hex...","seq":"1","version":"1"}
```

leaf hash = SHA-256(0x00 || SHA-256(event bytes))  (RFC 6962 leaf node)
node hash = SHA-256(0x01 || left || right)         (RFC 6962 subtree node)

Event validation happens at EVERY ingestion boundary: `LedgerEvent::new`
accepts only version 1, the supported kinds, and 64-hex lowercase digests;
the struct's fields are private, so unvalidated construction or
post-construction mutation cannot produce events; the authoritative append
re-derives events from the persisted receipt row. Unsupported event
versions fail closed, as with receipt protocol versions.

## The receipt-to-ledger invariant (reviews 9-10)

With L the DESIGNATED ledger (trusted configuration stored in the database,
set once via the store's administrative path; migration 024), the
completeness property is:

    forall r in R_accepted:  E_L(r) + O_L(r) = 1

- R_accepted: accepted authenticated receipts
- E_L(r): the number of commitments for receipt r in ledger L
- O_L(r): the number of outstanding commitment obligations for r (and L)

It holds after migration (024 backfills obligations for eligible
historical receipts lacking commitments; receipts whose canonical metadata
predates migration 015 are outside the commitment scope - receipt_hash is
the commitment key and they have none), after receipt acceptance (022
writes the obligation in the acceptance transaction), after interrupted
delivery (the obligation persists), after successful delivery (023
consumes the obligation in the same transaction as the event) and under
concurrent retries (advisory lock + UNIQUE (ledger_id, receipt_hash) +
idempotent retrieval). The definer refuses appends from any ledger other
than the designated one and refuses everything while no designation
exists, so committing to ledger B can never discharge an obligation for
ledger A - the wrong-ledger regression test pins both directions.

This is a RELATIONAL guarantee about one PostgreSQL database; it is not a
claim against a hostile database, and it does not establish execution
completeness (below).

## Historical checkpoint recovery policy (review 10)

Checkpoints written before migration 021 carry no signed timestamp and no
canonical payload, and the original signed values were not persisted
reliably by the pre-021 implementation. Policy: they are NEVER rewritten or
re-signed. The NULL metadata columns mark them permanently as
pre-canonical; retrieval refuses them with an error naming this policy; a
newly generated checkpoint for a LARGER size is unaffected. Previously
witnessed commitments therefore remain distinguishable from newly generated
ones; an auditor needing the pre-canonical checkpoint's value relies on
whatever external witnessing existed at the time.

## Populated-database upgrade procedure (review 10, P0)

Migration 023's non-null event_canonical column cannot apply to a
populated version-20 ledger_events table (no default, no backfill in the
published migration) and published migrations are never rewritten. The
documented compatibility procedure, implemented in
`aorva_ledger::{prepare_populated_v20_upgrade, complete_populated_v20_upgrade}`:

1. **Prepare**: reconstruct every historical event's canonical bytes from
   its authoritative receipt (job, evidence digest, receipt hash, sequence,
   timestamp - the same validated construction the append boundary uses)
   and validate the reconstruction against the stored leaf payload. Any
   divergence or orphaned event fails EXPLICITLY with the offending receipt
   hash, changing nothing. On success the validated rows move to a scratch
   table so migration 023 applies to an empty table.
2. **Upgrade**: run the installer as usual (migrations 21-24 apply;
   024's backfill temporarily records obligations for the vacated
   receipts).
3. **Complete**: re-insert the validated rows with their reconstructed
   canonical bytes and ORIGINAL leaf indices, consuming the temporary
   obligations in the same transaction - restoring
   E_L(r) + O_L(r) = 1 atomically. Idempotent.

Historical commitments are never silently regenerated: validation precedes
and gates every step, the scratch rows preserve the stored leaf payloads
byte-for-byte, and the reconstruction equality is the same one the live
append boundary enforces.

## Abstract model of the combined protocol (review 12)

`proofs/check_model.py` models FOUR independent state dimensions and, after
review 12, reflects the implementation's actual receipt boundary:

1. Accounting lifecycle per workload: the settlement states plus the
   freeze flag, with BOTH running -> uncertain transitions - the ordinary
   non-freezing timeout (action 'uncertain') AND the over-cap incident
   (reconcile exceeding the reservation, which freezes).
2. Authenticated receipt history: zero or more receipts per workload, each
   pass / fail / revoked with a submission timestamp; committed and
   charged-uncertain workloads WITHOUT receipts are modelled; receipts are
   also accepted for RUNNING and UNCERTAIN workloads - the authoritative
   SQL ingestion boundary (012/013) requires the workload to exist with
   matching auth/token and in-reservation bounds, NOT settlement.
3. Ledger delivery per accepted receipt: pending / in_flight / committed;
   the idempotent fast path consumes any redundant obligation, so a state
   with E + O = 2 cannot persist.
4. Release: explicit release ATTEMPTS with independently checked
   preconditions and postconditions; ReleaseEligible(j) = committed AND an
   effective passing receipt AND an unfrozen domain (P8), with the
   effective verdict the (timestamp, fail-dominance) maximum so a stale or
   equal-time pass cannot override a revocation.

The fused atomic transition remains RECEIPT ACCEPTANCE + OBLIGATION
CREATION (migration 022). The durable maintenance state of migration 026
refuses runtime appends and checkpoints across the whole historical-
upgrade window, and designation reconciles obligations transactionally at
first configuration (repairing the unset-designation edge).

Non-vacuity is mechanical: the mutation battery runs EIGHT broken
transition implementations (acceptance without obligation,
event-without-consume, wrong-ledger discharge, retry re-creating the
obligation, unauthorised release, stale-pass reinstatement, missing
binding check, repeated release decision after a revocation) and requires
each to be caught by its named property - reported as Mutation tests
detected: 8/8 over the 330K-state space.

Review 13's trust boundaries back the model: EVERY ledger delivery routes
through the authoritative definer (no application-layer fast path);
designation is restricted to the aorva_admin trusted group; and checkpoint
creation holds the maintenance lock for its whole operation - health
check, event snapshot and persistence in one transaction. The refinement
mapping, the explicitly unrepresented behaviours and the
bounded-model-checking scope statement live in
docs/FORMAL_REFINEMENT.md.

## Appends are authoritative (reviews 8 and 9)

Review 9's correction stands first: an atomic LEDGER APPEND is not atomic
RECEIPT-TO-LEDGER persistence. A receipt was persisted in one transaction
and its commitment previously appended in a second; a crash between them
left an accepted receipt with no event and no record of the gap. That gap
is closed by the durable outbox (review 9 items 1-2), not by the append
transaction:

1. `store_authenticated_receipt` (migration 022) inserts the receipt AND a
   durable obligation row (`ledger_outbox`) in one transaction: after
   acceptance, the obligation exists even if the committing process dies
   before any ledger call.
2. `Ledger::commit_receipt(receipt_hash)` is the only ledger append and is
   DB-boundary enforced (migration 023): direct INSERT on ledger_events is
   revoked from runtime roles; the definer
   `append_receipt_ledger_event` re-verifies every SQL-checkable binding
   (the leaf hash is the SHA-256 of the submitted canonical bytes, the bytes
   carry the version-1 domain prefix and embed the referenced receipt hash,
   and the referenced receipt exists with protocol version 1); an advisory
   lock keyed on the ledger id serialises appends before the leaf index is
   allocated; the UNIQUE (ledger_id, receipt_hash) index makes re-commit
   idempotent; and the outbox obligation is consumed in the same
   transaction as the event.
3. `Ledger::deliver_pending()` drains outstanding obligations recoverably:
   each delivery is the same idempotent append, so a crash during delivery
   leaves the obligation and the retry completes it. Racing drains
   therefore cannot duplicate events - the events table holds exactly one
   row per receipt per ledger.
4. Receipts with an unsupported protocol version fail closed at both
   boundaries (version 1 only, matching receipt ingestion and release).
5. Canonical event bytes are persisted (`ledger_events.event_canonical`,
   migration 023): an auditor retrieves and re-hashes the ORIGINAL bytes
   without reconstructing anything from potentially evolving schemas.

Invariant (property B): at every instant, an accepted receipt has exactly
one of {an event in the designated ledger, a pending obligation}, durably.
A receipt that was never accepted has no event, by construction; a receipt
that was accepted but whose event failed to persist STILL has its pending
obligation.

## Checkpoints (tree heads)

```
AORVA-LEDGER-CHECKPOINT-v1\n{"ledger_id":"aorva-main","root":"...64-hex...","signed_at":"1700000100","tree_size":"1","version":"1"}
```

Checkpoints are Ed25519-signed by the ledger operator; the verifying key is
trusted configuration delivered out-of-band to auditors, never read from
the ledger itself. Checkpoints are PERSISTED (migration 019's
ledger_checkpoints) with enforced identity: the (ledger_id, tree_size)
primary key pins one checkpoint per size, an idempotent re-checkpoint
returns the canonical persisted row, and a different root at the same size
is a hard integrity error. The signed-at timestamp is not a consensus
timestamp.

## Audit workflow

1. Auditor obtains a signed checkpoint S_m (from gossip, publication, or a
   second ledger service) and later a checkpoint S_n plus a consistency
   proof from the live ledger: the live tree provably extends to n.
2. For any receipt of interest the auditor obtains the ledger event bytes
   and an inclusion proof against a checkpoint it already trusts.
3. The auditor re-hashes the presented history for the first m events and
   requires MTH(re-presented nodes) == S_m.root BEFORE applying any proof.

## Trust model

- The ledger operator signs checkpoints; a malicious operator can sign
  whatever view it fabricates. Detection requires cross-checks against
  externally witnessed checkpoints.
- The database is not trusted for integrity, only for availability while
  observed.
- Receipt authenticity is established upstream (see docs/INTERFACE_MATRIX.md):
  the ledger commits receipt hashes and does not re-verify signatures.
- Concurrency: appends serialise per ledger id; the leaf index allocation
  and the receipt re-read share one transaction, so no append can interleave
  a stale index (the pre-020 unchecked COALESCE(MAX)+1 could collide).

## Controlled artifact publication (reviews 14-15)

The release decision now enforces against ACTUAL bytes instead of staying
advisory. Controlled storage, the publication authority and the disclosure
event are three new enforcement objects (migration 029; migration 030
corrects the artifact boundary per the fifteenth review); the publication
authority group `aorva_publish` gains NO table privileges - it may only
execute the definers.

**Review 15 correction - two checkpoint pathways.** The fifteenth review
identified that migration 029 had confused two fundamentally different
objects. A MODEL CHECKPOINT is the actual trained machine-learning model
weights, tensors or parameters serialised into a file (`.safetensors` and
`.pt` shapes; the Opacus pipeline `torch.save`s the trained
`state_dict`); a MERKLE LEDGER CHECKPOINT is tree root, size, ledger
identity, timestamp and signed commitment. The ledger checkpoint is
supporting audit evidence; the trained model checkpoint is the protected
artifact. Migration 029 required submitted bytes to match a ledger
checkpoint payload - a useful demonstration of database-mediated
authorisation, but publication of the WRONG object. Migration 030 corrects
this without touching the published 029 (published migrations are
immutable): `register_model_checkpoint` registers the actual model bytes
by digest, `request_model_publication` binds requested == authoritative ==
registered and requires explicit receipt INCLUSION, and
`record_model_disclosure` TRANSFERS the bytes.

The corrected flow (migration 030):

1. `register_model_checkpoint(job, bytes)`: the digest binds to the
   workload's authoritative settled artifact digest - registered bytes MUST
   equal the bytes the accounting evidence settles; unverified artifacts
   cannot enter and substituted bytes cannot bind elsewhere.
2. `request_model_publication(job, artifact_hash)`: the AUTHORISATION
   POINT requires requested == authoritative == registered, re-hashes the
   stored bytes, evaluates the release policy AT the authorisation point,
   and requires the effective passing receipt to be committed to the
   designated ledger under a covering protocol-1 checkpoint (existence and
   coverage - no vacuous aggregate that permits any tree size over an
   empty history). A single-use, independently identified permit with a
   15-minute expiry is issued from the core PG16 CSPRNG (two UUIDv4s).
3. `record_model_disclosure(job, permit, by)`: CONSUMES the permit
   (single-use, concurrent-safe, EXPIRY enforced at use) and re-checks
   CURRENT eligibility at the disclosure point; it RETURNS the registered
   model bytes - the controlled interface is an actual ARTIFACT TRANSFER,
   not a claimed-disclosure row. `confirm_model_delivery` records the
   separate external-acknowledgement receipt. Authorisation, committed
   disclosure and confirmed delivery remain three distinct records.

Revocation, freeze and publication share ONE authorisation boundary (030
supersedes receipt ingestion and workload transitions to take the same
per-job publication lock), so consumed-before-revocation and
revocation-before-disclosure are both well-defined; the ledger integration
tests prove the interleaving deterministically with a lock timeout.

Checkpoint signatures are verified against the trusted ledger operator key
in the Rust publication authority (`authorise_model_publication`) - the
persistence of a checkpoint row is NOT proof of its authenticity. The 029
`register_artifact`/`request_publication`/`record_disclosure` definers
remain for historical compatibility: they are superseded by the 030
model-byte path and their artifact-registration rule (bytes == ledger
checkpoint payload) is its documented HISTORICAL LIMITATION - the 029
interface publishes only the transparency payload and never trained model
weights (see also the boundary note below).

Property (publication safety, review 14 P0, remapped review 15 P1): the
artifact BYTES leave controlled storage only at an egress moment when the
workload is CURRENTLY release-eligible (the delivery re-check) after a
prior authorised decision; an interrupted delivery aborts with the bytes
still sealed; a revocation blocks any not-yet-egressed artifact and cannot
undo an egress that already happened. The model's P9 now tracks
none/authorised/egress/delivered per workload; the mutation battery stays
at ten.

## Durable disclosure and enforced authentication (review 16)

The sixteenth review identified the remaining composition defects and
migration 031 closes them without touching any published migration:

- **Concurrent freeze.** The freeze flag is domain-wide, so 031 fixes a
  consistent lock ORDER - the domain lock (`aorva_domain:<domain>`) FIRST,
  the per-job publication lock (`aorva_publication:<job>`) SECOND - on the
  freeze path (the superseded `transition_job`) and on both publication
  definers. A domain-wide freeze now serialises with publication of
  DIFFERENT workloads, and the two-workload regression test proves the
  interleave deterministically with a lock timeout.
- **One receipt identity.** `authoritative_receipt(job)` exposes migration
  018's release-gate selection verbatim (the effective authenticated
  receipt associated with the workload's authoritative committed evidence
  digest), and the replaced `release_check`, `model_inclusion_check` and
  the permit binding all select through it: release eligibility and ledger
  inclusion can no longer refer to different receipts for the same job.
  Permits record the bound receipt hash, checkpoint tree size and root.
- **Merkle inclusion.** The Rust publication authority recomputes the
  committed event prefix with the existing Merkle implementation and
  compares the recomputed root with the SIGNED checkpoint root (which is
  itself verified against the trusted operator key): a tree size alone is
  not inclusion.
- **No SQL bypass.** The covering checkpoint must carry an ACCEPTANCE
  RECORD (`verified_checkpoint`) written only by the trusted verification
  boundary after the signature and Merkle verification; the publication
  role cannot fabricate an acceptance, so a direct SQL call to the permit
  definer is refused. The 029 prototype's runtime privileges are revoked
  and pre-031 disclosure rows are carried with the conservative
  `ambiguous_pre_031` kind so historical ledger-checkpoint disclosures can
  never be confused with actual model disclosures.
- **Durable egress.** Transaction atomicity is not information-disclosure
  durability. The trusted egress service commits the durable disclosure
  authorisation (disclosure row, consumed permit, `transfer_started`
  record) in its own autocommit statement BEFORE the bytes cross the
  boundary; the externally acknowledged outcome is a separate record; an
  interrupted transfer resolves CONSERVATIVELY to `potentially_disclosed`
  past its horizon - absence of an acknowledgement never implies absence
  of disclosure. Regression tests cover an explicit caller rollback, a
  lost connection and the unresolved-transfer reconciliation.

## Boundary closure (review 17)

Migration 032 closes the remaining publication-boundary issues; no published
migration is touched and no new protocol is introduced:

- **Historical permits.** Every permit lacking its complete audit-evidence
  binding is EXPLICITLY invalidated at migration time (consumed), and the
  row is backfilled with the all-zero sentinel identity that no real
  receipt can match; a table constraint then requires complete, non-null
  bindings on every permit. The disclosure's binding comparisons are
  null-safe (`IS DISTINCT FROM`), so a malformed permit identity is refused
  on its own, never compensated downstream.
- **One accepted root.** `verified_checkpoint` enforces ONE accepted root
  per ledger identity and tree size; a conflicting acceptance is an
  INTEGRITY INCIDENT, raised and never absorbed. The inclusion function
  RETURNS the exact authenticated identity (leaf, tree size, root) and the
  permit binds THAT identity - the root is never re-selected.
- **Maintenance participation.** Publication authentication and disclosure
  acquire the same LEDGER_MAINTENANCE lock the append and checkpoint paths
  hold and REFUSE across the entire historical-recovery window. The fixed
  global lock order is documented once and followed everywhere:
  LEDGER_MAINTENANCE -> domain -> job.
- **Identity separation.** The AUTHENTICATOR holds only the checkpoint
  operator's PUBLIC verification key (trusted configuration
  `AORVA_CHECKPOINT_VK_HEX`); the private signing key stays with the
  checkpoint signer alone. Dedicated NOLOGIN group roles separate receipt
  VERIFICATION (`aorva_verify`), checkpoint AUTHENTICATION
  (`aorva_authenticator`) and the trusted EGRESS SERVICE (`aorva_egress`).
- **Durability is a trusted-service property.** The byte path executes as a
  single autocommit statement, so the server commits the durable
  disclosure authorisation before the bytes are handed out - but a holder
  of the egress credentials could still wrap the call in a caller-managed
  transaction and roll it back after receiving bytes. Disclosure durability
  therefore RELIES on the egress service withholding bytes until its own
  commit succeeds; the credentials must never reach external consumers
  (a restricted-session regression test documents this boundary).
- **Delivery confirmation is service-reported.** `confirm_egress` marks the
  acknowledged outcome on the egress service's report; independently
  authenticated recipient acknowledgements would be a later extension, not
  another immediate development task.

Bypasses OUTSIDE the trusted storage boundary (named, per the review):

1. Cluster-superuser / installer-role principals can write storage,
   decision and disclosure tables directly. This is the standing operator
   trust assumption, unchanged from every other table.
2. The artifact BYTES are produced and signed by the operator's signing
   service BEFORE they reach controlled storage. Aorva attests that the
   published bytes match a persisted SIGNED checkpoint of the designated
   ledger covering the workload's receipts; it does NOT attest that the
   checkpoint was honestly produced from real executions. No actual
   execution provenance is claimed.
3. Receiving the artifact beyond the database (the party the publication
   authority hands the bytes to) is outside this boundary; the disclosure
   row records the authority's act, not the receiver's handling.
4. Nothing here is an end-to-end differential-privacy claim: the CORRECTED
   030 boundary publishes the actual serialised model weights, but whether
   the training mechanism behind the accounting events actually delivered
   the promised privacy remains out of scope. The 029 interface (kept for
   historical compatibility) publishes only ledger-checkpoint payloads.
5. Checkpoint WRITES remain available to the verification database role
   under the documented trusted-service assumption (review 14): splitting
   checkpoint signing from receipt verification into its own identity is
   the named residual before production.

## Offline RR v2 receipt inclusion (research precursor)

The standalone `rr_audit::verify_receipt_inclusion` accepts only a verified
passing RR v2 receipt (opaque output of the store's offline receipt verifier),
a caller-selected trusted ledger identity and public key, a validated v1
event, inclusion proof and signed v1 checkpoint. The new receipt has its own
domain-separated bytes and hash; event v1 and checkpoint v1 bytes are unchanged.
The event must bind the job, evidence digest, receipt hash, positive receipt
sequence and signed verification epoch (the existing `committed_at` field).
Checkpoint verification uses strict Ed25519 and checks the expected ledger
identity; its signed time must lie between receipt verification and the trusted
audit clock. The existing inclusion verifier checks path, index, size and root.

This is verification at ONE signed checkpoint, not database receipt admission,
append authority, proof of actual settlement, receipt currency, revocation or
observed-history consistency. A valid historical passing receipt may be obsolete.
No receipt-to-ledger completeness claim is made by offline verification.
Migration 042 below adds a relational delivery obligation for admitted RR
receipts. Both execution and release of RR remain disabled. Neither signed timestamp nor synthetic fixture establishes an
independent witness or execution provenance.

## Version-aware authoritative receipt admission and append (042)

Migration 042 preserves the existing version-1 event/checkpoint encoding and
all historical leaves and signatures. The version-2 domain-prefixed
canonical receipt's hash is the event's receipt identity. A restricted RR
definer validates the immutable 041 settlement frame, exact claim and
chronology, and invokes the same owner-only admission decision as legacy;
accepted v2 receipts create an outbox obligation atomically. Stale adverse
retention stays in its journal, intentionally outside accepted-receipt
completeness. The append definer checks supported receipt protocol and for
v2 the persisted domain/hash and versioned settlement before validating the
exact event bytes and consuming the obligation. The trusted administrator's
designation reconciliation includes both receipt versions. No direct mutation
path is added. See the RR reference README for the time and trust policy.
Production RR execution/release are still prohibited.
