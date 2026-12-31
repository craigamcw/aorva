# Research claims-to-evidence matrix

Historical baseline: review-22 sprint (33 published migrations, model
state space 752,768 / 4,277,352 / 227,952, mutation battery 10/10). Subsequent
G1 work and later CI evidence are recorded below; this historical baseline is
not the current repository status.
This matrix maps each research claim to the evidence the repository carries.
Every row states the claim, the enforcement that makes it true, the tests
that would catch a violation, the measured evidence and the residual trust
assumptions. No row claims production-grade security assurance: Aorva is a
research prototype, and all performance figures are exploratory
single-workload measurements on one host (see
[reproducibility](REPRODUCIBILITY.md) for the environment and how to
rerun).

## The properties (P1-P9)

The numbering follows the accounting-completeness working note and the
formal refinement:

- **P1 safety** - accounted exposure (spent + held) never exceeds the
  declared domain cap in any reachable state.
- **P2 freeze closure** - once a domain freezes (an incident), it never
  unfreezes; no new holds or charges can be created while frozen.
- **P3 composition** - held and spent are exactly derivable from the workload
  states (the derived bookkeeping equals the ledger log's composition).
- **P4 ledger-account consistency** - the independent ledger counters advance
  per transition and agree with the derived representation in every state.
- **P5 durable obligation** - a receipt is accepted only atomically with a
  durable delivery obligation; the outbox is delivered exactly once for
  every receipt (E+O = 1, never two, never zero).
- **P6 wrong-ledger refusal** - an obligation is never discharged by any
  other ledger identity.
- **P7 retry idempotence** - a delivery retry never re-creates the obligation.
- **P8 release/publication safety** - no bytes leave controlled storage
  without: a current single-use permit, an independently verified compliance
  receipt, the trusted-config verifier root and the artifact bound to the
  settled digest (P8a-f cover the specific bypasses: eligibility ignored,
  stale-pass reinstatement, missing binding, repeated releases, egress after
  revocation).
- **P9 publication requires current eligibility** - eligibility is re-checked
  at the egress boundary, so a historical authorisation cannot publish an
  artifact after a revocation.

## The matrix

| Claim | Implementation enforcement | Tests that would catch a violation | Measured evidence | Residual trust assumptions |
| --- | --- | --- | --- | --- |
| Accounted workloads cannot exceed the declared privacy budget under the stated trust assumptions (completeness is relative to what the accounting boundary can see) | `transition_job` (SQL definer) is the only charge path; the domain lock orders every writer (A2); CHECK constraints cap the domain | `proofs/check_model.py` P1/P2 over the full reachable space; reserve/release/abort integration tests in `crates/aorva-store/tests/store.rs` | 92 green workspace tests; the model checker reproduces 752768/4277352/227952 in CI every push | PostgreSQL serialisation and crash semantics (A1); the operator decides uncertain charges (A5) |
| Accounting survives crashes and concurrency | Authoritative SQL boundary; advisory lock ordering (maintenance -> domain -> job) everywhere; outbox exactly-once (P5-P7) | Killed-session determinism test; the outbox model assertions P5-P7; deadlock-interleaving integration test (review 18) | The current mutation battery is 18/18 (review 30); 10/10 was the review-16 generation. Each broken variant of the transition is caught by its named property | The database's transactional guarantees; the operator key is trusted config, never request data |
| Execution is authorised against a RESERVED privacy budget; the actual charge is settled afterwards from independently verified evidence | Reserve -> operator-signed start token -> bind (atomic at start) -> worker-signed evidence -> verified reconcile; claims must cover the reservation | `start_rejects_claims_that_do_not_cover_the_reservation`, `signed_evidence_chain_binds_run_to_reservation`, token/adversarial tests (mismatched config, foreign job, rogue worker key, expired token) | The committed benchmark evidence carries the full chain per workload (reserve, bind, reconcile, receipt) | The operator start key and the verifier key come from trusted configuration; authenticated evidence prevents forged authorisation, but does not prevent a malicious worker from misreporting the execution after training (detection is evidence verification, not provenance) |
| Privacy accounting evidence faithfully describes the actual training | Evidence derives from the ACTUAL Opacus result (steps, sample rate, accountant estimate); epsilon re-derived independently; reconciled bound <= reservation sized by a pre-authorisation recomputation | The training experiment asserts the result matches the declared configuration; `verify_evidence.py` FAIL stops the benchmark | The committed research JSON records per-run: accountant epsilon 4.152671, recomputed epsilon, epsilon_fixed 4152670905, delta 1e-5, steps 20, sample rate 0.05, verifier VERDICT: PASS | The worker environment itself (a malicious worker could still misreport steps AFTER training: detection is evidence verification, not provenance); Opacus' RDP accountant correctness |
| Compliance receipts are independently verifiable, once | The verifier signs a structured receipt over the authenticated evidence digest; the store anchors the verifier key in configuration; replay is rejected by receipt hash | Receipt-trust-root tests; unsigned/oversigned/foreign-verifier refusals in the store suite | The training experiment consumes the verifier-emitted receipt through the same boundary | The verifier's key material; the release gate's EVIDENCE MATURITY (review 30): a receipt authorises release only from its own verification date onward, so revocation latency is bounded by the future-dated receipt's headroom (admission ceiling 300 s) - stated as latency, not immediate revocation |
| Publication is controlled and revocable (P8, P9) | Registration (definer, bytes must hash the settled digest) -> authorisation (authenticator) -> single-use permit -> egress (egress identity) -> confirmation; every revocation re-checks current eligibility | Negative controls: substituted artifact refused (asserted reason); revoked receipt blocks egress with a specific rejection; the post-state asserted (no disclosure row, permit unconsumed) | Committed control latencies with the exact refusal reasons in `benchmarks/results/research/results.json` | The trusted services (authenticator, egress) hold their keys; disclosure durability after the service confirms delivery is reported, not witnessed (delivery acknowledgement is service-reported) |
| Receipts are committed to a transparency ledger with signed checkpoints | Receipt -> durable obligation -> ledger append (exactly once) -> signed checkpoint (operator key from trusted config); one accepted root | The ledger integration suite (38 tests) incl. checkpoint consistency, inclusion proofs and the publication scenarios; RFC 9162-style range verification in `crates/aorva-ledger/src/proofs.rs` | The committed study runs record 1,086 committed receipts at ~593.8 B/receipt (matches the retained artifact at 076ee9a) | The ledger operator key; checkpoint witnessing by an EXTERNAL party is NOT yet implemented (external checkpoint witnessing: none) |
| The resource-lifecycle tooling is DESIGNED to protect live resources (OID-bound identity, ownership-first registration, unrevivable leases), subject to its own correctness and lease-window assumptions | Registry with OID binding + provisioning/claimed states; ownership precedes visibility; claims are atomic, expire on PostgreSQL's clock, cannot be revived; identity re-validated immediately before any destructive statement | `cleanup_respects_ownership_and_liveness`, `cleanup_cli_read_only_and_adopt_contract`, `expired_lease_cannot_be_revived_and_claim_is_atomic`, `resource_identity_reuse_and_concurrent_claims` drive the ACTUAL cleanup binary | The committed runs leave zero leftover test databases; the sweep reports every failure | The operator invoking emergency mode has vouched; the shared cluster's admin URL is trusted |
| Performance: an observational measurement of the protected protocol around real training | The full lifecycle (reserve, authorise, training, reconcile, receipt, ledger, acceptance, registration, publication) measured against identical training alone | Raw observation labels + clean-tree provenance assertion in every research run | CURRENT committed artifact (the review-23 research generation, at 076ee9a): warm-median baseline 0.2187 s vs complete protected 8.1441 s (37.2357x); excluding the ENTIRE independent verification subprocess (7.4018 s) 3.2814x. Historical generations recorded different multipliers (e.g. 25.22x in the review-22 generation) — THREE warm pairs, EXPLORATORY only, not generalisable to larger models (see the paper's limitations) | A shared-use development laptop (everyday workloads alongside) with PostgreSQL reached through a tunnel: FEASIBILITY measurements. Run-to-run differences are observational, not demonstrated regressions and not a stable capacity figure; the verifier subprocess cost includes a cold python/torch import (~7 s measured) |
| Concurrency correctness | The authoritative boundary serialises writers; the model abstracts concurrent transitions | `concurrent_reservations_never_overspend`, `concurrent_receipts_cannot_supersede_decisions` | Sustained windows: 4.34/14.88/19.06 settled workloads per second at 1/4/16 clients with reported spread (the exact committed artifact figures at 076ee9a; an earlier matrix row carried stale 4.69/14.61/18.99, corrected in review 30) | Environmental variation (shared laptop, tunnel, background load) is a PLAUSIBLE contributor to run-to-run differences (recorded across runs); no controlled regression experiment has been run |

## G1: fixed RR profile (issue #13)

These rows supplement the historical review-22/30 evidence above. Main
`43eeec0` was validated by [run #109](https://github.com/craigamcw/aorva/actions/runs/50277525303):
all five jobs succeeded, with 15 Python RR conformance tests, two Rust RR
vector tests and 63 store integration tests (including the three RR
reservation/execution-gate controls). The opt-in comparative harness was
compiled and its synthetic oracle/runner self-tests ran; no new live
comparative campaign is claimed.

| Claim / candidate control | Source and regression evidence | Claim boundary |
| --- | --- | --- |
| Ideal single-draw RR bound ln(3), conservatively quantised to 1098612289 epsilon units; zero delta | Exact finite probabilities and rational bound in `examples/randomised-response`; CI #109 | Independent uniform bits; complete transcript consists only of the randomised output and public metadata; no deployment/entropy validation |
| Pinned profile reservation floor and disabled RR execution | Immutable migration 034 and the three named RR gate / restricted-role / populated-upgrade tests in CI #109 | Unknown config digests retain legacy semantics; no RR execution or settlement |
| Offline v2 authenticated claim consistency and legacy refusal | `signing::rr::verify`; Rust signed fixture and re-signed negative cases; legacy Rust parser and Python receipt verifier downgrade controls | Verify the exact two signed byte strings with trusted operator key and current time; fixed profile, version, job, auth, policy, token digest and bound. No database writes, receipt, artifact-byte validation or execution provenance. Validated by main `d3a6717` [CI #115](https://github.com/craigamcw/aorva/actions/runs/50320354557): 7 RR Rust, 15 Python RR, positive legacy receipt and three re-signed refusal controls. The offline verifier alone does not settle.  |
| Candidate RR v2 settlement foundation (041) | Restricted definer, same private 033 charge body, atomic versioned signed bytes + event; legacy SQL settlement, legacy receipt admission and release refuse RR; Rust envelope/digest check | Test-only running frame after removing execution-disabled CHECK in a disposable harness database; ordinary installations retain the CHECK. SQL relies on the trusted Rust verification boundary for signatures/canonical bytes/artifact validation. Validated at main `1fad62a` [CI #123](https://github.com/craigamcw/aorva/actions/runs/50328482660): 65 store integration tests including both named RR settlement tests; no end-to-end execution or release claim. |
| Offline v2 passing-receipt and ledger-inclusion verifier | Python-generated synthetic signed receipt, checkpoint and mixed-tree proof; Rust authenticates the full chain, fixed RR profile, exact artifact, receipt and ledger bindings; re-signed claim and inclusion-substitution controls | Passing receipt only; trust roots/expected context and audit clock independent of input, historic verification time signer-asserted. No admission, append, currency/revocation, settlement proof, release, externally witnessed consistency or completeness. Validated at main `d2e886e` [CI #129](https://github.com/craigamcw/aorva/actions/runs/50333839138): 139 workspace tests, including six receipt and four inclusion tests, 17 Python. |
| RR pre-admission checks (#13) | `receipt::admission`, synthetic re-signed controls in `receipt_v2.rs`. See PR for CI results. | Caller supplies the active settled evidence digest, committed epoch, clock and trust roots. No database read, admission, persistence, effective receipt selection or change to release eligibility. |
| Candidate authoritative RR v2 admission / delivery (042) | Shared owner-only admission core, restricted versioned frame binding, existing pass/adverse preflight, atomic outbox and version-aware append; fresh and populated-v41 mixed-tree tests | Test-only committed frame; no release. Adverse statements bind the settled chain without artifact bytes, including after expiry; both Rust and SQL enforce live-pass expiry. SQL relies on trusted verifier for authenticity/canonical bytes/artifact. Relational accepted-receipt obligation only, not externally witnessed completeness. CI belongs in PR/issue. |
| RR pass waiting across expiry (#13) | `rr_v2_pass_expires_while_waiting_for_publication_lock` checks a real blocked admission, direct SQL retry, Rust retry and post-expiry revocation replay. See PR for results. | Disposable synthetic committed frame. Checks receipt, adverse journal, outbox, ledger and accounting state. No enabled publication or egress claim. |
| RR permit refusal after passing inclusion | Fresh and populated-v41 admission tests register exact synthetic bytes as aorva_publish and request publication as aorva_authenticator using SET LOCAL ROLE. Require the specific release-policy refusal and zero permit, disclosure and egress rows. | Isolated harness, no pre-existing permit. Does not exercise live service identity provisioning or attempted consumption of a previously issued permit. |
| Pinned RR token checks before Rust start (#13) | `rr_v2_signed_start_claims_refused_before_binding` checks re-signed malformed claims, exact refusal class, unchanged holds, event count and absent binding. Valid control still reaches the SQL execution prohibition. CI results in PR/issue. | Rust start uses service time with no future issuance allowance. Detached verification retains its existing clock allowance. SQL still prohibits RR execution. No new authority for raw SQL, no locked live start or worker provenance claim. |
| Locked RR start window (043, #13) | Restricted RR definer derives the digest from the payload and checks database time after locks. Legacy binding refuses RR. Fresh restricted-role and populated v42 lock-wait/cancel tests, results in PR/issue. | Execution remains prohibited by 034. Rust is trusted for signatures, worker key validation and exact canonical encoding. SQL checks parsed claims and the decision epoch, without independent authentication or any promise about commit time. Cancellation terminates a reservation. Independent key revocation remains open. |
| Prospective RR revocation (044, #13) | `rr_start_revocation_fresh` and `rr_start_revocation_populated_v43` cover an observed waiter, stale snapshot refusal, idempotent admin retry, key versus ID scope and unchanged reservation. CI evidence in PR/issue. | Denials apply across this database's pinned RR starts after commit. No runtime membership granted. The deployment must isolate the NOLOGIN role and authenticate its members. Target hashes are linkable and may be guessable. Owner, clock, and Rust authentication remain trusted. No interruption of existing work, refund, historical invalidation, operator key rotation or publication authority. |
| Future RR execution and publication | Outstanding: mechanism-aware start boundary; profile-aware controlled publication contract, incident/freeze semantics, concurrency/retries/revocation and leakage tests in the enabled protocol | RR execution and release stay disabled; conditional composition and full transcript leakage assessment remain outstanding |

| RR incident containment (045) | Explicit uncertainty freezes the shared domain and retains the full hold; explicit charge is one-way and does not thaw. Fresh and populated-v44 tests exercise a permit waiting across the freeze, exact refusal, no new disclosure/egress and no permit consumption, plus rollback and concurrent charge. | Main `b4f33de`, CI #176 (see issue #13 progress history); no watchdog, worker interruption, retraction or retroactive invalidation. Production RR execution/release remain disabled. |
| Version-aware RR publication predicate (046) | Private shared release predicate binds the exact signed v2 frame/digest, chronology, expiry and prospective start denial. Fresh and populated-v45 harness tests first prove production refusal, then exercise existing permit/egress definers under harness-only replacement; positive disclosure, single use, cross-job refusal, missing inclusion, adverse/expiry waiters and separate authorisation/worker denials. | Main `8b36a00`, [CI #184](https://github.com/craigamcw/aorva/actions/runs/51101020636), all five jobs passed 22 Dec 2026. Public `release_check` still refuses RR and migration 034 remains intact. This is harness evidence for the existing path, not enabled RR publication, checkpoint-specific temporal assurance, or proof of transcript completeness. |
| Current main verification | Five successful jobs: `rr-conformance`, `binding-e2e`, `rust`, `guard`, `model`; 15 Rust RR reference tests; bounded model mutation batteries 18/18 and 7/7. | Main `0137b33`, [push CI #194](https://github.com/craigamcw/aorva/actions/runs/52793237747), 30 Dec 2026. All five jobs and their retrieved logs passed. Rust formatting, Clippy, workspace tests, 15 Rust RR reference tests, cross-language conformance, binding E2E, security guard and bounded formal/temporal checks passed; mutation batteries detected 18/18 and 7/7. Checkout emitted a non-failing Node.js 20 deprecation warning. These are CI results, not independent review or a platform-wide privacy guarantee. |

### RR receipt time and retention policy (candidate)

For a new pass, require issuance <= settlement <= signed verification <= database
time < token expiry, in whole seconds. Historical audits remain available.
For a failure or revocation use the separate `AORVA-RR-ADVERSE-v2` domain
followed by LF and canonical v2 receipt JSON with an additional numeric
`committed_at` field and verdict `fail` or `revoked`. Check the signed chain
at issuance to validate its bindings only. Accept a denial for examination
even after expiry when settlement <= signed verification <= database time.
The persisted evidence identifies the artifact even when its bytes are absent.
Signed epochs are assertions. The verifier cannot prove when a signature was made.

Migration 042's restricted SQL transaction must recheck the active committed event
and immutable evidence under lock, retain stale adverse reports, prefer adverse
verdicts at equal times and atomically journal each admission with its unique
ledger obligation. A rejected or unclassifiable report cannot authorise release.
The Rust checks alone establish none of those database properties.

## What the matrix does NOT claim

- No claim of execution provenance: Aorva evidence authenticates WHAT the
  worker reported and verifies its accounting, but nothing here witnesses
  where the computation ran.
- No claim of production-grade security: no external audit, no hardened
  deployment, no external checkpoint witnessing yet.
- No claim of generalised training overhead: three warm pairs of a 20-step
  synthetic task bound nothing about larger models.


## Where each measured claim lives

Exact committed artifacts (do not cite these numbers without the commit):

- **Training evidence and fidelity, matched training, verifier PASS,
  negative controls, publication and throughput medians, ledger storage**:
  `benchmarks/results/research/results.json` and `summary.md`, committed at
  `076ee9a` (research generation of the review-23 cycle; measured at a clean
  tree recorded in their `environment.source_snapshot`). The smoke
  counterpart (`benchmarks/results/smoke/*`) is committed INSIDE `16d6d66`
  itself (its data measured while the tree matched its own recorded
  snapshot)
- **Run-to-run environmental variation**: the
  `run_variation_vs_prior_commit` block of the same research artifact
  (comparing against the immediately prior research generation).
- **Formal model (P1-P4 and the P5-P8 mutation battery)**: the CI run of
  commit `16d6d66` (GitHub Actions run 47318174252; job `model` reproduces
  `proofs/check_model.py`: 752,768 states / 4,277,352 transitions / 227,952
  frozen, 10/10 mutants). Locally: `python3 proofs/check_model.py`.
- **Release/publication-safety tests (P8, P9)**:
  `crates/aorva-store/tests/store.rs` (release-gate matrix and the
  receipt/release adversarial set) and the ledger integration suite
  `crates/aorva-ledger/tests/integration.rs` (38 tests), both at the review-29 review revision `ce2327b` (the review-30 additions post-date that record; the CI run at the current revision is the live count).
- **Resource-lifecycle regressions (reviews 19-23)**:
  `crates/aorva-store/tests/store.rs::cleanup_respects_ownership_and_liveness`,
  `::cleanup_cli_read_only_and_adopt_contract`,
  `::expired_lease_cannot_be_revived_and_claim_is_atomic`,
  `::resource_identity_reuse_and_concurrent_claims`,
  `::lease_keeper_subprocess_renews_across_intervals`,
  `::completed_run_teardown_preserves_parallel_runs`, plus
  `crates/aorva-store/tests/test_resources.rs` helpers - driven with the
  ACTUAL `aorva_test_cleanup` binary where marked.
- **The full gate battery**: `docs/REPRODUCIBILITY.md` section "The gate
  battery"; every push runs it (see the repo's Actions history).


## Transcript interface mapping update (30 December 2026)

Main `47752ba1240c525ee210e44834e47fe98a949d0d` was verified by
[push CI #203](https://github.com/craigamcw/aorva/actions/runs/52844893281)
on 30 December 2026. All five jobs (`rust`, `model`,
`rr-conformance`, `guard`, `binding-e2e`) passed; all five job logs
were retrieved. The RR job ran 15 Rust reference tests, the model job
reported 1,363,376 states / 7,885,536 transitions and 18/18 mutation
detections, and the temporal model reported 86,728 states and 7/7
mutation detections. These are bounded model and scoped conformance results,
not transcript-DP evidence.

The transcript specification now maps confirmed observations to concrete
Rust store methods, the ledger CLI and the synthetic binding pipeline.
The revoked-artifact egress negative control was strengthened to require
the specific policy refusal AND zero disclosure rows, zero consumed permits,
and zero transfer rows. The binding E2E job exercises that pipeline. The
new assertions have not yet run in CI at this revision; no result is claimed
until the PR workflow completes.

Residual: CLI exit/error distinctions, permit identifiers, reconciliation
counts and timing/cadence have no established conditional privacy bound.
The CLI's successful egress stdout carries artifact bytes and must be treated
as protected output. No HTTP API or complete observer inventory is claimed.


## Current main verification (31 December 2026)

Main `635c5ddda1396165a2d6c77b3a2bb3e951e4c8c4` was verified by
[push CI #214](https://github.com/craigamcw/aorva/actions/runs/52887515145)
on 31 December 2026. All five jobs completed successfully and their decoded
logs were retrieved: `guard`, `rust`, `model`, `rr-conformance`, and
`binding-e2e`. The Rust job passed formatting, Clippy, workspace checks,
including 76 store integration tests and the isolated comparative harness
self-tests. The RR job passed 15 Rust reference tests and the cross-language
interoperability step. The model job explored 1,363,376 states and 7,885,536
transitions; its mutation battery detected 18/18 mutations, and the temporal
model detected 7/7. Binding E2E passed, including the revoked-artifact
negative control's exact refusal and clean post-state assertion. The guard
passed. The non-failing `actions/checkout@v4` Node.js 20 deprecation warning
remains.

This is a CI verification record only. It does not establish complete-transcript
DP, execution provenance, external checkpoint witnessing, production deployment
assurance, or independent security review. RR execution and release remain
disabled under migration 034. The repository contains migrations 001–046;
all published migration files remain immutable.


## Current main verification (31 December 2026, push CI #218)

Main `f6ed1fa70cfb83e7d4a0c733adeed906b7c77110` was verified by [push CI #218](https://github.com/craigamcw/aorva/actions/runs/52902475303). All five jobs completed successfully: `model`, `rust`, `rr-conformance`, `guard`, and `binding-e2e`; each job's decoded log was retrieved and inspected. The Rust job completed formatting, Clippy, workspace checks, the isolated comparative harness self-tests and the store integration suite. The RR job completed exact finite mechanism/transcript conformance and cross-language Rust interoperability. The binding job passed the authenticated synthetic pipeline and verifier controls; it reported `CONTROLLED EGRESS REFUSED FOR REVOKED ARTIFACT; POST-STATE CLEAN`, and the Rust canonical-vector tests passed 2/2. The model job explored 1,363,376 states and 7,885,536 transitions, detecting 18/18 formal mutations; the temporal model explored 86,728 states and detected 7/7 mutations. The security guard passed.

The Rust log also contains expected negative-path PostgreSQL errors (unsupported receipt version, invalid authenticated receipt, out-of-reservation bound, stale receipt, authorisation mismatch, changed authoritative receipt, and revoked/ineligible publication). These are expected test stimuli in a successful job, not CI failures. A non-failing Node.js 20 deprecation warning from `actions/checkout@v4` remains.

This is bounded CI evidence only. It does not establish complete-transcript DP, execution provenance, external checkpoint witnessing, production deployment assurance, or independent security review. RR execution and release remain disabled under migration 034. The current migration set is 001–046; historical migration files were not changed by this run.
