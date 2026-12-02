# Privacy model — proposal 0.1

Normative keywords MUST and MUST NOT describe proposed requirements, not implemented properties.

## Guarantee and scope
A mechanism M is (epsilon, delta)-DP under adjacency ~ if for every adjacent D,D' and measurable event S, Pr[M(D) in S] <= exp(epsilon) Pr[M(D') in S] + delta. Adjacency is symmetric. The accounting service does not establish this mechanism guarantee; it relies on validated mechanism-specific upper bounds for the complete externally observable transcript, including any adaptively selected outputs.

MVP uses add/remove one record adjacency and a single approved population namespace. Record IDs, dataset versions and training shards MUST NOT be interpreted as independent people. User-level DP and parallel composition are out of scope. All versions and subsets of the population share one budget; additional populations require reviewed disjointness or a common accounting domain, otherwise reject. Registration and metadata are trusted operator actions, not a population-discovery guarantee. A new policy version or deletion MUST NOT reset spend.

## Quantities
Basic composition: E = sum epsilon_i, D = sum delta_i, under valid conditional DP bounds for the transcript. v0.1 restricts to one-shot jobs with predeclared bounds, no interactive/adaptive mechanisms within the protocol beyond validated trainer accounting. Fixed upper bounds and serialized release policy are conservative; arbitrary concurrent interactive composition is not claimed. Use canonical decimal strings parsed into checked unsigned fixed-point integers: epsilon quantum 10^-9, delta quantum 10^-18; charges round up, caps round down, reject overflow, negative/nonfinite input, delta >= 1 and zero rounded positive caps. Document conversion from upstream accountant, including numeric error bounds; mere rounding of an underestimated value is insufficient. No generic safe epsilon threshold is asserted.

## Domain record
Opaque population ID, immutable privacy unit and adjacency, budget cap, policy version, spent pair, reserved pair, revision. No raw records. Workload identity binds tenant/operator, domain, policy snapshot, mechanism and configuration digest, cap pair, request id and controlled artifact namespace. Configuration is immutable after start. All authorization and accounting events are durable.

## State machine
- RESERVED: atomically add requested cap if spent + reserved + cap <= approved in BOTH dimensions. Identical idempotency key/payload returns existing result; conflicting payload rejects.
- RUNNING: durable start authorization before data access; single execution attempt bound to reservation, no silent retries. Keep entire cap reserved.
- CANCELLED: refund reservation only before start, with durable exclusion of any concurrent start.
- UNCERTAIN: timeout, crash or missing evidence after start; keep full reservation, deny export. Operator may conservatively charge full cap. Never refund on timeout alone.
- COMMITTED: atomically move reservation into spent at full reserved cap for MVP. Validated final evidence must be within cap before release. No refund of unused cap in v0.1; an over-cap run is an incident and remains blocked, not evidence that actual privacy loss was bounded. Stop new starts for affected domain pending investigation.
- RELEASED: approved artifact published via controlled interface, bound to immutable digest, run and policy. Idempotent retry of exact artifact only. Publication failures retain charge. A changed artifact requires separate validated authorization/accounting. Release is not equivalent to proof of mechanism correctness.

All transitions validate current state, identity and policy. Transactions lock the domain row before workload state, enforce unique idempotency keys, and persist event records atomically. No data-dependent policy response or sensitive telemetry may cross boundary unless separately covered by the privacy guarantee. A malicious worker, out-of-band access or unaccounted output invalidates the end-to-end claim.

## Evidence contract
Mechanism/version, code/config digest, population/version, adjacency, privacy unit, sampling method/rate, steps, clipping, noise, accountant/version, epsilon/delta upper bounds, output scope, checkpoint digest, policy version. Evidence must originate from the trusted adapter; self-reported numbers are not independent proof. Private validation metrics and hyperparameter selection may themselves consume privacy; use public held-out evaluation in initial experiments.

Enforced as of 2026-12-02 (implementation, not a MUST-proposal): reconciliation is valid only through an operator-signed start token (policy, reservation caps, config digest, unique authorisation id, expiry, token-pinned worker key), with the worker's Ed25519 signature over byte-exact canonical evidence; the accounting event stores the evidence digest, unsigned reconciliation is rejected at the store API and at the SQL transition, and release requires a committed event carrying that digest. Authentication of the report is not proof the declared parameters were executed; see A3.1 in specifications/ACCOUNTING_COMPLETENESS.md.

## Invariant
For each domain, componentwise spent + reserved <= approved. This is a database/protocol invariant, not a theorem that actual privacy loss is bounded. Conditional on correct mechanisms, complete mediation, correct population registration and valid composition assumptions, authorized transcripts have the composed declared bound. No formal proof completed.
