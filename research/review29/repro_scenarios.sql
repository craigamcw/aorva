-- Review 29 Phase 1 reproduction scenarios (run after repro_ordering.sql).
-- \echo markers record each finding's observed outcome verbatim.

-- Extract the cluster's clock once.
SELECT extract(epoch from now())::bigint AS now_epoch \gset

-- ============== R1: future-dated PASS receipt bricks revocation ==========
-- Step 1: a receipt dated ~+1 year is ACCEPTED (no upper ceiling).
SELECT r29.store_receipt('r29-job1',
  'aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55',
  'pass', :now_epoch + 31536000, 8000000000, 6000000000000,
  repeat('ab', 64), 'opacus-rdp', 'r29-verifier',
  'r29-auth-1', '2222222222222222222222222222222222222222222222222222222222222222',
  'd04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737') AS r1_future_pass_accepted;

-- Step 2: the legitimate revocation (NOW) is REFUSED as stale.
SELECT r29.store_receipt('r29-job1',
  'aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55',
  'revoked', :now_epoch, 8000000000, 6000000000000,
  repeat('cd', 64), 'opacus-rdp', 'r29-verifier',
  'r29-auth-1', '2222222222222222222222222222222222222222222222222222222222222222',
  'd04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737') AS r1_revocation_refused;

-- Step 3: the release gate sees the future PASS and reports ELIGIBLE.
SELECT release_check('r29-job1',
  'aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55',
  '1111111111111111111111111111111111111111111111111111111111111111',
  'policy-a') AS r1_release_check_eligible;

-- Expected under the current implementation: true/accepted-first, false
-- (revocation refused), true (eligible). Finding REPRODUCED if exactly that.

-- ============== R2: future-dated adverse receipt = denial-of-service ====
INSERT INTO public.workload(id, domain_id, config_digest, policy, e, d, state,
                            artifact_digest, auth_id, token_digest)
VALUES ('r29-job2', 'population-v1', '1111111111111111111111111111111111111111111111111111111111111111',
        'policy-a', 8000000000, 6000000000000, 'committed',
        'bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77',
        'r29-auth-2', '2222222222222222222222222222222222222222222222222222222222222222')
ON CONFLICT (id) DO NOTHING;
INSERT INTO public.accounting_event(job_id, event, evidence_digest, reported_e, reported_d)
VALUES ('r29-job2', 'committed', 'bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77',
        8000000000, 6000000000000);

SELECT r29.store_receipt('r29-job2',
  'bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77',
  'pass', :now_epoch, 8000000000, 6000000000000,
  repeat('ef', 64), 'opacus-rdp', 'r29-verifier',
  'r29-auth-2', '2222222222222222222222222222222222222222222222222222222222222222',
  'd04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737') AS r2_pass_now_accepted;

-- A receipt dated +1 week (skewed verifier clock, bounded mistake) ...
SELECT r29.store_receipt('r29-job2',
  'bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77',
  'revoked', :now_epoch + 604800, 8000000000, 6000000000000,
  repeat('ab', 64), 'opacus-rdp', 'r29-verifier',
  'r29-auth-2', '2222222222222222222222222222222222222222222222222222222222222222',
  'd04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737') AS r2_future_revoked_accepted;

-- ... bricks ALL later legitimate receipts until the clock catches up.
SELECT r29.store_receipt('r29-job2',
  'bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77bb77',
  'pass', :now_epoch + 1, 8000000000, 6000000000000,
  repeat('cd', 64), 'opacus-rdp', 'r29-verifier',
  'r29-auth-2', '2222222222222222222222222222222222222222222222222222222222222222',
  'd04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737') AS r2_recovery_pass_refused;
-- Finding REPRODUCED if the recovery pass is refused.

-- ============== R3: equal timestamps, two disagreeing orderings =========
INSERT INTO public.workload(id, domain_id, config_digest, policy, e, d, state,
                            artifact_digest, auth_id, token_digest)
VALUES ('r29-job3', 'population-v1', '1111111111111111111111111111111111111111111111111111111111111111',
        'policy-a', 8000000000, 6000000000000, 'committed',
        'cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99',
        'r29-auth-3', '2222222222222222222222222222222222222222222222222222222222222222')
ON CONFLICT (id) DO NOTHING;
INSERT INTO public.accounting_event(job_id, event, evidence_digest, reported_e, reported_d)
VALUES ('r29-job3', 'committed', 'cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99',
        8000000000, 6000000000000);

-- revocation first (accepted), then an EQUAL-timestamp pass (accepted: only
-- strictly-stale receipts are refused).
SELECT r29.store_receipt('r29-job3',
  'cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99',
  'revoked', :now_epoch, 8000000000, 6000000000000,
  repeat('ad', 64), 'opacus-rdp', 'r29-verifier',
  'r29-auth-3', '2222222222222222222222222222222222222222222222222222222222222222',
  'd04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737') AS r3_revoked_recorded;

SELECT r29.store_receipt('r29-job3',
  'cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99',
  'pass', :now_epoch, 8000000000, 6000000000000,
  repeat('ea', 64), 'opacus-rdp', 'r29-verifier',
  'r29-auth-3', '2222222222222222222222222222222222222222222222222222222222222222',
  'd04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737') AS r3_equal_pass_recorded;

-- (a) the AUTHORITATIVE pick (drives the ledger obligation):
SELECT (SELECT r.verdict FROM public.authoritative_receipt('r29-job3') r LIMIT 1) AS r3_authoritative_pick;

-- (b) the RELEASE gate's effective verdict:
SELECT release_check('r29-job3',
  'cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99cc99',
  '1111111111111111111111111111111111111111111111111111111111111111',
  'policy-a') AS r3_release_gates_blocked;
-- Finding REPRODUCED if (a) 'pass' while (b) false: the two orderings
-- disagree at the same instant.

-- ============== R4: cross-evidence-digest adverse receipt ===============
INSERT INTO public.workload(id, domain_id, config_digest, policy, e, d, state,
                            artifact_digest, auth_id, token_digest)
VALUES ('r29-job4', 'population-v1', '1111111111111111111111111111111111111111111111111111111111111111',
        'policy-a', 8000000000, 6000000000000, 'committed',
        'dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12',
        'r29-auth-4', '2222222222222222222222222222222222222222222222222222222222222222')
ON CONFLICT (id) DO NOTHING;
INSERT INTO public.accounting_event(job_id, event, evidence_digest, reported_e, reported_d)
VALUES ('r29-job4', 'committed', 'dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12',
        8000000000, 6000000000000);

-- An adverse receipt on a DIFFERENT evidence digest (attests some other
-- computation of the same workload) ...
SELECT r29.store_receipt('r29-job4',
  '5151515151515151515151515151515151515151515151515151515151515151',
  'revoked', :now_epoch, 8000000000, 6000000000000,
  repeat('bd', 64), 'opacus-rdp', 'r29-verifier',
  'r29-auth-4', '2222222222222222222222222222222222222222222222222222222222222222',
  'd04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737') AS r4_cross_digest_adverse;

-- ... is silently OUT OF SCOPE for the committed digest's release gate.
SELECT release_check('r29-job4',
  'dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12',
  '1111111111111111111111111111111111111111111111111111111111111111',
  'policy-a') AS r4_release_check_eligible;
-- Finding: the adverse receipt is accepted for the job but never affects
-- the committed digest's eligibility. Intent must be documented either way.

-- ============== R4b: cross-digest adverse vs a same-artifact pass =======
-- A PASS on the committed digest (newer accepted) ...
SELECT r29.store_receipt('r29-job4',
  'dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12',
  'pass', :now_epoch + 1, 8000000000, 6000000000000,
  repeat('ca', 64), 'opacus-rdp', 'r29-verifier',
  'r29-auth-4', '2222222222222222222222222222222222222222222222222222222222222222',
  'd04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737') AS r4b_pass_on_committed;

-- ... leaves the cross-digest adverse evidence with no effect at all:
-- the job-level adverse verdict never reaches the committed digest's gate.
SELECT release_check('r29-job4',
  'dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12dd12',
  '1111111111111111111111111111111111111111111111111111111111111111',
  'policy-a') AS r4b_release_check_eligible;
-- Finding: eligibility restored on the committed evidence while a
-- job-level adverse receipt exists. Intent must be documented either way.
