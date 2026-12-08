-- Review 29 Phase 1: independent reproduction of the receipt-ordering and
-- revocation findings against the disposable cluster's PostgreSQL clock.
--
-- The findings under reproduction (from the review-29 directive, Phase 2
-- list; each reproduced HERE on the frozen implementation at ce2327b):
--   R1: a future-dated receipt prevents legitimate revocation indefinitely
--   R2: a future-dated adverse receipt denies all later legitimate evidence
--   R3: equal-timestamp ordering is NOT conservative in the authoritative
--       receipt pick (two differing orderings disagree)
--   R4: cross-evidence-digest adverse receipts are silently out of scope
--
-- Usage: psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f repro_ordering.sql
-- (fixture provisioning is administrative; this reproduces SQL semantics.)

CREATE SCHEMA IF NOT EXISTS r29;
SET search_path = r29, public;

-- A synthetic committed workload with a synthetic (shape-valid) evidence
-- digest; the store definer requires the receipt to match the workload's
-- auth/token identity.
INSERT INTO public.workload(id, domain_id, config_digest, policy, e, d, state,
                            artifact_digest, auth_id, token_digest)
VALUES ('r29-job1', 'population-v1', '1111111111111111111111111111111111111111111111111111111111111111',
        'policy-a', 8000000000, 6000000000000, 'committed',
        'aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55',
        'r29-auth-1', '2222222222222222222222222222222222222222222222222222222222222222')
ON CONFLICT (id) DO NOTHING;
INSERT INTO public.accounting_event(job_id, event, evidence_digest, reported_e, reported_d)
VALUES ('r29-job1', 'committed', 'aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55',
        8000000000, 6000000000000);

-- A synthetic (shape-valid) receipt; signature verification is the Rust
-- boundary's job (parse_signed_receipt): the SQL acceptance definer only
-- shape-checks, match-checks, bounds-checks and orders. Findings about
-- ORDERING are therefore reproducible at the SQL boundary with a
-- shape-valid, non-signature-verified receipt.
CREATE OR REPLACE FUNCTION r29.store_receipt(
  job text, digest text, verdict text, verified_at bigint, eps bigint, delta bigint,
  sig text, accountant text, verifier text, auth_id text, token_digest text,
  vk text)
RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
  RETURN store_authenticated_receipt(
    job, auth_id, digest, eps::numeric, delta::numeric, accountant, verifier,
    verdict, verified_at, token_digest, vk,
    sig, encode(sha256(('r29-repro:' || job || ':' || verdict || ':' || verified_at)::bytea), 'hex'),
    'x', 1::bigint);
EXCEPTION WHEN others THEN
  RAISE NOTICE 'ACCEPTANCE REFUSED: %', SQLERRM;
  RETURN false;
END $$;
