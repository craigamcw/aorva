-- 038: Review 35 — authoritative admission consolidation.
--
-- Policy: research/review29/REVOCATION_POLICY.md S7 (retained refusals),
-- extended by Review 35 (R34-H01/R34-H02): ONE authoritative admission
-- decision that either ACCEPTS the evidence, RETAINS a stale adverse
-- objection, or REFUSES without changing state - under continuous locks.
--
-- Migration 037's two-call flow (admission definer raising on staleness,
-- then the retention definer after a savepoint rollback) serialised only
-- per-transaction: ROLLBACK TO SAVEPOINT releases the advisory locks the
-- admission definer took, so the locks were NOT held continuously across
-- the whole stale-refusal detection and retention. It also left
-- retain_refused_receipt independently callable.
--
-- 038 replaces that flow inside the wrapper with ONE definer:
--
-- admit_signed_receipt(...) -> text outcome
--   'accepted'          the accepted-receipt obligation was created
--   'accepted_replay'   the receipt hash is ALREADY an accepted receipt
--                       (replay identity: idempotent, no state change)
--   'retained_new'      the verified adverse receipt was refused as STALE
--                       and its authenticated envelope is retained (new
--                       journal row)
--   'retained_duplicate' the identical refusal was already retained
--                       (replay resistance: no-op, journal unchanged)
--
-- LOCKING: the SHARED publication lock (aorva_publication:<job>) is taken
-- FIRST, then the frame lock (aorva_receipt:<job>:<digest>) - the
-- established order, before ANY check - and both are held CONTINUOUSLY
-- until the transaction commits. There is no savepoint and no lock
-- release inside the function: admission and retention are one decision
-- under one lock span. DURABILITY/LINEARISATION: the guarantee begins at
-- successful COMMIT of the wrapper's transaction, not at submission; an
-- uncommitted admission (or an uncommitted retention) creates NO
-- obligation, retains NOTHING durable, and does NOT prevent egress.
--
-- VALIDATION (both branches, complete, under the same locks):
-- - verdict in ('pass','fail','revoked'); retention requires adverse
--   verdicts ('fail','revoked');
-- - protocol version MUST be 1 (the only supported version);
-- - shape guards: digests/vk/receipt_hash hex-64, signature hex-128,
--   non-empty auth/accountant/verifier/canonical, exposure non-negative,
--   verified_at a positive bigint;
-- - evidence maturity/ceiling: verified_at within the documented
--   acceptance ceiling (clock + 300 s);
-- - the authoritative workload exists and the receipt's auth id, token
--   digest and exposure bounds match the reservation EXACTLY;
-- - the ACTIVE frame binding: the committed accounting event for
--   (job, digest) exists;
-- - the stale condition is the ACCEPTANCE path's condition:
--   verified_at strictly earlier than the frame's max accepted
--   verified_at (a stale PASS is refused without retention, unchanged).
-- - replay identity: an already-accepted receipt hash or an
--   already-retained journal hash is a structured duplicate outcome, not
--   a state-changing insert.
--
-- The Rust boundary still verifies envelope signatures against the
-- trusted verifier key BEFORE this function (documented split: PostgreSQL
-- enforces the authoritative admission conditions it can check; Ed25519
-- verification stays at the trusted service boundary).
--
-- The journal-insertion definer retain_refused_receipt becomes
-- INTERNAL-ONLY: EXECUTE is revoked from aorva_verify so no session can
-- call it independently of this authoritative admission.

CREATE OR REPLACE FUNCTION admit_signed_receipt(
  job text, p_auth_id text, p_digest text, p_eps numeric, p_delta numeric,
  p_accountant text, p_verifier text, p_verdict text, p_verified_at bigint,
  p_token_digest text, p_verifier_vk text, p_receipt_sig text,
  p_receipt_hash text, p_receipt_canonical text, p_protocol_version bigint)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  dom privacy_domain%ROWTYPE;
  w workload%ROWTYPE;
  v_max timestamptz;
  v_committed text;
  v_next_seq bigint;
  v_frame_max_seq bigint;
  v_retained boolean;
BEGIN
  -- The SHARED publication lock FIRST (review-15 order; the same key the
  -- publication authorisation and disclosure definers hold), then the
  -- frame lock: both before ANY check, held to COMMIT.
  PERFORM pg_advisory_xact_lock(
    hashtextextended('aorva_publication:' || job, 0));
  PERFORM pg_advisory_xact_lock(
    hashtextextended('aorva_receipt:' || job || ':' || p_digest, 0));

  -- Verdict + retention-eligibility classes.
  IF p_verdict NOT IN ('pass', 'fail', 'revoked') THEN
    RAISE EXCEPTION 'invalid verdict';
  END IF;
  -- Supported protocol version.
  IF p_protocol_version IS NULL OR p_protocol_version <> 1 THEN
    RAISE EXCEPTION 'unsupported receipt protocol version';
  END IF;
  -- Authoritative-field shape guards (non-negative exposure included).
  IF p_digest IS NULL OR p_digest !~ '^[0-9a-f]{64}$'
     OR p_token_digest IS NULL OR p_token_digest !~ '^[0-9a-f]{64}$'
     OR p_verifier_vk IS NULL OR p_verifier_vk !~ '^[0-9a-f]{64}$'
     OR p_receipt_sig IS NULL OR p_receipt_sig !~ '^[0-9a-f]{128}$'
     OR p_receipt_hash IS NULL OR p_receipt_hash !~ '^[0-9a-f]{64}$'
     OR p_auth_id IS NULL OR length(p_auth_id) = 0
     OR p_accountant IS NULL OR length(p_accountant) = 0
     OR p_verifier IS NULL OR length(p_verifier) = 0
     OR p_eps IS NULL OR p_delta IS NULL OR p_eps < 0 OR p_delta < 0
     OR p_verified_at IS NULL OR p_verified_at <= 0
     OR p_receipt_canonical IS NULL OR length(p_receipt_canonical) = 0 THEN
    RAISE EXCEPTION 'invalid authenticated receipt';
  END IF;
  -- Valid timestamps: the acceptance ceiling (clock + the documented
  -- 300 s tolerance; 034's exact reason class).
  IF to_timestamp(p_verified_at) > clock_timestamp() + interval '300 seconds' THEN
    RAISE EXCEPTION 'receipt dated beyond the acceptance ceiling';
  END IF;

  -- The authoritative workload and its bindings.
  SELECT * INTO STRICT dom FROM public.privacy_domain WHERE id = 'population-v1';
  SELECT * INTO STRICT w FROM public.workload WHERE id = job;
  IF w.auth_id IS NULL OR w.auth_id <> p_auth_id
     OR w.token_digest IS NULL OR w.token_digest <> p_token_digest THEN
    RAISE EXCEPTION 'receipt does not match the authoritative workload';
  END IF;
  IF p_eps > w.e OR p_delta > w.d THEN
    RAISE EXCEPTION 'receipt bound outside the reservation';
  END IF;
  -- ACTIVE authoritative frame binding: the committed accounting event.
  SELECT a.evidence_digest INTO v_committed
    FROM public.accounting_event a
   WHERE a.job_id = job AND a.event = 'committed'
     AND a.evidence_digest IS NOT NULL
   ORDER BY a.seq DESC LIMIT 1;
  IF v_committed IS NULL OR v_committed <> p_digest THEN
    RAISE EXCEPTION 'admission refused: not an authoritative frame';
  END IF;

  -- Replay identity FIRST (structured duplicate outcomes, no insert).
  IF EXISTS (SELECT 1 FROM public.verification_receipt
             WHERE job_id = job AND receipt_hash = p_receipt_hash) THEN
    RETURN 'accepted_replay';
  END IF;
  IF EXISTS (SELECT 1 FROM public.verification_adverse_journal
             WHERE job_id = job AND receipt_hash = p_receipt_hash) THEN
    RETURN 'retained_duplicate';
  END IF;

  -- The frame's accepted maximum, under the locks.
  SELECT MAX(verified_at) INTO v_max FROM public.verification_receipt
   WHERE job_id = job AND evidence_digest = p_digest;

  IF v_max IS NOT NULL AND to_timestamp(p_verified_at) < v_max THEN
    -- STALE: a verified ADVERSE receipt is RETAINED here, under the same
    -- locks and in the same transaction (R34-H01: no savepoint, no lock
    -- release). A stale PASS is refused unchanged (034 semantics) - only
    -- adverse verdicts are retention candidates.
    IF p_verdict = 'pass' THEN
      RAISE EXCEPTION 'stale receipt rejected: monotonic verification time required';
    END IF;
    SELECT COALESCE(MAX(seq), 0) INTO v_frame_max_seq
      FROM public.verification_receipt
     WHERE job_id = job AND evidence_digest = p_digest;
    INSERT INTO verification_adverse_journal (
      receipt_hash, job_id, evidence_digest, verifier_vk, verdict,
      receipt_canonical, receipt_sig, verified_at,
      frame_max_seq_at_retention)
    VALUES (
      p_receipt_hash, job, p_digest, p_verifier_vk, p_verdict,
      p_receipt_canonical, p_receipt_sig, to_timestamp(p_verified_at),
      v_frame_max_seq)
    ON CONFLICT (receipt_hash) DO NOTHING;
    RETURN 'retained_new';
  END IF;

  -- ADMISSION: the accepted-receipt obligation, atomically with the
  -- retained-journal alternative above (same locks, same transaction).
  SELECT COALESCE(MAX(seq), 0) + 1 INTO v_next_seq
    FROM public.verification_receipt
   WHERE job_id = job AND evidence_digest = p_digest;
  INSERT INTO public.verification_receipt(
    job_id, evidence_digest, epsilon_fixed, delta_fixed, accountant, verifier,
    verdict, verified_at, verifier_vk, receipt_sig, token_digest, receipt_hash,
    seq, receipt_canonical, protocol_version)
  VALUES (job, p_digest, p_eps, p_delta, p_accountant, p_verifier,
          p_verdict, to_timestamp(p_verified_at), p_verifier_vk, p_receipt_sig,
          p_token_digest, p_receipt_hash, v_next_seq,
          p_receipt_canonical, p_protocol_version);
  -- The durable completeness obligation: delivered by the ledger's
  -- authoritative append (append_receipt_ledger_event), which consumes the
  -- row in the same transaction that inserts the event.
  INSERT INTO public.ledger_outbox(receipt_hash)
    VALUES (p_receipt_hash)
    ON CONFLICT (receipt_hash) DO NOTHING;
  RETURN 'accepted';
END;
$$;

REVOKE ALL ON FUNCTION
  admit_signed_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint)
FROM PUBLIC;
ALTER FUNCTION
  admit_signed_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint)
OWNER TO aorva_owner;
GRANT EXECUTE ON FUNCTION
  admit_signed_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint)
TO aorva_verify;

-- R34-H02: the journal is written ONLY inside the authoritative admission
-- (038). No independently callable insertion remains granted.
REVOKE EXECUTE ON FUNCTION
  retain_refused_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint)
FROM aorva_verify;
