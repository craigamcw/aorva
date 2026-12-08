-- 037: Review 33 — retained-refusal architecture corrections.
--
-- Policy: research/review29/REVOCATION_POLICY.md S7 (retained refusals);
-- this migration hardens the retention definer with three corrections:
--
-- 1. SHARED PUBLICATION LOCK (F2): the retention takes the SAME
--    aorva_publication:<job> lock the acceptance and publication definers
--    take, BEFORE the frame lock. A retained refusal now serialises with
--    the publication boundary exactly as an acceptance would (the
--    review-15 boundary), instead of racing a concurrent disclosure.
-- 2. AUTHORITATIVE JOURNAL VALIDATION (F3): the definer refuses retention
--    for envelopes that do not bind an AUTHORITATIVE frame: the committed
--    accounting event for (job, digest) must exist and the envelope's
--    binding (auth id, token digest, reservation bounds) must match the
--    workload — the same predicates the acceptance path enforces. Third
--    parties cannot pollute the journal even through the definer.
-- 3. LOCK ORDER is aorva_publication:<job> then aorva_receipt:<job>:<digest>,
--    identical to the acceptance path, preventing new deadlock orders.
--
-- The wrapper's admission+retention atomicity (F1) is a Rust-side change
-- (one pool transaction with a savepoint, reviewed in the store suite); no
-- new schema shape is needed beyond this definer replacement.

CREATE OR REPLACE FUNCTION retain_refused_receipt(
  job text, p_auth_id text, p_digest text, p_eps numeric, p_delta numeric,
  p_accountant text, p_verifier text, p_verdict text, p_verified_at bigint,
  p_token_digest text, p_verifier_vk text, p_receipt_sig text,
  p_receipt_hash text, p_receipt_canonical text, p_protocol_version bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  committed_digest text;
  w workload%ROWTYPE;
BEGIN
  IF p_verdict NOT IN ('fail', 'revoked') THEN
    RAISE EXCEPTION 'only adverse receipts are retained';
  END IF;
  -- F2: the SHARED publication lock FIRST (the review-15 boundary order:
  -- the same key publication authorisation and disclosure definers hold),
  -- so retention serialises with the publication boundary.
  PERFORM pg_advisory_xact_lock(
    hashtextextended('aorva_publication:' || job, 0));
  -- The frame lock second (the same order the acceptance path uses).
  PERFORM pg_advisory_xact_lock(
    hashtextextended('aorva_receipt:' || job || ':' || p_digest, 0));
  -- F3: AUTHORITATIVE JOURNAL VALIDATION. A refused envelope is retained
  -- only when it binds an authoritative frame: the committed event exists
  -- and the envelope's binding matches the workload exactly as the
  -- acceptance path requires.
  SELECT a.evidence_digest INTO committed_digest
    FROM public.accounting_event a
   WHERE a.job_id = job AND a.event = 'committed'
     AND a.evidence_digest IS NOT NULL
   ORDER BY a.seq DESC LIMIT 1;
  IF committed_digest IS NULL OR committed_digest <> p_digest THEN
    RAISE EXCEPTION 'journal admission refused: not an authoritative frame';
  END IF;
  SELECT * INTO w FROM public.workload WHERE id = job;
  IF NOT FOUND
     OR w.auth_id IS DISTINCT FROM p_auth_id
     OR w.token_digest IS DISTINCT FROM p_token_digest
     OR p_eps IS NULL OR p_delta IS NULL
     OR p_eps > w.e OR p_delta > w.d THEN
    RAISE EXCEPTION 'journal admission refused: the receipt does not bind the workload';
  END IF;
  INSERT INTO verification_adverse_journal (
    receipt_hash, job_id, evidence_digest, verifier_vk, verdict,
    receipt_canonical, receipt_sig, verified_at,
    frame_max_seq_at_retention)
  VALUES (
    p_receipt_hash, job, p_digest, p_verifier_vk, p_verdict,
    p_receipt_canonical, p_receipt_sig, to_timestamp(p_verified_at),
    COALESCE((SELECT MAX(seq) FROM public.verification_receipt
      WHERE job_id = job AND evidence_digest = p_digest), 0))
  ON CONFLICT (receipt_hash) DO NOTHING;
  RETURN true;
END;
$$;

REVOKE ALL ON FUNCTION retain_refused_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint) FROM PUBLIC;
ALTER FUNCTION retain_refused_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint) OWNER TO aorva_owner;
ALTER FUNCTION retain_refused_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint) SECURITY DEFINER;
ALTER FUNCTION retain_refused_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint)
  SET search_path = pg_catalog, public, pg_temp;
GRANT EXECUTE ON FUNCTION retain_refused_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint)
  TO aorva_verify;
