-- Receipt ingestion ordering is made atomic: a single advisory transaction
-- lock over the (job, evidence digest) receipt scope guards BOTH the
-- monotonic verified_at validation and the sequence allocation, in the same
-- transaction as the INSERT. Two concurrent submissions can no longer both
-- pass the timestamp check before either commits, and an older submission
-- cannot land after a newer one with a contradictory sequence order.
-- The receipt scope sequence is also made VERIFIER-AGNOSTIC: the previous
-- unique constraint included the verifier identity, allowing two verifiers
-- to hold the same sequence number for one evidence.
ALTER TABLE verification_receipt
  DROP CONSTRAINT IF EXISTS verification_receipt_identity_key;
ALTER TABLE verification_receipt
  ADD CONSTRAINT verification_receipt_scope_seq
  UNIQUE (job_id, evidence_digest, seq);

CREATE OR REPLACE FUNCTION store_authenticated_receipt(
  job text, p_auth_id text, p_digest text, p_eps numeric, p_delta numeric,
  p_accountant text, p_verifier text, p_verdict text, p_verified_at bigint,
  p_token_digest text, p_verifier_vk text, p_receipt_sig text, p_receipt_hash text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE dom privacy_domain%ROWTYPE; w workload%ROWTYPE; v_max timestamptz; next_seq bigint;
BEGIN
  IF p_verdict NOT IN ('pass','fail','revoked') THEN
    RAISE EXCEPTION 'invalid verdict';
  END IF;
  -- Authoritative-field shape guards (the Rust boundary validates these too;
  -- the SQL boundary refuses malformed receipts rather than persisting them).
  IF p_digest IS NULL OR p_digest !~ '^[0-9a-f]{64}$'
     OR p_token_digest IS NULL OR p_token_digest !~ '^[0-9a-f]{64}$'
     OR p_verifier_vk IS NULL OR p_verifier_vk !~ '^[0-9a-f]{64}$'
     OR p_receipt_sig IS NULL OR p_receipt_sig !~ '^[0-9a-f]{128}$'
     OR p_receipt_hash IS NULL OR p_receipt_hash !~ '^[0-9a-f]{64}$'
     OR p_auth_id IS NULL OR length(p_auth_id) = 0
     OR p_accountant IS NULL OR length(p_accountant) = 0
     OR p_verifier IS NULL OR length(p_verifier) = 0
     OR p_eps IS NULL OR p_delta IS NULL OR p_eps < 0 OR p_delta < 0
     OR p_verified_at IS NULL OR p_verified_at <= 0 THEN
    RAISE EXCEPTION 'invalid authenticated receipt';
  END IF;
  SELECT * INTO STRICT dom FROM public.privacy_domain WHERE id='population-v1';
  SELECT * INTO STRICT w FROM public.workload WHERE id=job;
  -- Receipt authorisation and token digest must match the authoritative
  -- workload: an unrelated authorisation cannot certify a foreign evidence.
  IF w.auth_id IS NULL OR w.auth_id <> p_auth_id
     OR w.token_digest IS NULL OR w.token_digest <> p_token_digest THEN
    RAISE EXCEPTION 'receipt does not match the authoritative workload';
  END IF;
  IF p_eps > w.e OR p_delta > w.d THEN
    RAISE EXCEPTION 'receipt bound outside the reservation';
  END IF;
  -- Serialise ALL receipt submissions for this (job, evidence digest):
  -- monotonicity validation and sequence allocation happen INSIDE this
  -- transaction while the lock is held, so a stale submission can never be
  -- validated before a newer one commits, and sequence numbers are handed
  -- out in insertion order only.
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_receipt:' || job || ':' || p_digest, 0));
  SELECT MAX(verified_at) INTO v_max FROM public.verification_receipt
    WHERE job_id = job AND evidence_digest = p_digest;
  IF v_max IS NOT NULL AND to_timestamp(p_verified_at) < v_max THEN
    RAISE EXCEPTION 'stale receipt rejected: monotonic verification time required';
  END IF;
  SELECT COALESCE(MAX(seq), 0) + 1 INTO next_seq FROM public.verification_receipt
    WHERE job_id = job AND evidence_digest = p_digest;
  INSERT INTO public.verification_receipt(
    job_id, evidence_digest, epsilon_fixed, delta_fixed, accountant, verifier,
    verdict, verified_at, verifier_vk, receipt_sig, token_digest, receipt_hash, seq)
  VALUES (job, p_digest, p_eps, p_delta, p_accountant, p_verifier,
          p_verdict, to_timestamp(p_verified_at), p_verifier_vk, p_receipt_sig,
          p_token_digest, p_receipt_hash, next_seq);
  RETURN true;
END $$;

REVOKE ALL ON FUNCTION
  store_authenticated_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text)
FROM PUBLIC;
ALTER FUNCTION
  store_authenticated_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text)
OWNER TO aorva_owner;
GRANT EXECUTE ON FUNCTION
  store_authenticated_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text)
TO aorva_verify;
