-- Durable receipt-to-ledger completeness obligation (review 9 items 1-2).
-- Receipt insertion (store_authenticated_receipt) and ledger commitment are
-- separate operations that previously allowed a crash between them to leave
-- an accepted receipt with NO ledger event and NO record of the gap. The
-- outbox creates the commitment OBLIGATION transactionally alongside the
-- receipt: every accepted receipt durably has either exactly one ledger
-- event or a pending outbox row, and pending rows are recoverably delivered
-- by the ledger's authoritative append. This mechanises property B
-- (receipt-to-ledger completeness) in docs/TRANSPARENCY_LEDGER.md.
CREATE TABLE ledger_outbox (
  receipt_hash text PRIMARY KEY CHECK (receipt_hash ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON ledger_outbox FROM PUBLIC;
GRANT SELECT ON ledger_outbox TO aorva_verify;
-- The definer identity writes this table (the ingestion function inserts the
-- obligation); ownership migrates with the schema so the definer has full
-- rights. NOTE the fail-closed window: between this migration and 023 the
-- receipt ingestion function fails for lack of the ownership transfer in
-- older deployments that re-applied selectively - in a fresh install both
-- apply atomically at bootstrap.
ALTER TABLE ledger_outbox OWNER TO aorva_owner;

-- The receipt ingestion function gains the obligation write, in the SAME
-- transaction as the receipt insert: a crash after acceptance leaves the
-- obligation durable, never a silent gap. Signature and catalogue shape are
-- unchanged (same 15-argument function, SECURITY DEFINER, owner and grants
-- re-pinned).
CREATE OR REPLACE FUNCTION store_authenticated_receipt(
  job text, p_auth_id text, p_digest text, p_eps numeric, p_delta numeric,
  p_accountant text, p_verifier text, p_verdict text, p_verified_at bigint,
  p_token_digest text, p_verifier_vk text, p_receipt_sig text, p_receipt_hash text,
  p_receipt_canonical text, p_protocol_version bigint)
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
     OR p_verified_at IS NULL OR p_verified_at <= 0
     OR p_receipt_canonical IS NULL OR length(p_receipt_canonical) = 0
     OR p_protocol_version IS NULL OR p_protocol_version <= 0 THEN
    RAISE EXCEPTION 'invalid authenticated receipt';
  END IF;
  SELECT * INTO STRICT dom FROM public.privacy_domain WHERE id='population-v1';
  SELECT * INTO STRICT w FROM public.workload WHERE id=job;
  IF w.auth_id IS NULL OR w.auth_id <> p_auth_id
     OR w.token_digest IS NULL OR w.token_digest <> p_token_digest THEN
    RAISE EXCEPTION 'receipt does not match the authoritative workload';
  END IF;
  IF p_eps > w.e OR p_delta > w.d THEN
    RAISE EXCEPTION 'receipt bound outside the reservation';
  END IF;
  -- Serialise ALL receipt submissions for this (job, evidence digest):
  -- monotonicity validation and sequence allocation happen INSIDE this
  -- transaction while the lock is held.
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
    verdict, verified_at, verifier_vk, receipt_sig, token_digest, receipt_hash,
    seq, receipt_canonical, protocol_version)
  VALUES (job, p_digest, p_eps, p_delta, p_accountant, p_verifier,
          p_verdict, to_timestamp(p_verified_at), p_verifier_vk, p_receipt_sig,
          p_token_digest, p_receipt_hash, next_seq,
          p_receipt_canonical, p_protocol_version);
  -- The durable completeness obligation: delivered by the ledger's
  -- authoritative append (append_receipt_ledger_event), which consumes the
  -- row in the same transaction that inserts the event.
  INSERT INTO public.ledger_outbox(receipt_hash)
    VALUES (p_receipt_hash)
    ON CONFLICT (receipt_hash) DO NOTHING;
  RETURN true;
END $$;

REVOKE ALL ON FUNCTION
  store_authenticated_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint)
FROM PUBLIC;
ALTER FUNCTION
  store_authenticated_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint)
OWNER TO aorva_owner;
GRANT EXECUTE ON FUNCTION
  store_authenticated_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint)
TO aorva_verify;
