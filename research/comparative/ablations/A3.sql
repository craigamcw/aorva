-- A3 ablation overlay (research/comparative; DISPOSABLE experimental
-- environments ONLY - never production configuration).
--
-- A3 ABLATION: the CURRENT-ELIGIBILITY RE-CHECK at the disclosure point is
-- REMOVED (the point-in-time re-verification of the review-15 boundary).
-- The overlay was built from the LIVE definer (migration 032), so the
-- permit receipt-hash binding, the bound checkpoint verification and all
-- other gates are preserved verbatim.

CREATE OR REPLACE FUNCTION record_model_disclosure(p_job text, p_permit text, p_disclosed_by text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE permit record; w public.workload%ROWTYPE; model record; bytes text;
        identity record; leaf bigint;
BEGIN
  IF p_job IS NULL OR length(p_job) = 0
     OR p_permit IS NULL OR p_permit !~ '^[0-9a-f]{64}$'
     OR p_disclosed_by IS NULL OR length(p_disclosed_by) = 0 THEN
    RAISE EXCEPTION 'malformed disclosure request';
  END IF;
  -- FIXED GLOBAL ORDER: LEDGER_MAINTENANCE -> domain -> job.
  PERFORM public.ensure_publication_healthy();
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_domain:population-v1', 0));
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_publication:' || p_job, 0));
  SELECT * INTO STRICT permit FROM public.publication_permits WHERE permit_token = p_permit;
  IF permit.job <> p_job THEN
    RAISE EXCEPTION 'disclosure refused: the permit does not belong to this workload';
  END IF;
  -- Null-safe AUDIT-EVIDENCE POLICY: complete, non-null bindings are a table
  -- constraint, and an expired permit or an invalid pre-031 permit never
  -- reaches the byte path.
  IF permit.consumed IS TRUE THEN
    RAISE EXCEPTION 'disclosure refused: the permit is already consumed (single-use)';
  END IF;
  IF permit.expires_at IS NULL OR permit.expires_at < clock_timestamp() THEN
    RAISE EXCEPTION 'disclosure refused: the permit has EXPIRED or is malformed (issued %, expiry %)', permit.issued_at, permit.expires_at;
  END IF;
  IF permit.effective_receipt_hash IS NULL OR permit.checkpoint_tree_size IS NULL OR permit.checkpoint_root IS NULL THEN
    RAISE EXCEPTION 'disclosure refused: the permit lacks its complete audit-evidence binding';
  END IF;
  -- The SAME authoritative receipt identity the permit was bound to; the
  -- comparison is null-safe (IS DISTINCT FROM).
  SELECT * INTO identity FROM public.authoritative_receipt(p_job);
  IF NOT FOUND OR identity.verdict IS DISTINCT FROM 'pass'
     OR identity.receipt_hash IS DISTINCT FROM permit.effective_receipt_hash THEN
    RAISE EXCEPTION 'disclosure refused: the authoritative audit-evidence receipt CHANGED since the permit was issued';
  END IF;
  SELECT e.leaf_index INTO leaf FROM public.ledger_events e
   WHERE e.ledger_id = (SELECT ledger_id FROM public.ledger_designation WHERE id = 1)
     AND e.receipt_hash = identity.receipt_hash;
  IF leaf IS NULL THEN
    RAISE EXCEPTION 'disclosure refused: the bound receipt inclusion has disappeared';
  END IF;
  UPDATE public.publication_permits SET consumed = true, consumed_at = clock_timestamp()
   WHERE permit_token = p_permit AND NOT consumed;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'disclosure refused: concurrent permit consumption';
  END IF;
  -- A3 ABLATION: the CURRENT-ELIGIBILITY RE-CHECK at the disclosure point is
  -- REMOVED. EVERY other gate is preserved VERBATIM from the 032 definer:
  -- the permit's ownership/single-use consumption/expiry, the COMPLETE
  -- AUDIT-EVIDENCE BINDING (the permit's effective_receipt_hash,
  -- checkpoint_tree_size and checkpoint_root), the authoritative receipt
  -- identity comparison (THE RECEIPT-HASH BINDING), the bound-receipt leaf
  -- presence, the bound-checkpoint verification, the registered-digest
  -- equality and the stored-bytes digest re-compute. Only the "is the
  -- workload STILL release-eligible right now" question is not re-asked.
  IF leaf >= permit.checkpoint_tree_size OR NOT EXISTS (
      SELECT 1 FROM public.verified_checkpoint a
       WHERE a.ledger_id = (SELECT ledger_id FROM public.ledger_designation WHERE id = 1)
         AND a.tree_size = permit.checkpoint_tree_size
         AND a.root IS NOT DISTINCT FROM permit.checkpoint_root) THEN
    RAISE EXCEPTION 'disclosure refused: the permit''s bound checkpoint no longer includes the bound receipt';
  END IF;
  SELECT * INTO model FROM public.model_checkpoint_store WHERE job = p_job;
  IF model.artifact_digest IS DISTINCT FROM permit.artifact_hash THEN
    RAISE EXCEPTION 'disclosure refused: the registered model digest differs from the permit';
  END IF;
  bytes := model.checkpoint_bytes;
  IF encode(sha256(decode(bytes, 'hex')), 'hex') IS DISTINCT FROM permit.artifact_hash THEN
    RAISE EXCEPTION 'disclosure refused: stored model bytes do not hash to the permitted digest';
  END IF;
  INSERT INTO public.publication_disclosure(job, artifact_hash, permit_token, disclosed_by, disclosure_kind)
    VALUES (p_job, permit.artifact_hash, p_permit, p_disclosed_by, 'model');
  INSERT INTO public.artifact_egress(permit_token, job, artifact_hash, state, horizon)
    VALUES (p_permit, p_job, permit.artifact_hash, 'transfer_started', clock_timestamp() + interval '15 minutes');
  RETURN bytes;
END $$;
REVOKE ALL ON FUNCTION record_model_disclosure(text,text,text) FROM PUBLIC;
ALTER FUNCTION record_model_disclosure(text,text,text) OWNER TO aorva_owner;
ALTER FUNCTION record_model_disclosure(text,text,text) SECURITY DEFINER;
ALTER FUNCTION record_model_disclosure(text,text,text)
  SET search_path = pg_catalog, public, pg_temp;
REVOKE EXECUTE ON FUNCTION record_model_disclosure(text,text,text) FROM aorva_app, aorva_publish, aorva_verify;
GRANT EXECUTE ON FUNCTION record_model_disclosure(text,text,text) TO aorva_verify, aorva_egress;
