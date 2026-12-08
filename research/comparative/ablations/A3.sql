-- A3 ablation overlay (research/comparative; DISPOSABLE experimental
-- environments ONLY - never production configuration).
--
-- CURRENT EGRESS ELIGIBILITY RE-CHECK REMOVED at the disclosure point
-- (the point-in-time re-verification introduced with the review-15
-- boundary). The RECEIPT-HASH BINDING is fully preserved: the permit is
-- still consumed single-use, still bound to its own artifact hash, still
-- gated by the authenticity of the stored bytes, and the authoritative-
-- receipt inclusion check still runs. Only the "is the workload STILL
-- release-eligible right now" question is not re-asked at egress.

CREATE OR REPLACE FUNCTION record_model_disclosure(p_job text, p_permit text, p_disclosed_by text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE permit record; w public.workload%ROWTYPE; model record; bytes text;
BEGIN
  IF p_job IS NULL OR length(p_job) = 0
     OR p_permit IS NULL OR p_permit !~ '^[0-9a-f]{64}$'
     OR p_disclosed_by IS NULL OR length(p_disclosed_by) = 0 THEN
    RAISE EXCEPTION 'malformed disclosure request';
  END IF;
  -- The shared publication/revocation/freeze boundary: consumed-before-
  -- revocation and revocation-before-disclosure are both well-defined.
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_publication:' || p_job, 0));
  SELECT * INTO STRICT permit FROM public.publication_permits
   WHERE permit_token = p_permit;
  IF permit.job <> p_job THEN
    RAISE EXCEPTION 'disclosure refused: the permit does not belong to this workload';
  END IF;
  IF permit.consumed THEN
    RAISE EXCEPTION 'disclosure refused: the permit is already consumed (single-use)';
  END IF;
  IF permit.expires_at < clock_timestamp() THEN
    RAISE EXCEPTION 'disclosure refused: the permit has EXPIRED (issued %, expired %); acquire a fresh permit if the release policy still authorises the publication', permit.issued_at, permit.expires_at;
  END IF;
  UPDATE public.publication_permits SET consumed = true, consumed_at = clock_timestamp()
   WHERE permit_token = p_permit AND NOT consumed;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'disclosure refused: concurrent permit consumption';
  END IF;
  -- A3 ABLATION: the CURRENT-ELIGIBILITY RE-CHECK at the disclosure point
  -- is REMOVED. Every other gate is preserved VERBATIM: the permit's
  -- ownership, single-use consumption, expiry, the RECEIPT-HASH BINDING
  -- (model_inclusion_check: the authoritative receipt must be an
  -- authenticated pass whose leaf is committed to the designated ledger),
  -- the registered-digest equality and the stored-bytes digest re-compute.
  SELECT * INTO STRICT w FROM public.workload WHERE id = p_job;
  IF NOT public.model_inclusion_check(p_job, permit.artifact_hash) THEN
    RAISE EXCEPTION 'disclosure refused: receipt-inclusion check failed at the disclosure point';
  END IF;
  SELECT * INTO model FROM public.model_checkpoint_store WHERE job = p_job;
  IF model.artifact_digest <> permit.artifact_hash THEN
    RAISE EXCEPTION 'disclosure refused: the registered model digest differs from the permit';
  END IF;
  bytes := model.checkpoint_bytes;
  IF encode(sha256(decode(bytes, 'hex')), 'hex') <> permit.artifact_hash THEN
    RAISE EXCEPTION 'disclosure refused: stored model bytes do not hash to the permitted digest';
  END IF;
  INSERT INTO public.publication_disclosure(job, artifact_hash, permit_token, disclosed_by)
    VALUES (p_job, permit.artifact_hash, p_permit, p_disclosed_by);
  -- EGRESS: the protected model bytes leave controlled storage HERE.
  RETURN bytes;
END $$;
REVOKE ALL ON FUNCTION record_model_disclosure(text, text, text) FROM PUBLIC;
ALTER FUNCTION record_model_disclosure(text, text, text) OWNER TO aorva_owner;
REVOKE EXECUTE ON FUNCTION record_model_disclosure(text, text, text) FROM aorva_app, aorva_verify;
GRANT EXECUTE ON FUNCTION record_model_disclosure(text, text, text) TO aorva_publish;
