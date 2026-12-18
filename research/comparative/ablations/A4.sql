-- A4 ablation overlay (research/comparative; DISPOSABLE experimental
-- environments ONLY - never production configuration).
--
-- STALE-ADVERSE RETENTION REMOVED. Receipt ordering (frame monotonicity),
-- evidence maturity, the acceptance ceiling, the authoritative frame
-- binding and replay identity are PRESERVED; the ONLY removed mechanism is
-- the policy-S7 retention of stale-refused adverse evidence (migration 036)
-- and the release gate's journal consult. A stale adverse receipt is
-- refused and DISCARDED (pre-036 semantics).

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
    -- A4 ABLATION: stale-adverse RETENTION REMOVED (policy S7 not applied).
    -- The stale receipt is refused with the pre-036 semantics and NO journal
    -- row is written, regardless of verdict. Receipt ordering, evidence
    -- maturity, the acceptance ceiling, signature-verified ingestion (in the
    -- Rust boundary), the frame binding and replay identity all stand.
    RAISE EXCEPTION 'stale receipt rejected: monotonic verification time required';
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

-- The release gate WITHOUT the retained-refusal consult (everything else
-- preserved: the 035 class-aware pick, evidence maturity, defence-in-depth
-- ordering).
CREATE OR REPLACE FUNCTION release_check(job text, artifact text, cfg text, policy_version text)
RETURNS boolean LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
 WITH committed AS (
   SELECT a.evidence_digest, a.reported_e, a.reported_d
     FROM public.accounting_event a
    WHERE a.job_id = release_check.job AND a.event='committed'
      AND a.evidence_digest IS NOT NULL
    ORDER BY a.seq DESC LIMIT 1
 ), latest AS (
   SELECT r.verdict, r.receipt_sig, r.verifier_vk, r.token_digest,
          r.epsilon_fixed, r.delta_fixed, r.verified_at, r.seq,
          r.receipt_canonical, r.protocol_version
     FROM public.authoritative_receipt(release_check.job) r
 )
 SELECT COALESCE((SELECT NOT d.frozen AND w.state='committed'
    AND w.artifact_digest=artifact AND w.config_digest=cfg
    AND w.policy=policy_version AND d.policy=policy_version
    AND w.auth_id IS NOT NULL AND w.token_digest IS NOT NULL
    AND (SELECT evidence_digest FROM committed) IS NOT NULL
    AND l.verdict = 'pass'
    AND l.receipt_sig IS NOT NULL AND l.verifier_vk IS NOT NULL
    AND l.receipt_canonical IS NOT NULL
    AND l.protocol_version = 1
    AND l.token_digest = w.token_digest
    AND l.epsilon_fixed <= w.e AND l.delta_fixed <= w.d
    AND l.epsilon_fixed = (SELECT reported_e FROM committed)
    AND l.delta_fixed = (SELECT reported_d FROM committed)
    AND l.verified_at <= clock_timestamp()
    AND NOT EXISTS (
      SELECT 1 FROM public.verification_receipt r
       WHERE r.job_id = release_check.job
         AND r.evidence_digest = (SELECT evidence_digest FROM committed)
         AND r.verdict IN ('fail','revoked')
         AND r.verified_at >= l.verified_at
    )
   FROM public.workload w
   JOIN public.privacy_domain d ON d.id=w.domain_id
   CROSS JOIN latest l
   WHERE w.id=release_check.job), false)
$$;

REVOKE ALL ON FUNCTION
  admit_signed_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint)
FROM PUBLIC;
REVOKE ALL ON FUNCTION release_check(text,text,text,text) FROM PUBLIC;
ALTER FUNCTION
  admit_signed_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint)
OWNER TO aorva_owner;
ALTER FUNCTION release_check(text,text,text,text) OWNER TO aorva_owner;
GRANT EXECUTE ON FUNCTION
  admit_signed_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint)
TO aorva_verify;
GRANT EXECUTE ON FUNCTION release_check(text,text,text,text) TO aorva_app, aorva_verify;
