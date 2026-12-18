-- 034: Review 29 — evidence-ordering and revocation corrections.
--
-- Policy: research/review29/REVOCATION_POLICY.md. Forward-only; no historical
-- migration is edited. Three changes, all in the SQL boundary:
--
-- 1. Acceptance ceiling (S2/A3): a receipt dated beyond PostgreSQL's clock
--    plus a fixed, documented tolerance is refused for the exact reason
--    'receipt dated beyond the acceptance ceiling'. Closes the R1/R2
--    reproduction (future-dated receipts had unbounded precedence because
--    monotonicity had no upper bound).
-- 2. Effective-verdict ordering (S3/O1-O3): the shared definer
--    authoritative_receipt(job) now returns the frame's EFFECTIVE receipt
--    under one conservative ordering (adverse precedence, strictly-newer
--    re-verification, adverse-equal-timestamp ties), so the ledger's
--    authoritative view and the release gate share one rule (R3 closed).
-- 3. The release gate's committed-digest selection takes the LATEST
--    committed accounting event deterministically, as its sibling definer
--    already does (R4 bonus: repeated settlement no longer errors the gate).

-- ---------- the shared definer: effect ordering in one place ----------
CREATE OR REPLACE FUNCTION authoritative_receipt(p_job text)
RETURNS SETOF public.verification_receipt
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
  WITH frame AS (
    SELECT r.* FROM public.verification_receipt r
     WHERE r.job_id = p_job
       AND r.evidence_digest = (
         SELECT a.evidence_digest FROM public.accounting_event a
          WHERE a.job_id = p_job AND a.event = 'committed'
            AND a.evidence_digest IS NOT NULL
          ORDER BY a.seq DESC LIMIT 1)
  ), winners AS (
    SELECT 'adverse'::text AS class, max(verified_at) AS at_epoch
      FROM frame WHERE verdict IN ('fail', 'revoked')
    UNION ALL
    SELECT 'pass'::text, max(verified_at) FROM frame WHERE verdict = 'pass'
  ), pick AS (
    -- O1/O2: a pass wins only with a STRICTLY newer evidence date than the
    -- winner-adverse (or when no adverse receipt exists); equal timestamps
    -- resolve adversely (no cross-class tie ever promotes a pass).
    SELECT CASE
      WHEN (SELECT at_epoch FROM winners WHERE class = 'pass') IS NOT NULL
        AND ((SELECT at_epoch FROM winners WHERE class = 'adverse') IS NULL
             OR (SELECT at_epoch FROM winners WHERE class = 'pass')
                  > (SELECT at_epoch FROM winners WHERE class = 'adverse'))
      THEN (SELECT at_epoch FROM winners WHERE class = 'pass')
      ELSE (SELECT at_epoch FROM winners WHERE class = 'adverse')
    END AS chosen_epoch
  )
  SELECT f.* FROM frame f
   JOIN pick ON TRUE
   WHERE f.verified_at = pick.chosen_epoch
   ORDER BY f.seq DESC LIMIT 1
$$;

REVOKE ALL ON FUNCTION authoritative_receipt(text) FROM PUBLIC;
ALTER FUNCTION authoritative_receipt(text) OWNER TO aorva_owner;
ALTER FUNCTION authoritative_receipt(text) SECURITY DEFINER;
ALTER FUNCTION authoritative_receipt(text)
  SET search_path = pg_catalog, public, pg_temp;
GRANT EXECUTE ON FUNCTION authoritative_receipt(text)
  TO aorva_verify, aorva_authenticator, aorva_egress;

-- ---------- the release gate: same pick, deterministic committed digest ----
DROP FUNCTION IF EXISTS release_check(text,text,text,text);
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
    -- defence-in-depth: mirrors the shared definer's ordering (S3/O4). An
    -- adverse receipt at-or-after the pick's date can never coexist with a
    -- pass pick under the new ordering; this clause keeps that invariant
    -- enforced at the gate even if the definer above is ever replaced with
    -- a weaker variant.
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

REVOKE ALL ON FUNCTION release_check(text,text,text,text) FROM PUBLIC;
ALTER FUNCTION release_check(text,text,text,text) OWNER TO aorva_owner;
ALTER FUNCTION release_check(text,text,text,text) SECURITY DEFINER;
ALTER FUNCTION release_check(text,text,text,text)
  SET search_path = pg_catalog, public, pg_temp;
GRANT EXECUTE ON FUNCTION release_check(text,text,text,text) TO aorva_app, aorva_verify;

-- ---------- acceptance: bounded future ceiling on both paths ----------
-- The Rust admission boundary checks the ceiling BEFORE the definer sees the
-- row (record_signed_receipt, lib.rs); this definer remains the authoritative
-- SQL-boundary check and keeps a DIFFERENT reason string.
CREATE OR REPLACE FUNCTION store_authenticated_receipt(
  job text, p_auth_id text, p_digest text, p_eps numeric, p_delta numeric,
  p_accountant text, p_verifier text, p_verdict text, p_verified_at bigint,
  p_token_digest text, p_verifier_vk text, p_receipt_sig text, p_receipt_hash text,
  p_receipt_canonical text, p_protocol_version bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE dom privacy_domain%ROWTYPE; w workload%ROWTYPE; v_max timestamptz; next_seq bigint;
BEGIN
  -- Review 15 (preserved from migration 030): the SHARED concurrency
  -- boundary for receipt publication. Receipt ingestion (including
  -- revocations) takes the same per-job lock as the publication
  -- authorisation and disclosure points, so a revocation and a disclosure
  -- are serialised, not racing. The lock precedes every check.
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_publication:' || job, 0));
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
  -- S2/A3: the acceptance ceiling. A receipt dated beyond the cluster clock
  -- plus a fixed tolerance is refused for the exact policy reason. The
  -- tolerance is a documented protocol constant (ACPT_CEIL = 300 s: comfortably
  -- above the pipeline's +60 s revocation offset and any plausible NTP skew
  -- on a disposable cluster; nothing can then brick a frame beyond the
  -- ceiling, closing the R1/R2 reproductions at the door).
  IF to_timestamp(p_verified_at) > clock_timestamp() + interval '300 seconds' THEN
    RAISE EXCEPTION 'receipt dated beyond the acceptance ceiling';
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
  SELECT MAX(verified_at) INTO v_max FROM public
    .verification_receipt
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
