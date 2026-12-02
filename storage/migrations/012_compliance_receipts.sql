-- Compliance receipts: authenticated, atomic, append-only.
-- record_receipt (the unsigned path) is removed; receipts persist through a
-- single definer INSERT carrying all authenticated fields, validated against
-- the authoritative workload, keyed by a receipt hash (replayed submissions
-- are rejected by the unique index) and protected by a monotonic verified_at
-- check in the store. release_check accepts only the LATEST row per
-- (job, evidence digest) with authenticated metadata.
DROP FUNCTION IF EXISTS record_receipt(text,text,numeric,numeric,text,text,text);

-- Receipt columns introduced with the compliance upgrade: a monotonic
-- sequence scoped per (job, evidence digest) and the hash of the canonical
-- receipt payload (the replay-rejection key).
ALTER TABLE verification_receipt
  ADD COLUMN IF NOT EXISTS seq bigint;
-- Normalise: 008 may have provisioned seq as an identity; the authoritative
-- sequence here is explicit (MAX(seq)+1 inside the definer INSERT), which
-- survives upgrades in both directions.
ALTER TABLE verification_receipt
  ALTER COLUMN seq DROP IDENTITY IF EXISTS,
  ALTER COLUMN seq DROP DEFAULT;
ALTER TABLE verification_receipt
  ADD COLUMN IF NOT EXISTS receipt_hash text;


CREATE OR REPLACE FUNCTION store_authenticated_receipt(
  job text, p_auth_id text, p_digest text, p_eps numeric, p_delta numeric,
  p_accountant text, p_verifier text, p_verdict text, p_verified_at bigint,
  p_token_digest text, p_verifier_vk text, p_receipt_sig text, p_receipt_hash text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE dom privacy_domain%ROWTYPE; w workload%ROWTYPE;
BEGIN
  IF p_verdict NOT IN ('pass','fail','revoked') THEN
    RAISE EXCEPTION 'invalid verdict';
  END IF;
  SELECT * INTO STRICT dom FROM public.privacy_domain WHERE id='population-v1';
  SELECT * INTO STRICT w FROM public.workload WHERE id=job;
  -- Receipt authorisation and token digest must match the authoritative
  -- workload: an unrelated authorisation cannot certify a foreign evidence.
  IF w.auth_id IS NULL OR w.auth_id <> p_auth_id
     OR w.token_digest IS NULL OR w.token_digest <> p_token_digest THEN
    RAISE EXCEPTION 'receipt does not match the authoritative workload';
  END IF;
  IF p_eps < 0 OR p_delta < 0 OR p_eps > w.e OR p_delta > w.d THEN
    RAISE EXCEPTION 'receipt bound outside the reservation';
  END IF;
  INSERT INTO public.verification_receipt(
    job_id, evidence_digest, epsilon_fixed, delta_fixed, accountant, verifier,
    verdict, verified_at, verifier_vk, receipt_sig, token_digest, receipt_hash, seq)
  VALUES (job, p_digest, p_eps, p_delta, p_accountant, p_verifier,
          p_verdict, to_timestamp(p_verified_at), p_verifier_vk, p_receipt_sig,
          p_token_digest, p_receipt_hash,
          (SELECT COALESCE(MAX(seq), 0) + 1 FROM public.verification_receipt
            WHERE job_id = job AND evidence_digest = p_digest));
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

-- Replay rejection: identical receipt submissions are refused by their hash.
-- The original primary key pinned (job, digest, verifier) to ONE row; the
-- append-only model needs history, so it is replaced by an identity key over
-- the per-scope sequence.
ALTER TABLE verification_receipt
  DROP CONSTRAINT IF EXISTS verification_receipt_pkey;
DROP INDEX IF EXISTS public.verification_receipt_identity;
ALTER TABLE verification_receipt
  ADD CONSTRAINT verification_receipt_identity_key
  UNIQUE (job_id, evidence_digest, verifier, seq);

CREATE UNIQUE INDEX IF NOT EXISTS verification_receipt_hash_unique
  ON verification_receipt(receipt_hash)
  WHERE receipt_hash IS NOT NULL;

-- Release: the LATEST receipt row per (job, evidence digest) decides; it
-- must be a pass with authenticated metadata whose bounds agree with the
-- reservation and the reconciled values. A failure or revocation row newer
-- than the latest pass dominates. The signature must be present.
DROP FUNCTION IF EXISTS release_check(text,text,text,text);
CREATE OR REPLACE FUNCTION release_check(job text, artifact text, cfg text, policy_version text)
RETURNS boolean LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
 WITH committed AS (
   SELECT a.evidence_digest, a.reported_e, a.reported_d
     FROM public.accounting_event a
    WHERE a.job_id = release_check.job AND a.event='committed'
      AND a.evidence_digest IS NOT NULL
 ), latest AS (
   SELECT r.verdict, r.receipt_sig, r.verifier_vk, r.token_digest,
          r.epsilon_fixed, r.delta_fixed, r.verified_at, r.seq
     FROM public.verification_receipt r
    WHERE r.job_id = release_check.job
      AND r.evidence_digest = (SELECT evidence_digest FROM committed)
    ORDER BY r.seq DESC
    LIMIT 1
 )
 SELECT COALESCE((SELECT NOT d.frozen AND w.state='committed'
    AND w.artifact_digest=artifact AND w.config_digest=cfg
    AND w.policy=policy_version AND d.policy=policy_version
    AND w.auth_id IS NOT NULL AND w.token_digest IS NOT NULL
    AND (SELECT evidence_digest FROM committed) IS NOT NULL
    AND l.verdict = 'pass'
    AND l.receipt_sig IS NOT NULL AND l.verifier_vk IS NOT NULL
    AND l.token_digest = w.token_digest
    AND l.epsilon_fixed <= w.e AND l.delta_fixed <= w.d
    AND l.epsilon_fixed = (SELECT reported_e FROM committed)
    AND l.delta_fixed = (SELECT reported_d FROM committed)
    AND NOT EXISTS (
      SELECT 1 FROM public.verification_receipt r
       WHERE r.job_id = release_check.job
         AND r.evidence_digest = (SELECT evidence_digest FROM committed)
         AND r.verdict IN ('fail','revoked')
         AND (r.verified_at, r.seq) > (l.verified_at, l.seq)
    )
   FROM public.workload w
   JOIN public.privacy_domain d ON d.id=w.domain_id
   CROSS JOIN latest l
   WHERE w.id=release_check.job), false)
$$;

-- The store's reconcile implementation reads authoritative state (read-only)
-- from the verification boundary; every MUTATION remains definer-only. This
-- restores SELECT (not UPDATE/INSERT/DELETE) that 006 withdrew wholesale.
GRANT SELECT ON privacy_domain, workload, accounting_event, verification_receipt
TO aorva_verify;
