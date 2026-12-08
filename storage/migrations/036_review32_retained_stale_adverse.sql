-- 036: Review 32 — retained refusals for authenticated stale adverse evidence.
--
-- Policy: research/review29/REVOCATION_POLICY.md S7 (written BEFORE this
-- protocol change). Forward-only; no earlier migration is edited.
--
-- R31-H01: the release gate now consults a durable journal of
-- signature-verified adverse receipts that the frame's monotonicity
-- REFUSED. The journal is written exclusively by the Rust admission
-- boundary (which has verified the envelope signature against the trusted
-- verifier key BEFORE the SQL boundary is consulted), so a third party
-- cannot poison it. The retained row is the verbatim authenticated
-- envelope — the signed receipt protocol is unchanged.
--
-- Semantics (S7):
-- - retention is keyed by receipt hash: an identical replay of already-
--   retained bytes is a no-op duplicate (replay resistance);
-- - the blocking clause covers only vks ESTABLISHED in the accepted frame
--   (the verifier set is exactly the accepted receipts' keys);
-- - the block is lifted ONLY by a LATER-ACCEPTED receipt of the same frame
--   signed by the SAME verifier key with a sequence beyond the frame's
--   maximum at retention (the verifier's own later statement answers its
--   earlier stale-dated objection). Journal rows are never deleted;
-- - the gate's other clauses (verdict, maturity, ordering) are unchanged.

CREATE TABLE verification_adverse_journal (
  receipt_hash text PRIMARY KEY CHECK (receipt_hash ~ '^[0-9a-f]{64}$'),
  job_id text NOT NULL,
  evidence_digest text NOT NULL CHECK (evidence_digest ~ '^[0-9a-f]{64}$'),
  verifier_vk text NOT NULL CHECK (verifier_vk ~ '^[0-9a-f]{64}$'),
  verdict text NOT NULL CHECK (verdict IN ('fail', 'revoked')),
  receipt_canonical text NOT NULL,
  receipt_sig text NOT NULL CHECK (receipt_sig ~ '^[0-9a-f]{128}$'),
  verified_at timestamptz NOT NULL,
  frame_max_seq_at_retention bigint NOT NULL,
  retained_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON verification_adverse_journal FROM PUBLIC;
GRANT SELECT ON verification_adverse_journal TO aorva_verify;
ALTER TABLE verification_adverse_journal OWNER TO aorva_owner;

-- The retention definer: INSERT-only under the SAME per-frame lock as
-- acceptance, so the frame's maximum sequence snapshot is consistent with
-- any concurrent acceptance. It NEVER deletes or updates (append-only).
CREATE OR REPLACE FUNCTION retain_refused_receipt(
  job text, p_auth_id text, p_digest text, p_eps numeric, p_delta numeric,
  p_accountant text, p_verifier text, p_verdict text, p_verified_at bigint,
  p_token_digest text, p_verifier_vk text, p_receipt_sig text,
  p_receipt_hash text, p_receipt_canonical text, p_protocol_version bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF p_verdict NOT IN ('fail', 'revoked') THEN
    RAISE EXCEPTION 'only adverse receipts are retained';
  END IF;
  -- The same frame lock as acceptance (034's advisory key): a consistent
  -- frame-max snapshot while journaling.
  PERFORM pg_advisory_xact_lock(
    hashtextextended('aorva_receipt:' || job || ':' || p_digest, 0));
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

-- ---------- the release gate adds the retained-refusal clause ----------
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
    -- Evidence maturity (035, policy S6): a receipt authorises a release
    -- only FROM its own verification date onward.
    AND l.verified_at <= clock_timestamp()
    -- R31-H01 (036, policy S7): an UNSUPERSEDED retained adverse refusal
    -- by an ESTABLISHED frame verifier blocks release. Supersession is a
    -- LATER-ACCEPTED receipt of the same frame by the SAME verifier key
    -- with a sequence beyond the frame's maximum at retention. Journal
    -- rows are never deleted.
    AND NOT EXISTS (
      SELECT 1 FROM public.verification_adverse_journal j
       WHERE j.job_id = release_check.job
         AND j.evidence_digest = (SELECT evidence_digest FROM committed)
         AND j.verdict IN ('fail', 'revoked')
         AND j.verifier_vk IN (
           SELECT DISTINCT r2.verifier_vk
             FROM public.verification_receipt r2
            WHERE r2.job_id = release_check.job
              AND r2.evidence_digest = (SELECT evidence_digest FROM committed))
         AND NOT EXISTS (
           SELECT 1 FROM public.verification_receipt r3
            WHERE r3.job_id = j.job_id
              AND r3.evidence_digest = j.evidence_digest
              AND r3.verifier_vk = j.verifier_vk
              AND r3.seq > j.frame_max_seq_at_retention))
    -- defence-in-depth: mirrors the shared definer's ordering (S3/O4).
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
