-- Interface completeness for receipt ingestion and release eligibility.
-- 015 introduced the 15-argument ingestion signature; PostgreSQL keeps the
-- 13-argument version from 014 as a distinct overload STILL GRANTED to the
-- verification role, allowing receipts to persist without the canonical
-- signed bytes or a protocol version. The obsolete overload is removed and
-- release eligibility now requires the durable canonical metadata.
DROP FUNCTION IF EXISTS store_authenticated_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text);

-- Release semantics tightened (fail-closed):
--   * the LATEST receipt row must carry the exact canonical signed bytes and
--     a supported protocol version for release eligibility;
--   * ANY failure or revocation recorded at verification time EQUAL TO OR
--     NEWER THAN the latest pass dominates: an equal-timestamp pass cannot
--     supersede an equal-timestamp revocation; reinstatement requires a
--     strictly NEWER verification time.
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
          r.epsilon_fixed, r.delta_fixed, r.verified_at, r.seq,
          r.receipt_canonical, r.protocol_version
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
    AND l.receipt_canonical IS NOT NULL
    AND l.protocol_version IS NOT NULL AND l.protocol_version >= 1
    AND l.token_digest = w.token_digest
    AND l.epsilon_fixed <= w.e AND l.delta_fixed <= w.d
    AND l.epsilon_fixed = (SELECT reported_e FROM committed)
    AND l.delta_fixed = (SELECT reported_d FROM committed)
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
