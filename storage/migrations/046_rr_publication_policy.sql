-- #13. Version-aware publication policy foundation.
-- The owner-only predicate is shared; public release_check still refuses
-- the pinned RR profile unconditionally. No issue/egress mutation changes.
-- The 034 execution constraint is untouched. There is no enable switch.

-- Call only inside the established publication decision transaction:
-- READ COMMITTED, maintenance -> domain -> job locks already held.
-- SQL checks persisted authenticated bindings; signature verification,
-- canonical encoding and the origin of evidence remain trusted-service work.
CREATE FUNCTION public.rr_publication_frame_current(
  p_job text, p_receipt_hash text, p_event_seq bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  w public.workload%ROWTYPE;
  s public.rr_v2_settlement_evidence%ROWTYPE;
  a public.accounting_event%ROWTYPE;
  r public.verification_receipt%ROWTYPE;
  t jsonb; ev jsonb; claim jsonb;
  ce numeric; iat numeric; exp numeric; committed_epoch numeric;
  verified_epoch numeric; decision_epoch numeric; worker_key text;
  prefix CONSTANT text := 'AORVA-RR-RECEIPT-v2' || chr(10);
  profile CONSTANT text := 'a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a';
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RETURN false;
  END IF;
  SELECT * INTO w FROM public.workload WHERE id=p_job;
  IF NOT FOUND OR w.config_digest IS DISTINCT FROM profile
     OR w.state IS DISTINCT FROM 'committed' OR w.e < 1098612289 OR w.d <> 0
     OR w.auth_id IS NULL OR w.token_digest IS NULL OR w.artifact_digest IS NULL THEN
    RETURN false;
  END IF;
  SELECT * INTO s FROM public.rr_v2_settlement_evidence WHERE job_id=p_job;
  IF NOT FOUND OR s.protocol_version IS DISTINCT FROM 2
     OR s.event_seq IS DISTINCT FROM p_event_seq
     OR s.token_digest IS DISTINCT FROM w.token_digest
     OR s.token_digest IS DISTINCT FROM encode(sha256(s.token_payload),'hex')
     OR s.evidence_digest IS DISTINCT FROM encode(sha256(s.evidence_payload),'hex') THEN
    RETURN false;
  END IF;
  SELECT * INTO a FROM public.accounting_event WHERE seq=p_event_seq;
  IF NOT FOUND OR a.job_id IS DISTINCT FROM p_job OR a.event IS DISTINCT FROM 'committed'
     OR a.evidence_digest IS DISTINCT FROM s.evidence_digest
     OR a.reported_e IS DISTINCT FROM 1098612289::numeric
     OR a.reported_d IS DISTINCT FROM 0::numeric THEN
    RETURN false;
  END IF;
  SELECT * INTO r FROM public.verification_receipt WHERE receipt_hash=p_receipt_hash;
  IF NOT FOUND OR r.job_id IS DISTINCT FROM p_job OR r.protocol_version IS DISTINCT FROM 2
     OR r.verdict IS DISTINCT FROM 'pass'
     OR r.evidence_digest IS DISTINCT FROM s.evidence_digest
     OR r.token_digest IS DISTINCT FROM s.token_digest
     OR r.epsilon_fixed IS DISTINCT FROM 1098612289::numeric
     OR r.delta_fixed IS DISTINCT FROM 0::numeric
     OR r.accountant IS DISTINCT FROM 'aorva-rr-001'
     OR r.verifier_vk IS NULL OR r.verifier_vk !~ '^[0-9a-f]{64}$'
     OR r.receipt_sig IS NULL OR r.receipt_sig !~ '^[0-9a-f]{128}$'
     OR left(r.receipt_canonical,length(prefix)) IS DISTINCT FROM prefix
     OR r.receipt_hash IS DISTINCT FROM encode(sha256(convert_to(r.receipt_canonical,'UTF8')),'hex') THEN
    RETURN false;
  END IF;
  t := convert_from(s.token_payload,'UTF8')::jsonb;
  ev := convert_from(s.evidence_payload,'UTF8')::jsonb;
  claim := substring(r.receipt_canonical FROM length(prefix)+1)::jsonb;
  ce := (t->>'cap_e')::numeric;
  iat := (t->>'iat')::numeric;
  exp := (t->>'exp')::numeric;
  worker_key := t->>'worker_key';
  committed_epoch := floor(extract(epoch FROM a.happened_at));
  verified_epoch := floor(extract(epoch FROM r.verified_at));
  IF t IS DISTINCT FROM jsonb_build_object(
       'job',p_job,'auth_id',w.auth_id,'config_digest',profile,'policy',w.policy,
       'cap_e',ce,'cap_d',0,'iat',iat,'exp',exp,'worker_key',worker_key)
     OR ce IS NULL OR ce <> trunc(ce) OR ce < w.e OR ce > 9223372036854775807
     OR iat IS NULL OR exp IS NULL OR iat <> trunc(iat) OR exp <> trunc(exp)
     OR iat < 0 OR exp > 18446744073709551615 OR exp <= iat
     OR worker_key IS NULL OR worker_key !~ '^[0-9a-f]{64}$'
     OR ev IS DISTINCT FROM jsonb_build_object(
       'job',p_job,'auth_id',w.auth_id,'config_digest',profile,'policy',w.policy,
       'epsilon_fixed',1098612289,'delta_fixed',0,'version',2,'mechanism','aorva-rr-001',
       'artifact_digest',w.artifact_digest,'token_digest',w.token_digest)
     OR claim IS DISTINCT FROM (ev || jsonb_build_object(
       'evidence_digest',s.evidence_digest,'verdict','pass',
       'verified_at',verified_epoch,'verifier_id',r.verifier)) THEN
    RETURN false;
  END IF;
  -- Conservative prospective disclosure policy, not retroactive invalidation.
  -- A historic passing receipt is auditable after expiry or a denial, but
  -- cannot authorise a new permit or consume an outstanding permit.
  IF EXISTS (SELECT 1 FROM public.rr_start_revocation
       WHERE kind='auth_id' AND target_hash=sha256(convert_to(w.auth_id,'UTF8')))
     OR EXISTS (SELECT 1 FROM public.rr_start_revocation
       WHERE kind='worker_key' AND target_hash=sha256(convert_to(worker_key,'UTF8'))) THEN
    RETURN false;
  END IF;
  decision_epoch := floor(extract(epoch FROM clock_timestamp()));
  RETURN COALESCE(iat <= committed_epoch AND committed_epoch <= verified_epoch
       AND verified_epoch <= decision_epoch AND decision_epoch < exp, false);
END $$;
ALTER FUNCTION public.rr_publication_frame_current(text,text,bigint) OWNER TO aorva_owner;
REVOKE ALL ON FUNCTION public.rr_publication_frame_current(text,text,bigint)
  FROM PUBLIC, aorva_app, aorva_admin, aorva_verify, aorva_publish,
       aorva_authenticator, aorva_egress, aorva_rr_revoker;

-- Preserve the 041 common maturity, frame and adverse-receipt decision.
-- The RR branch adds an exact v2 frame and current authority check.
CREATE FUNCTION public.release_policy_core(job text, artifact text, cfg text, policy_version text)
RETURNS boolean LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
 WITH committed AS (
   SELECT a.seq, a.evidence_digest, a.reported_e, a.reported_d
     FROM public.accounting_event a
    WHERE a.job_id = release_policy_core.job AND a.event='committed'
      AND a.evidence_digest IS NOT NULL
    ORDER BY a.seq DESC LIMIT 1
 ), latest AS (
   SELECT r.verdict, r.receipt_sig, r.verifier_vk, r.token_digest,
          r.epsilon_fixed, r.delta_fixed, r.verified_at, r.seq,
          r.receipt_canonical, r.protocol_version, r.receipt_hash
     FROM public.authoritative_receipt(release_policy_core.job) r
 )
 SELECT COALESCE((SELECT NOT d.frozen AND w.state='committed'
    AND w.artifact_digest=artifact AND w.config_digest=cfg
    AND w.policy=policy_version AND d.policy=policy_version
    AND w.auth_id IS NOT NULL AND w.token_digest IS NOT NULL
    AND (SELECT evidence_digest FROM committed) IS NOT NULL
    AND l.verdict = 'pass'
    AND l.receipt_sig IS NOT NULL AND l.verifier_vk IS NOT NULL
    AND l.receipt_canonical IS NOT NULL
    AND CASE WHEN w.config_digest = 'a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a'
      THEN l.protocol_version = 2 AND public.rr_publication_frame_current(
        w.id, l.receipt_hash, (SELECT seq FROM committed))
      ELSE l.protocol_version = 1 END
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
       WHERE j.job_id = release_policy_core.job
         AND j.evidence_digest = (SELECT evidence_digest FROM committed)
         AND j.verdict IN ('fail', 'revoked')
         AND j.verifier_vk IN (
           SELECT DISTINCT r2.verifier_vk
             FROM public.verification_receipt r2
            WHERE r2.job_id = release_policy_core.job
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
       WHERE r.job_id = release_policy_core.job
         AND r.evidence_digest = (SELECT evidence_digest FROM committed)
         AND r.verdict IN ('fail','revoked')
         AND r.verified_at >= l.verified_at
    )
   FROM public.workload w
   JOIN public.privacy_domain d ON d.id=w.domain_id
   CROSS JOIN latest l
   WHERE w.id=release_policy_core.job), false)
$$;
ALTER FUNCTION public.release_policy_core(text,text,text,text) OWNER TO aorva_owner;
REVOKE ALL ON FUNCTION public.release_policy_core(text,text,text,text)
  FROM PUBLIC, aorva_app, aorva_admin, aorva_verify, aorva_publish,
       aorva_authenticator, aorva_egress, aorva_rr_revoker;

-- Public advisory predicate and the sole eligibility call of both original
-- permit and disclosure definers. Explicit RR refusal remains in production.
CREATE OR REPLACE FUNCTION public.release_check(job text, artifact text, cfg text, policy_version text)
RETURNS boolean LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
  SELECT CASE WHEN cfg = 'a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a'
    THEN false ELSE public.release_policy_core(job, artifact, cfg, policy_version) END
$$;
ALTER FUNCTION public.release_check(text,text,text,text) OWNER TO aorva_owner;
REVOKE ALL ON FUNCTION public.release_check(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.release_check(text,text,text,text) TO aorva_app, aorva_verify;
