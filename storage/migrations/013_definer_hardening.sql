-- SECURITY DEFINER hardening: pg_temp is placed EXPLICITLY LAST in every
-- privileged function's search path (shadowing via pg_temp must be the last
-- resort, never a source of authoritative relations), and every authoritative
-- relation and function reference is schema-qualified. Runtime roles hold no
-- CREATE on the schema; the definer owner is the only writer.
-- reserve_job: qualified + pg_temp last
CREATE OR REPLACE FUNCTION public.reserve_job(job text, cfg text, e0 numeric, d0 numeric)
 RETURNS text
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE dom public.privacy_domain%ROWTYPE; w public.workload%ROWTYPE;
BEGIN
 IF e0 IS NULL OR d0 IS NULL OR e0 < 0 OR d0 < 0 OR e0 <> trunc(e0) OR d0 <> trunc(d0) OR e0 > 18446744073709551615 OR d0 >= 1000000000000000000 THEN RAISE EXCEPTION 'invalid budget'; END IF;
 SELECT * INTO STRICT dom FROM public.privacy_domain WHERE id='population-v1' FOR UPDATE;
 SELECT * INTO w FROM public.workload WHERE id=job;
 IF FOUND THEN
  IF w.config_digest IS DISTINCT FROM cfg OR w.e<>e0 OR w.d<>d0 THEN RAISE EXCEPTION 'conflicting retry'; END IF;
  RETURN w.state;
 END IF;
 IF dom.frozen OR dom.spent_e+dom.held_e+e0>dom.cap_e OR dom.spent_d+dom.held_d+d0>dom.cap_d THEN RAISE EXCEPTION 'reservation denied'; END IF;
 INSERT INTO public.workload VALUES(job,dom.id,cfg,dom.policy,e0,d0,'reserved',NULL);
 UPDATE public.privacy_domain SET held_e=held_e+e0,held_d=held_d+d0 WHERE id=dom.id;
 INSERT INTO public.accounting_event(job_id,event) VALUES(job,'reserved'); RETURN 'reserved';
END $$;

-- transition_job: qualified + pg_temp last
CREATE OR REPLACE FUNCTION public.transition_job(job text, action text, reported_e numeric DEFAULT NULL::numeric, reported_d numeric DEFAULT NULL::numeric, artifact text DEFAULT NULL::text, evidence_digest text DEFAULT NULL::text, p_auth_id text DEFAULT NULL::text, p_token_digest text DEFAULT NULL::text)
 RETURNS text
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE dom public.privacy_domain%ROWTYPE; w public.workload%ROWTYPE; next_state text;
BEGIN
 IF action='reconcile' AND NOT pg_has_role(session_user, 'aorva_verify', 'member') THEN
   RAISE EXCEPTION 'reconcile is restricted to the trusted verification boundary';
 END IF;
 SELECT * INTO STRICT dom FROM public.privacy_domain WHERE id='population-v1' FOR UPDATE;
 SELECT * INTO STRICT w FROM public.workload WHERE id=job;
 IF action='cancel' AND w.state='reserved' THEN
  next_state:='cancelled'; UPDATE public.privacy_domain SET held_e=held_e-w.e,held_d=held_d-w.d WHERE id=dom.id;
 ELSIF action='uncertain' AND w.state='running' THEN next_state:='uncertain';
 ELSIF action='charge_uncertain' AND w.state='uncertain' THEN
  next_state:='charged_uncertain'; UPDATE public.privacy_domain SET held_e=held_e-w.e,held_d=held_d-w.d,spent_e=spent_e+w.e,spent_d=spent_d+w.d WHERE id=dom.id;
 ELSIF action='reconcile' AND w.state='running' THEN
  IF p_auth_id IS NULL OR p_auth_id <> w.auth_id OR p_token_digest IS NULL OR p_token_digest <> w.token_digest
     OR evidence_digest IS NULL OR evidence_digest = '' OR reported_e IS NULL OR reported_d IS NULL
     OR reported_e<0 OR reported_d<0 OR reported_e<>trunc(reported_e) OR reported_d<>trunc(reported_d)
     OR reported_e>w.e OR reported_d>w.d OR artifact IS NULL OR artifact !~ '^[0-9a-f]{64}$' THEN
   next_state:='uncertain'; UPDATE public.privacy_domain SET frozen=true WHERE id=dom.id;
  ELSE next_state:='committed'; UPDATE public.privacy_domain SET held_e=held_e-w.e,held_d=held_d-w.d,spent_e=spent_e+w.e,spent_d=spent_d+w.d WHERE id=dom.id; END IF;
 ELSE RAISE EXCEPTION 'transition denied';
 END IF;
 UPDATE public.workload SET state=next_state,artifact_digest=CASE WHEN next_state='committed' THEN artifact ELSE NULL END WHERE id=job;
 INSERT INTO public.accounting_event(job_id,event,evidence_digest,reported_e,reported_d)
 VALUES(job,next_state,evidence_digest,reported_e,reported_d);
 RETURN next_state;
END $$;

-- bind_execution: qualified + pg_temp last
CREATE OR REPLACE FUNCTION public.bind_execution(job text, p_auth_id text, p_token_digest text, p_config text, p_policy text, p_cap_e numeric, p_cap_d numeric)
 RETURNS text
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE dom public.privacy_domain%ROWTYPE; w public.workload%ROWTYPE;
BEGIN
  IF p_auth_id IS NULL OR length(p_auth_id)=0 OR p_token_digest IS NULL
     OR p_token_digest !~ '^[0-9a-f]{64}$'
     OR p_config IS NULL OR p_config !~ '^[0-9a-f]{64}$'
     OR p_policy IS NULL OR length(p_policy)=0
     OR p_cap_e IS NULL OR p_cap_d IS NULL OR p_cap_e < 0 OR p_cap_d < 0 THEN
    RAISE EXCEPTION 'invalid execution authorisation';
  END IF;
  SELECT * INTO STRICT dom FROM public.privacy_domain WHERE id='population-v1' FOR UPDATE;
  SELECT * INTO STRICT w FROM public.workload WHERE id=job;
  IF w.state <> 'reserved' THEN
    RAISE EXCEPTION 'authorisation binding requires reserved state';
  END IF;
  IF w.auth_id IS NOT NULL THEN
    RAISE EXCEPTION 'execution authorisation already bound';
  END IF;
  IF dom.frozen THEN
    RAISE EXCEPTION 'domain frozen';
  END IF;
  IF EXISTS (SELECT 1 FROM public.workload w2 WHERE w2.auth_id = p_auth_id) THEN
    RAISE EXCEPTION 'authorisation id already consumed';
  END IF;
  -- Atomic claim validation against the authoritative reservation.
  IF w.config_digest <> p_config OR w.policy <> p_policy THEN
    RAISE EXCEPTION 'authorisation does not match the reservation';
  END IF;
  IF w.e > p_cap_e OR w.d > p_cap_d THEN
    RAISE EXCEPTION 'authorisation does not cover the reservation';
  END IF;
  UPDATE public.workload SET auth_id=p_auth_id, token_digest=p_token_digest, state='running'
   WHERE id=job;
  INSERT INTO public.accounting_event(job_id,event,evidence_digest) VALUES(job,'started',p_token_digest);
  RETURN 'running';
END $$;

-- store_authenticated_receipt: qualified + pg_temp last
CREATE OR REPLACE FUNCTION public.store_authenticated_receipt(job text, p_auth_id text, p_digest text, p_eps numeric, p_delta numeric, p_accountant text, p_verifier text, p_verdict text, p_verified_at bigint, p_token_digest text, p_verifier_vk text, p_receipt_sig text, p_receipt_hash text)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path = pg_catalog, public, pg_temp, 'pg_temp'
AS $$
DECLARE dom public.privacy_domain%ROWTYPE; w public.workload%ROWTYPE;
BEGIN
  IF p_verdict NOT IN ('pass','fail','revoked') THEN
    RAISE EXCEPTION 'invalid verdict';
  END IF;
  SELECT * INTO STRICT dom FROM public.privacy_domain WHERE id='population-v1';
  SELECT * INTO STRICT w FROM public.workload WHERE id=job;
  -- Receipt authorisation and token digest must match the authoritative
  -- public.workload: an unrelated authorisation cannot certify a foreign evidence.
  IF w.auth_id IS NULL OR w.auth_id <> p_auth_id
     OR w.token_digest IS NULL OR w.token_digest <> p_token_digest THEN
    RAISE EXCEPTION 'receipt does not match the authoritative public.workload';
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

-- release_check: qualified + pg_temp last
CREATE OR REPLACE FUNCTION public.release_check(job text, artifact text, cfg text, policy_version text)
 RETURNS boolean
 LANGUAGE sql
 SECURITY DEFINER
 SET search_path = pg_catalog, public, pg_temp, 'pg_temp'
AS $$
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