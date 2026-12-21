-- #13. Preserve 013's single binding mutation and 034's unconditional RR
-- execution gate. Rust authenticates the operator, worker key and canonical
-- encoding. SQL binds the exact payload digest and rechecks time under lock.
CREATE FUNCTION public.bind_execution_core(job text, p_auth_id text, p_token_digest text, p_config text, p_policy text, p_cap_e numeric, p_cap_d numeric, p_token bytea)
 RETURNS text
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE dom public.privacy_domain%ROWTYPE; w public.workload%ROWTYPE;
  profile CONSTANT text := 'a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a';
  t jsonb;
  epoch numeric;
BEGIN
  IF p_auth_id IS NULL OR length(p_auth_id)=0 OR p_token_digest IS NULL
     OR p_token_digest !~ '^[0-9a-f]{64}$'
     OR p_config IS NULL OR p_config !~ '^[0-9a-f]{64}$'
     OR p_policy IS NULL OR length(p_policy)=0
     OR p_cap_e IS NULL OR p_cap_d IS NULL OR p_cap_e < 0 OR p_cap_d < 0 THEN
    RAISE EXCEPTION 'invalid execution authorisation';
  END IF;
  IF p_token IS NOT NULL THEN
    PERFORM pg_advisory_xact_lock(618970019642690137);
  END IF;
  SELECT * INTO STRICT dom FROM public.privacy_domain WHERE id='population-v1' FOR UPDATE;
  IF p_token IS NOT NULL THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('aorva_domain:' || dom.id, 0));
    PERFORM pg_advisory_xact_lock(hashtextextended('aorva_publication:' || job, 0));
  END IF;
  SELECT * INTO STRICT w FROM public.workload WHERE id=job FOR UPDATE;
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
  IF w.config_digest = profile AND p_token IS NULL THEN
    RAISE EXCEPTION 'RR start requires versioned token binding';
  END IF;
  IF p_token IS NOT NULL THEN
    t := convert_from(p_token, 'UTF8')::jsonb;
    IF w.config_digest IS DISTINCT FROM profile OR p_config IS DISTINCT FROM profile
       OR p_cap_e < 1098612289 OR p_cap_e > 9223372036854775807 OR p_cap_d <> 0
       OR p_token_digest IS DISTINCT FROM encode(sha256(p_token),'hex')
       OR t->>'worker_key' IS NULL OR t->>'worker_key' !~ '^[0-9a-f]{64}$'
       OR coalesce(t->>'iat','') !~ '^[0-9]{1,20}$'
       OR coalesce(t->>'exp','') !~ '^[0-9]{1,20}$'
       OR t IS DISTINCT FROM jsonb_build_object(
          'job',job, 'auth_id',p_auth_id, 'policy',p_policy, 'config_digest',profile,
          'cap_e',p_cap_e, 'cap_d',p_cap_d, 'worker_key',t->>'worker_key',
          'iat',(t->>'iat')::numeric, 'exp',(t->>'exp')::numeric) THEN
      RAISE EXCEPTION 'invalid RR start claims';
    END IF;
    epoch := floor(extract(epoch FROM clock_timestamp()));
    IF epoch < (t->>'iat')::numeric OR epoch >= (t->>'exp')::numeric THEN
      RAISE EXCEPTION 'RR start outside authoritative time window';
    END IF;
  END IF;
  UPDATE public.workload SET auth_id=p_auth_id, token_digest=p_token_digest, state='running'
   WHERE id=job;
  INSERT INTO public.accounting_event(job_id,event,evidence_digest) VALUES(job,'started',p_token_digest);
  RETURN 'running';
END $$;

ALTER FUNCTION public.bind_execution_core(text,text,text,text,text,numeric,numeric,bytea) OWNER TO aorva_owner;
REVOKE ALL ON FUNCTION public.bind_execution_core(text,text,text,text,text,numeric,numeric,bytea)
  FROM PUBLIC, aorva_app, aorva_verify, aorva_publish, aorva_authenticator, aorva_egress;

-- Replace in place so existing references keep the guarded entry point.
CREATE OR REPLACE FUNCTION public.bind_execution(job text, p_auth_id text, p_token_digest text, p_config text, p_policy text, p_cap_e numeric, p_cap_d numeric)
 RETURNS text
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  RETURN public.bind_execution_core(job,p_auth_id,p_token_digest,p_config,p_policy,p_cap_e,p_cap_d,NULL);
END $$;
ALTER FUNCTION public.bind_execution(text,text,text,text,text,numeric,numeric) OWNER TO aorva_owner;
REVOKE ALL ON FUNCTION public.bind_execution(text,text,text,text,text,numeric,numeric) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.bind_execution(text,text,text,text,text,numeric,numeric) TO aorva_app;

CREATE FUNCTION public.bind_rr_v2_execution(p_job text, p_token bytea)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE t jsonb;
BEGIN
  IF p_token IS NULL THEN
    RAISE EXCEPTION 'missing RR start token';
  END IF;
  t := convert_from(p_token, 'UTF8')::jsonb;
  RETURN public.bind_execution_core(p_job,t->>'auth_id',encode(sha256(p_token),'hex'),
      t->>'config_digest',t->>'policy',(t->>'cap_e')::numeric,(t->>'cap_d')::numeric,p_token);
END $$;
ALTER FUNCTION public.bind_rr_v2_execution(text,bytea) OWNER TO aorva_owner;
REVOKE ALL ON FUNCTION public.bind_rr_v2_execution(text,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.bind_rr_v2_execution(text,bytea) TO aorva_app;
