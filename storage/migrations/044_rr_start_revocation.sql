-- #13. Permanent prospective denials for the fixed RR profile only.
-- No membership is provisioned here. Use a separately trusted identity.
DO $$
BEGIN
  BEGIN
    CREATE ROLE aorva_rr_revoker NOLOGIN;
  EXCEPTION WHEN unique_violation OR duplicate_object THEN NULL;
  END;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                 WHERE rolname = 'aorva_rr_revoker' AND NOT rolcanlogin
                   AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb
                   AND NOT rolreplication AND NOT rolbypassrls) THEN
    RAISE EXCEPTION 'unsafe RR revoker attributes';
  END IF;
END $$;

CREATE TABLE public.rr_start_revocation (
  kind text NOT NULL CHECK (kind IN ('auth_id','worker_key')),
  target_hash bytea NOT NULL CHECK (octet_length(target_hash) = 32),
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (kind, target_hash)
);
ALTER TABLE public.rr_start_revocation OWNER TO aorva_owner;
REVOKE ALL ON public.rr_start_revocation FROM PUBLIC, aorva_rr_revoker,
  aorva_app, aorva_admin, aorva_verify, aorva_publish, aorva_authenticator, aorva_egress;

CREATE FUNCTION public.revoke_rr_start(p_kind text, p_target text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF p_kind IS NULL OR p_kind NOT IN ('auth_id','worker_key')
     OR p_target IS NULL OR length(p_target) = 0
     OR (p_kind = 'worker_key' AND p_target !~ '^[0-9a-f]{64}$') THEN
    RAISE EXCEPTION 'invalid RR revocation target';
  END IF;
  -- Same first transaction lock as RR start. Neither side can pass the
  -- other's decision until commit or rollback. No workload or budget write.
  PERFORM pg_advisory_xact_lock(618970019642690137);
  INSERT INTO public.rr_start_revocation(kind,target_hash)
    VALUES (p_kind,sha256(convert_to(p_target,'UTF8')))
    ON CONFLICT (kind,target_hash) DO NOTHING;
  RETURN FOUND;
END $$;
ALTER FUNCTION public.revoke_rr_start(text,text) OWNER TO aorva_owner;
REVOKE ALL ON FUNCTION public.revoke_rr_start(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.revoke_rr_start(text,text) TO aorva_rr_revoker;

-- Preserve 043's function identity, lock order, claims and sole mutation.
CREATE OR REPLACE FUNCTION public.bind_execution_core(job text, p_auth_id text, p_token_digest text, p_config text, p_policy text, p_cap_e numeric, p_cap_d numeric, p_token bytea)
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
    -- Under READ COMMITTED the volatile definer takes a fresh snapshot for
    -- each query after the maintenance lock. Older snapshots could miss a
    -- revocation committed while this transaction waited.
    IF current_setting('transaction_isolation') <> 'read committed' THEN
      RAISE EXCEPTION 'RR start requires read committed isolation';
    END IF;
    IF EXISTS (SELECT 1 FROM public.rr_start_revocation
                WHERE kind = 'auth_id' AND target_hash = sha256(convert_to(p_auth_id,'UTF8'))) THEN
      RAISE EXCEPTION 'RR start authorisation revoked';
    END IF;
    IF EXISTS (SELECT 1 FROM public.rr_start_revocation
                WHERE kind = 'worker_key' AND target_hash = sha256(convert_to(t->>'worker_key','UTF8'))) THEN
      RAISE EXCEPTION 'RR start worker key revoked';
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

