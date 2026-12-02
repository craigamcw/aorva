-- Start-time claim validation: the signed authorisation must match the
-- authoritative reservation INSIDE the atomic binding. An execution whose
-- claims do not cover the reservation can no longer enter running state.
DROP FUNCTION IF EXISTS bind_execution(text,text,text);
CREATE OR REPLACE FUNCTION bind_execution(
  job text, p_auth_id text, p_token_digest text,
  p_config text, p_policy text, p_cap_e numeric, p_cap_d numeric)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE dom privacy_domain%ROWTYPE; w workload%ROWTYPE;
BEGIN
  IF p_auth_id IS NULL OR length(p_auth_id)=0 OR p_token_digest IS NULL
     OR p_token_digest !~ '^[0-9a-f]{64}$'
     OR p_config IS NULL OR p_config !~ '^[0-9a-f]{64}$'
     OR p_policy IS NULL OR length(p_policy)=0
     OR p_cap_e IS NULL OR p_cap_d IS NULL OR p_cap_e < 0 OR p_cap_d < 0 THEN
    RAISE EXCEPTION 'invalid execution authorisation';
  END IF;
  SELECT * INTO STRICT dom FROM privacy_domain WHERE id='population-v1' FOR UPDATE;
  SELECT * INTO STRICT w FROM workload WHERE id=job;
  IF w.state <> 'reserved' THEN
    RAISE EXCEPTION 'authorisation binding requires reserved state';
  END IF;
  IF w.auth_id IS NOT NULL THEN
    RAISE EXCEPTION 'execution authorisation already bound';
  END IF;
  IF dom.frozen THEN
    RAISE EXCEPTION 'domain frozen';
  END IF;
  IF EXISTS (SELECT 1 FROM workload w2 WHERE w2.auth_id = p_auth_id) THEN
    RAISE EXCEPTION 'authorisation id already consumed';
  END IF;
  -- Atomic claim validation against the authoritative reservation.
  IF w.config_digest <> p_config OR w.policy <> p_policy THEN
    RAISE EXCEPTION 'authorisation does not match the reservation';
  END IF;
  IF w.e > p_cap_e OR w.d > p_cap_d THEN
    RAISE EXCEPTION 'authorisation does not cover the reservation';
  END IF;
  UPDATE workload SET auth_id=p_auth_id, token_digest=p_token_digest, state='running'
   WHERE id=job;
  INSERT INTO accounting_event(job_id,event,evidence_digest) VALUES(job,'started',p_token_digest);
  RETURN 'running';
END $$;

REVOKE ALL ON FUNCTION bind_execution(text,text,text,text,text,numeric,numeric) FROM PUBLIC;
ALTER FUNCTION bind_execution(text,text,text,text,text,numeric,numeric) OWNER TO aorva_owner;
ALTER FUNCTION bind_execution(text,text,text,text,text,numeric,numeric) SECURITY DEFINER;
ALTER FUNCTION bind_execution(text,text,text,text,text,numeric,numeric) SET search_path = pg_catalog, public;
GRANT EXECUTE ON FUNCTION bind_execution(text,text,text,text,text,numeric,numeric) TO aorva_app;
