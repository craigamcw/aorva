-- Authoritative boundary: no runtime role mutates the authoritative tables
-- directly. All mutation happens through SECURITY DEFINER functions owned by
-- a dedicated non-login role, with every privileged function explicitly
-- revoked from PUBLIC and granted to the roles that need it. A session's
-- membership is evaluated against session_user so the restriction survives
-- the definer context switch.
-- Race-safe ensure: roles are CLUSTER-level, advisory locks are DATABASE-level,
-- so a parallel install in another database can create the role between this
-- transaction's check and its CREATE. The duplicate handler absorbs that.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='aorva_owner') THEN
    BEGIN
      CREATE ROLE aorva_owner NOLOGIN;
    EXCEPTION WHEN unique_violation OR duplicate_object THEN
      NULL;  -- a parallel install created it first
    END;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='aorva_app') THEN
    BEGIN
      CREATE ROLE aorva_app NOLOGIN;
    EXCEPTION WHEN unique_violation OR duplicate_object THEN
      NULL;  -- a parallel install created it first
    END;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='aorva_verify') THEN
    BEGIN
      CREATE ROLE aorva_verify NOLOGIN;
    EXCEPTION WHEN unique_violation OR duplicate_object THEN
      NULL;  -- a parallel install created it first
    END;
  END IF;
END $$;

-- Direct mutation is withdrawn from runtime roles. Read access stays for
-- reporting (the store exposes totals and state through its own API, which
-- deployments map to a reporting or the verification role).
REVOKE INSERT, UPDATE, DELETE ON
  privacy_domain, workload, accounting_event, verification_receipt,
  schema_migrations
FROM aorva_app, aorva_verify;
GRANT SELECT, INSERT, UPDATE ON
  privacy_domain, workload, accounting_event, verification_receipt
TO aorva_owner;

-- Functions execute as PUBLIC by default in PostgreSQL; every privileged
-- function is explicitly revoked and granted. Ownership moves to the
-- dedicated non-login role, the bodies run in SECURITY DEFINER mode with a
-- hardened search path, and callers receive only what their role needs.
REVOKE ALL ON FUNCTION
  reserve_job(text,text,numeric,numeric) FROM PUBLIC;
REVOKE ALL ON FUNCTION
  bind_execution(text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION
  transition_job(text,text,numeric,numeric,text,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION
  release_check(text,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION
  record_receipt(text,text,numeric,numeric,text,text,text) FROM PUBLIC;

ALTER FUNCTION reserve_job(text,text,numeric,numeric) OWNER TO aorva_owner;
ALTER FUNCTION bind_execution(text,text,text) OWNER TO aorva_owner;
ALTER FUNCTION transition_job(text,text,numeric,numeric,text,text,text,text) OWNER TO aorva_owner;
ALTER FUNCTION release_check(text,text,text,text) OWNER TO aorva_owner;
ALTER FUNCTION record_receipt(text,text,numeric,numeric,text,text,text) OWNER TO aorva_owner;
ALTER FUNCTION reserve_job(text,text,numeric,numeric) SECURITY DEFINER;
ALTER FUNCTION bind_execution(text,text,text) SECURITY DEFINER;
ALTER FUNCTION transition_job(text,text,numeric,numeric,text,text,text,text) SECURITY DEFINER;
ALTER FUNCTION release_check(text,text,text,text) SECURITY DEFINER;
ALTER FUNCTION record_receipt(text,text,numeric,numeric,text,text,text) SECURITY DEFINER;
ALTER FUNCTION reserve_job(text,text,numeric,numeric) SET search_path = pg_catalog, public;
ALTER FUNCTION bind_execution(text,text,text) SET search_path = pg_catalog, public;
ALTER FUNCTION transition_job(text,text,numeric,numeric,text,text,text,text) SET search_path = pg_catalog, public;
ALTER FUNCTION release_check(text,text,text,text) SET search_path = pg_catalog, public;
ALTER FUNCTION record_receipt(text,text,numeric,numeric,text,text,text) SET search_path = pg_catalog, public;

GRANT SELECT ON
  privacy_domain, workload, accounting_event, verification_receipt, schema_migrations
TO aorva_app;
-- verification reads through its functions, not the tables
REVOKE ALL ON
  privacy_domain, workload, accounting_event, verification_receipt, schema_migrations
FROM aorva_verify;

-- Runtime surface: application = lifecycle authoring + release decisions;
-- verification = authoritative reconcile + receipts.
GRANT EXECUTE ON FUNCTION reserve_job(text,text,numeric,numeric) TO aorva_app;
GRANT EXECUTE ON FUNCTION bind_execution(text,text,text) TO aorva_app;
GRANT EXECUTE ON FUNCTION release_check(text,text,text,text) TO aorva_app, aorva_verify;
GRANT EXECUTE ON FUNCTION transition_job(text,text,numeric,numeric,text,text,text,text) TO aorva_app, aorva_verify;
GRANT EXECUTE ON FUNCTION record_receipt(text,text,numeric,numeric,text,text,text) TO aorva_verify;

-- The reconcile restriction now keys on the CONNECTED login (session_user),
-- which is stable inside the definer body; deployers grant the verification
-- login membership of aorva_verify. No session without that membership can
-- enter the reconcile branch.
CREATE OR REPLACE FUNCTION transition_job(
  job text, action text, reported_e numeric DEFAULT NULL, reported_d numeric DEFAULT NULL,
  artifact text DEFAULT NULL, evidence_digest text DEFAULT NULL,
  p_auth_id text DEFAULT NULL, p_token_digest text DEFAULT NULL)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE dom privacy_domain%ROWTYPE; w workload%ROWTYPE; next_state text;
BEGIN
 IF action='reconcile' AND NOT pg_has_role(session_user, 'aorva_verify', 'member') THEN
   RAISE EXCEPTION 'reconcile is restricted to the trusted verification boundary';
 END IF;
 SELECT * INTO STRICT dom FROM privacy_domain WHERE id='population-v1' FOR UPDATE;
 SELECT * INTO STRICT w FROM workload WHERE id=job;
 IF action='cancel' AND w.state='reserved' THEN
  next_state:='cancelled'; UPDATE privacy_domain SET held_e=held_e-w.e,held_d=held_d-w.d WHERE id=dom.id;
 ELSIF action='uncertain' AND w.state='running' THEN next_state:='uncertain';
 ELSIF action='charge_uncertain' AND w.state='uncertain' THEN
  next_state:='charged_uncertain'; UPDATE privacy_domain SET held_e=held_e-w.e,held_d=held_d-w.d,spent_e=spent_e+w.e,spent_d=spent_d+w.d WHERE id=dom.id;
 ELSIF action='reconcile' AND w.state='running' THEN
  IF p_auth_id IS NULL OR p_auth_id <> w.auth_id OR p_token_digest IS NULL OR p_token_digest <> w.token_digest
     OR evidence_digest IS NULL OR evidence_digest = '' OR reported_e IS NULL OR reported_d IS NULL
     OR reported_e<0 OR reported_d<0 OR reported_e<>trunc(reported_e) OR reported_d<>trunc(reported_d)
     OR reported_e>w.e OR reported_d>w.d OR artifact IS NULL OR artifact !~ '^[0-9a-f]{64}$' THEN
   next_state:='uncertain'; UPDATE privacy_domain SET frozen=true WHERE id=dom.id;
  ELSE next_state:='committed'; UPDATE privacy_domain SET held_e=held_e-w.e,held_d=held_d-w.d,spent_e=spent_e+w.e,spent_d=spent_d+w.d WHERE id=dom.id; END IF;
 ELSE RAISE EXCEPTION 'transition denied';
 END IF;
 UPDATE workload SET state=next_state,artifact_digest=CASE WHEN next_state='committed' THEN artifact ELSE NULL END WHERE id=job;
 INSERT INTO accounting_event(job_id,event,evidence_digest) VALUES(job,next_state,evidence_digest);
 RETURN next_state;
END $$;
