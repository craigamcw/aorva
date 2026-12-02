-- Execution authorisation: a unique, atomically bound start authorisation.
-- Distinct invariants: binding is consumed ONCE (execution replay is
-- impossible through the state machine); settlement remains one-way (a
-- committed job can never reconcile again, with or without a new token).
ALTER TABLE workload
  ADD COLUMN IF NOT EXISTS auth_id text,
  ADD COLUMN IF NOT EXISTS token_digest text
    CHECK (token_digest IS NULL OR token_digest ~ '^[0-9a-f]{64}$');
CREATE UNIQUE INDEX IF NOT EXISTS workload_auth_id_global_unique
  ON workload(auth_id) WHERE auth_id IS NOT NULL;

CREATE OR REPLACE FUNCTION bind_execution(job text, p_auth_id text, p_token_digest text)
RETURNS text LANGUAGE plpgsql AS $$
DECLARE dom privacy_domain%ROWTYPE; w workload%ROWTYPE;
BEGIN
  IF p_auth_id IS NULL OR length(p_auth_id)=0 OR p_token_digest IS NULL
     OR p_token_digest !~ '^[0-9a-f]{64}$' THEN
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
  UPDATE workload SET auth_id=p_auth_id, token_digest=p_token_digest, state='running'
   WHERE id=job;
  INSERT INTO accounting_event(job_id,event,evidence_digest) VALUES(job,'started',p_token_digest);
  RETURN 'running';
END $$;

-- Reconciliation must settle the SPECIFIC bound authorisation: the caller
-- supplies the auth id and the signed token payload digest it authenticated.
DROP FUNCTION IF EXISTS transition_job(text,text,numeric,numeric,text,text);
CREATE OR REPLACE FUNCTION transition_job(
  job text, action text, reported_e numeric DEFAULT NULL, reported_d numeric DEFAULT NULL,
  artifact text DEFAULT NULL, evidence_digest text DEFAULT NULL,
  p_auth_id text DEFAULT NULL, p_token_digest text DEFAULT NULL)
RETURNS text LANGUAGE plpgsql AS $$
DECLARE dom privacy_domain%ROWTYPE; w workload%ROWTYPE; next_state text;
BEGIN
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
 INSERT INTO accounting_event(job_id,event,evidence_digest) VALUES(job,next_state,evidence_digest); RETURN next_state;
END $$;
