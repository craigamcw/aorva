-- Experimental PostgreSQL reference. Run only on disposable databases.
-- Single population, one immutable policy; trusted operator, no direct worker SQL.
-- READ-ONLY MIRROR: the authoritative install path is storage/migrations
-- (versioned, applied by Store::install_schema). This file mirrors the latest
-- schema state for review; do not execute it directly on an existing install.
CREATE TABLE privacy_domain (
 id text PRIMARY KEY CHECK (id = 'population-v1'), policy text NOT NULL,
 cap_e numeric(20,0) NOT NULL CHECK (cap_e BETWEEN 0 AND 18446744073709551615),
 cap_d numeric(20,0) NOT NULL CHECK (cap_d >= 0 AND cap_d < 1000000000000000000),
 spent_e numeric(20,0) NOT NULL DEFAULT 0 CHECK (spent_e >= 0), spent_d numeric(20,0) NOT NULL DEFAULT 0 CHECK (spent_d >= 0),
 held_e numeric(20,0) NOT NULL DEFAULT 0 CHECK (held_e >= 0), held_d numeric(20,0) NOT NULL DEFAULT 0 CHECK (held_d >= 0),
 frozen boolean NOT NULL DEFAULT false,
 CHECK (spent_e + held_e <= cap_e AND spent_d + held_d <= cap_d)
);
CREATE TABLE workload (
 id text PRIMARY KEY CHECK (length(id)>0), domain_id text NOT NULL REFERENCES privacy_domain(id),
 config_digest text NOT NULL CHECK (config_digest ~ '^[0-9a-f]{64}$'), policy text NOT NULL,
 e numeric(20,0) NOT NULL CHECK (e >= 0), d numeric(20,0) NOT NULL CHECK (d >= 0),
 state text NOT NULL CHECK (state IN ('reserved','running','cancelled','uncertain','committed','charged_uncertain')),
 auth_id text, token_digest text CHECK (token_digest IS NULL OR token_digest ~ '^[0-9a-f]{64}$'),
 artifact_digest text CHECK (artifact_digest ~ '^[0-9a-f]{64}$'),
 CHECK ((state='committed') = (artifact_digest IS NOT NULL))
);
CREATE TABLE accounting_event (seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, job_id text NOT NULL REFERENCES workload(id), event text NOT NULL, evidence_digest text, happened_at timestamptz NOT NULL DEFAULT now());
-- Every writer must lock the single domain row BEFORE reading the workload.
CREATE FUNCTION reserve_job(job text, cfg text, e0 numeric, d0 numeric) RETURNS text LANGUAGE plpgsql AS $$
DECLARE dom privacy_domain%ROWTYPE; w workload%ROWTYPE;
BEGIN
 IF e0 IS NULL OR d0 IS NULL OR e0 < 0 OR d0 < 0 OR e0 <> trunc(e0) OR d0 <> trunc(d0) OR e0 > 18446744073709551615 OR d0 >= 1000000000000000000 THEN RAISE EXCEPTION 'invalid budget'; END IF;
 SELECT * INTO STRICT dom FROM privacy_domain WHERE id='population-v1' FOR UPDATE;
 SELECT * INTO w FROM workload WHERE id=job;
 IF FOUND THEN
  IF w.config_digest IS DISTINCT FROM cfg OR w.e<>e0 OR w.d<>d0 THEN RAISE EXCEPTION 'conflicting retry'; END IF;
  RETURN w.state;
 END IF;
 IF dom.frozen OR dom.spent_e+dom.held_e+e0>dom.cap_e OR dom.spent_d+dom.held_d+d0>dom.cap_d THEN RAISE EXCEPTION 'reservation denied'; END IF;
 INSERT INTO workload VALUES(job,dom.id,cfg,dom.policy,e0,d0,'reserved',NULL);
 UPDATE privacy_domain SET held_e=held_e+e0,held_d=held_d+d0 WHERE id=dom.id;
 INSERT INTO accounting_event(job_id,event) VALUES(job,'reserved'); RETURN 'reserved';
END $$;
CREATE FUNCTION bind_execution(job text, p_auth_id text, p_token_digest text)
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

CREATE FUNCTION transition_job(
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
-- Decision only: actual publication must be mediated by controlled artifact storage.
-- Reconciliation values are trusted operator inputs, not independently validated DP evidence.
CREATE FUNCTION release_check(job text, artifact text, cfg text, policy_version text) RETURNS boolean LANGUAGE sql AS $$
 SELECT COALESCE((SELECT NOT d.frozen AND w.state='committed' AND w.artifact_digest=artifact AND w.config_digest=cfg AND w.policy=policy_version AND d.policy=policy_version AND EXISTS (SELECT 1 FROM accounting_event a WHERE a.job_id=w.id AND a.event='committed' AND a.evidence_digest IS NOT NULL) FROM workload w JOIN privacy_domain d ON d.id=w.domain_id WHERE w.id=job),false)
$$;

-- Migration 004 mirror (verification receipts)
-- Independent verification receipts: a receipt is produced OUTSIDE the
-- store by the independent verifier (which recomputes the accountant
-- estimate from the authenticated evidence); release eligibility requires a
-- pass receipt bound to the reconciled evidence digest.
CREATE TABLE verification_receipt (
  seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  job_id text NOT NULL REFERENCES workload(id),
  evidence_digest text NOT NULL CHECK (evidence_digest ~ '^[0-9a-f]{64}$'),
  epsilon_fixed numeric(20,0) NOT NULL CHECK (epsilon_fixed >= 0),
  delta_fixed numeric(20,0) NOT NULL CHECK (delta_fixed >= 0),
  accountant text NOT NULL,
  verifier text NOT NULL,
  verdict text NOT NULL CHECK (verdict IN ('pass','fail')),
  verified_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX verification_receipt_job_digest
  ON verification_receipt(job_id, evidence_digest);

CREATE FUNCTION record_receipt(
  job text, p_digest text, p_eps numeric, p_delta numeric,
  p_accountant text, p_verifier text, p_verdict text)
RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
  IF p_verdict NOT IN ('pass','fail') OR p_digest IS NULL
     OR p_digest !~ '^[0-9a-f]{64}$' OR p_accountant IS NULL OR p_verifier IS NULL
     OR length(p_accountant)=0 OR length(p_verifier)=0 THEN
    RAISE EXCEPTION 'invalid verification receipt';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM workload w WHERE w.id=job) THEN
    RAISE EXCEPTION 'unknown job';
  END IF;
  INSERT INTO verification_receipt(job_id, evidence_digest, epsilon_fixed, delta_fixed, accountant, verifier, verdict)
  VALUES(job, p_digest, p_eps, p_delta, p_accountant, p_verifier, p_verdict);
  RETURN true;
END $$;

-- Release eligibility now REQUIRES a pass receipt whose evidence digest
-- matches the digest recorded on the committed reconciliation event.
DROP FUNCTION IF EXISTS release_check(text,text,text,text);
CREATE FUNCTION release_check(job text, artifact text, cfg text, policy_version text)
RETURNS boolean LANGUAGE sql AS $$
 SELECT COALESCE((SELECT NOT d.frozen AND w.state='committed' AND w.artifact_digest=artifact
   AND w.config_digest=cfg AND w.policy=policy_version AND d.policy=policy_version
   AND EXISTS (SELECT 1 FROM accounting_event a WHERE a.job_id=w.id AND a.event='committed' AND a.evidence_digest IS NOT NULL)
   AND EXISTS (SELECT 1 FROM verification_receipt r
        JOIN accounting_event a ON a.job_id=w.id AND a.event='committed'
        WHERE r.job_id=w.id AND r.evidence_digest=a.evidence_digest AND r.verdict='pass')
   FROM workload w JOIN privacy_domain d ON d.id=w.domain_id WHERE w.id=job),false)
$$;

-- The store's reconcile implementation reads authoritative state (read-only)
-- from the verification boundary; every MUTATION remains definer-only.
GRANT SELECT ON privacy_domain, workload, accounting_event, verification_receipt
TO aorva_verify;
