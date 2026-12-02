-- Receipt semantics: the independently recomputed privacy bound must agree
-- with the authoritative reservation and the reconciled values; receipts
-- have identity (job, evidence digest, verifier); the latest verdict wins
-- and a failure or revocation overrides an earlier pass.
ALTER TABLE accounting_event
  ADD COLUMN IF NOT EXISTS reported_e numeric,
  ADD COLUMN IF NOT EXISTS reported_d numeric;
ALTER TABLE verification_receipt
  ADD COLUMN IF NOT EXISTS state text NOT NULL DEFAULT 'active'
    CHECK (state IN ('active','revoked'));
DELETE FROM verification_receipt WHERE verdict = 'fictitious';
ALTER TABLE verification_receipt
  DROP CONSTRAINT IF EXISTS verification_receipt_verdict_check;
ALTER TABLE verification_receipt
  ADD CONSTRAINT verification_receipt_verdict_check
  CHECK (verdict IN ('pass','fail','revoked'));
CREATE UNIQUE INDEX IF NOT EXISTS verification_receipt_identity
  ON verification_receipt(job_id, evidence_digest, verifier);

-- transition_job persists the reconciled reported bounds atomically with the
-- committed event, so receipts can be compared against them.
DROP FUNCTION IF EXISTS transition_job(text,text,numeric,numeric,text,text,text,text);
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
 INSERT INTO accounting_event(job_id,event,evidence_digest,reported_e,reported_d)
 VALUES(job,next_state,evidence_digest,reported_e,reported_d);
 RETURN next_state;
END $$;
REVOKE ALL ON FUNCTION transition_job(text,text,numeric,numeric,text,text,text,text) FROM PUBLIC;
ALTER FUNCTION transition_job(text,text,numeric,numeric,text,text,text,text) OWNER TO aorva_owner;
GRANT EXECUTE ON FUNCTION transition_job(text,text,numeric,numeric,text,text,text,text) TO aorva_app, aorva_verify;

DROP FUNCTION IF EXISTS record_receipt(text,text,numeric,numeric,text,text,text);
CREATE OR REPLACE FUNCTION record_receipt(
  job text, p_digest text, p_eps numeric, p_delta numeric,
  p_accountant text, p_verifier text, p_verdict text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
  IF p_verdict NOT IN ('pass','fail','revoked') OR p_digest IS NULL
     OR p_digest !~ '^[0-9a-f]{64}$' OR p_accountant IS NULL OR p_verifier IS NULL
     OR length(p_accountant)=0 OR length(p_verifier)=0
     OR p_eps IS NULL OR p_delta IS NULL OR p_eps < 0 OR p_delta < 0 THEN
    RAISE EXCEPTION 'invalid verification receipt';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM workload w WHERE w.id=job) THEN
    RAISE EXCEPTION 'unknown job';
  END IF;
  -- Receipt identity: job + evidence digest + verifier. A later recording by
  -- the same verifier identity updates its verdict (last write wins), which
  -- is how revocation is expressed.
  INSERT INTO verification_receipt(job_id, evidence_digest, epsilon_fixed, delta_fixed, accountant, verifier, verdict)
  VALUES(job, p_digest, p_eps, p_delta, p_accountant, p_verifier, p_verdict)
  ON CONFLICT (job_id, evidence_digest, verifier)
  DO UPDATE SET verdict = EXCLUDED.verdict,
                epsilon_fixed = EXCLUDED.epsilon_fixed,
                delta_fixed = EXCLUDED.delta_fixed,
                verified_at = now();
  RETURN true;
END $$;
REVOKE ALL ON FUNCTION record_receipt(text,text,numeric,numeric,text,text,text) FROM PUBLIC;
ALTER FUNCTION record_receipt(text,text,numeric,numeric,text,text,text) OWNER TO aorva_owner;
GRANT EXECUTE ON FUNCTION record_receipt(text,text,numeric,numeric,text,text,text) TO aorva_verify;

-- Release requires: a pass receipt bound to the reconciled digest, with the
-- receipt's bounds INSIDE the reservation and EQUAL to the reconciled values,
-- and NO later fail/revoked verdict from any verifier identity for that
-- evidence.
DROP FUNCTION IF EXISTS release_check(text,text,text,text);
CREATE OR REPLACE FUNCTION release_check(job text, artifact text, cfg text, policy_version text)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
 SELECT COALESCE((SELECT NOT d.frozen AND w.state='committed' AND w.artifact_digest=artifact
   AND w.config_digest=cfg AND w.policy=policy_version AND d.policy=policy_version
   AND EXISTS (SELECT 1 FROM accounting_event a WHERE a.job_id=w.id AND a.event='committed' AND a.evidence_digest IS NOT NULL)
   AND EXISTS (SELECT 1 FROM verification_receipt r
        JOIN accounting_event a ON a.job_id=w.id AND a.event='committed'
        WHERE r.job_id=w.id AND r.evidence_digest=a.evidence_digest AND r.verdict='pass'
          AND r.epsilon_fixed <= w.e AND r.delta_fixed <= w.d
          AND r.epsilon_fixed = a.reported_e AND r.delta_fixed = a.reported_d)
   AND NOT EXISTS (SELECT 1 FROM verification_receipt r2
        JOIN accounting_event a ON a.job_id=w.id AND a.event='committed'
        WHERE r2.job_id=w.id AND r2.evidence_digest=a.evidence_digest
          AND r2.verdict IN ('fail','revoked')
          AND r2.verified_at >= (SELECT MIN(p.verified_at) FROM verification_receipt p
              WHERE p.job_id=w.id AND p.evidence_digest=r2.evidence_digest AND p.verdict='pass'))
   FROM workload w JOIN privacy_domain d ON d.id=w.domain_id WHERE w.id=job),false)
$$;
REVOKE ALL ON FUNCTION release_check(text,text,text,text) FROM PUBLIC;
ALTER FUNCTION release_check(text,text,text,text) OWNER TO aorva_owner;
GRANT EXECUTE ON FUNCTION release_check(text,text,text,text) TO aorva_app, aorva_verify;
