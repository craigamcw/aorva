-- Independent verification receipts: a receipt is produced OUTSIDE the
-- store by the independent verifier (which recomputes the accountant
-- estimate from the authenticated evidence); release eligibility requires a
-- pass receipt bound to the reconciled evidence digest.
CREATE TABLE IF NOT EXISTS verification_receipt (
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
CREATE INDEX IF NOT EXISTS verification_receipt_job_digest
  ON verification_receipt(job_id, evidence_digest);

CREATE OR REPLACE FUNCTION record_receipt(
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
CREATE OR REPLACE FUNCTION release_check(job text, artifact text, cfg text, policy_version text)
RETURNS boolean LANGUAGE sql AS $$
 SELECT COALESCE((SELECT NOT d.frozen AND w.state='committed' AND w.artifact_digest=artifact
   AND w.config_digest=cfg AND w.policy=policy_version AND d.policy=policy_version
   AND EXISTS (SELECT 1 FROM accounting_event a WHERE a.job_id=w.id AND a.event='committed' AND a.evidence_digest IS NOT NULL)
   AND EXISTS (SELECT 1 FROM verification_receipt r
        JOIN accounting_event a ON a.job_id=w.id AND a.event='committed'
        WHERE r.job_id=w.id AND r.evidence_digest=a.evidence_digest AND r.verdict='pass')
   FROM workload w JOIN privacy_domain d ON d.id=w.domain_id WHERE w.id=job),false)
$$;
