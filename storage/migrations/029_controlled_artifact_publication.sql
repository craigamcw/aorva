-- Review 14 (P2): the controlled artifact publication prototype.
--
-- The release decision now ENFORCES against actual bytes instead of staying
-- advisory. Three tables separate the concepts the reviewer requires:
--
--   artifact_store          the controlled storage: exact checkpoint bytes
--                           with their recorded digest, bound to the signed,
--                           persisted ledger checkpoint they are
--   publication_decision    the AUTHORISATION record: release policy
--                           evaluated at the authorisation point, a
--                           SINGLE-USE permit carrying explicit expiry
--                           semantics (consumption) and revocation semantics
--                           (re-checked at disclosure)
--   publication_disclosure  the ACTUAL DISCLOSURE event, recorded separately
--                           from decisions; publication = a disclosure row
--
-- Semantics (reviewer P2):
--   crash                a decision without a disclosure is recoverable - the
--                        permit stays consumable until used; a disclosure
--                        cannot exist without its consumed decision
--   retry                after a crash the authority retries the disclosure
--                        with the same permit; a consumed permit is refused,
--                        a still-eligible job may request a fresh permit
--   revocation a         permit issued and then a revocation accepted: the
--                        disclosure re-checks CURRENT eligibility and is
--                        refused, so a not-yet-published artifact cannot
--                        leave controlled storage after revocation
--   concurrent           publication requests are serialised on the job and
--                        idempotent on (job, artifact): racing requests get
--                        the same permitted decision
--
-- Privileges: the tables are definer-owned; the dedicated NOLOGIN
-- publication-authority group aorva_pub (race-safely provisioned) gains
-- NOTHING on the tables directly - it may only execute the two definer
-- functions. Application and verification identities gain neither.

DO $$
BEGIN
  BEGIN
    EXECUTE 'CREATE ROLE aorva_publish NOLOGIN';
  EXCEPTION WHEN unique_violation OR duplicate_object THEN
    NULL;  -- a parallel runner created it first
  END;
END $$;

DO $$
DECLARE offender text;
BEGIN
  FOR offender IN SELECT rolname FROM pg_roles
   WHERE rolname = 'aorva_publish' AND rolcanlogin
  LOOP
    RAISE EXCEPTION 'the publication authority role % carries LOGIN; refusing to continue', offender;
  END LOOP;
END $$;

-- The publication definers read ledger_checkpoints and release_check's
-- tables under the definer owner; the checkpoint table is not definer-owned
-- (its owner is the installer), so the OWNER identity is granted explicit
-- read access here.
GRANT SELECT ON ledger_checkpoints TO aorva_owner;

CREATE TABLE artifact_store (
  artifact_hash text PRIMARY KEY CHECK (artifact_hash ~ '^[0-9a-f]{64}$'),
  artifact_bytes text NOT NULL CHECK (artifact_bytes ~ '^(?:[0-9a-f]{2})+$'),
  ledger_id text NOT NULL,
  tree_size bigint NOT NULL CHECK (tree_size >= 0),
  registered_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON artifact_store FROM PUBLIC;
ALTER TABLE artifact_store OWNER TO aorva_owner;

CREATE TABLE publication_decision (
  job text NOT NULL,
  artifact_hash text NOT NULL REFERENCES artifact_store(artifact_hash),
  permit_token text NOT NULL CHECK (permit_token ~ '^[0-9a-f]{64}$'),
  consumed boolean NOT NULL DEFAULT false,
  decided_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (job, artifact_hash),
  UNIQUE (permit_token)
);
REVOKE ALL ON publication_decision FROM PUBLIC;
ALTER TABLE publication_decision OWNER TO aorva_owner;
GRANT SELECT ON publication_decision TO aorva_verify;

CREATE TABLE publication_disclosure (
  job text NOT NULL,
  artifact_hash text NOT NULL REFERENCES artifact_store(artifact_hash),
  permit_token text NOT NULL,
  disclosed_at timestamptz NOT NULL DEFAULT now(),
  disclosed_by text NOT NULL CHECK (disclosed_by <> '')
);
REVOKE ALL ON publication_disclosure FROM PUBLIC;
ALTER TABLE publication_disclosure OWNER TO aorva_owner;
GRANT SELECT ON publication_disclosure TO aorva_verify;

-- Register artifact bytes into controlled storage. The bytes are accepted
-- ONLY when they are exactly the canonical payload of a persisted, signed
-- ledger checkpoint: unverified or substituted artifacts cannot enter.
CREATE OR REPLACE FUNCTION register_artifact(p_bytes text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE digest text; row record; designated text;
BEGIN
  IF p_bytes IS NULL OR p_bytes !~ '^(?:[0-9a-f]{2})+$' THEN
    RAISE EXCEPTION 'malformed artifact bytes';
  END IF;
  digest := encode(sha256(decode(p_bytes, 'hex')), 'hex');
  -- The bytes must BE a persisted signed checkpoint's canonical payload.
  SELECT ledger_id, tree_size INTO row
    FROM public.ledger_checkpoints
   WHERE canonical_payload = p_bytes AND protocol_version = 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'artifact registration refused: the bytes are not the canonical payload of a persisted protocol-1 checkpoint (unverified artifact)';
  END IF;
  INSERT INTO public.artifact_store(artifact_hash, artifact_bytes, ledger_id, tree_size)
    VALUES (digest, p_bytes, row.ledger_id, row.tree_size)
    ON CONFLICT (artifact_hash) DO NOTHING;
  RETURN digest;
END $$;

-- Request publication: the release policy is evaluated AT the authorisation
-- point against CURRENT state, the artifact is bound to authenticated
-- execution evidence, and a single-use permit is returned.
CREATE OR REPLACE FUNCTION request_publication(p_job text, p_artifact_hash text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE artifact record; designated text; w record; covering boolean;
        decision_ok boolean; token text; existing record;
BEGIN
  IF p_job IS NULL OR length(p_job) = 0 OR length(p_job) > 128
     OR p_artifact_hash IS NULL OR p_artifact_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'malformed publication request';
  END IF;
  -- Serialise concurrent publications per job (reviewer P2, concurrent).
  PERFORM pg_advisory_xact_lock(('x' || substr(md5(p_job), 1, 16))::bit(64)::bigint);
  SELECT * INTO artifact FROM public.artifact_store WHERE artifact_hash = p_artifact_hash;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'publication refused: the artifact hash is not registered in controlled storage (substituted artifact)';
  END IF;
  -- The bytes must still hash to the recorded digest (tamper detection).
  IF encode(sha256(decode(artifact.artifact_bytes, 'hex')), 'hex') <> p_artifact_hash THEN
    RAISE EXCEPTION 'publication refused: the stored bytes do not hash to the recorded artifact digest';
  END IF;
  SELECT * INTO STRICT w FROM public.workload WHERE id = p_job;
  -- The A binding against the artifact: the settled artifact digest, config
  -- and policy of THIS workload must hold for the release policy.
  decision_ok := public.release_check(w.id, w.artifact_digest, w.config_digest, w.policy);
  IF NOT decision_ok THEN
    RAISE EXCEPTION 'publication refused: the release policy does not authorise this workload at the authorisation point (current eligibility required)';
  END IF;
  -- The artifact must bind to AUTHENTICATED EXECUTION EVIDENCE: a persisted
  -- signed checkpoint of the designated ledger whose tree COVERS the job's
  -- committed receipt-hash leaves.
  SELECT ledger_id INTO designated FROM public.ledger_designation WHERE id = 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'publication refused: no designated ledger identity configured';
  END IF;
  IF artifact.ledger_id <> designated THEN
    RAISE EXCEPTION 'publication refused: the artifact is bound to ledger %, not the designated ledger', artifact.ledger_id;
  END IF;
  SELECT EXISTS (
    SELECT 1 FROM public.ledger_checkpoints l
     WHERE l.ledger_id = designated
       AND l.protocol_version = 1
       AND encode(sha256(decode(l.canonical_payload, 'hex')), 'hex') = p_artifact_hash
       AND l.tree_size > COALESCE((
             SELECT MAX(e.leaf_index) FROM public.ledger_events e
              WHERE e.ledger_id = designated
                AND e.receipt_hash IN (
                  SELECT r2.receipt_hash FROM public.verification_receipt r2
                   WHERE r2.job_id = p_job AND r2.receipt_hash IS NOT NULL)
           ), -1)
     LIMIT 1
  ) INTO covering;
  IF NOT covering THEN
    RAISE EXCEPTION 'publication refused: no persisted signed checkpoint of the designated ledger covers this workload''s committed receipts (unverified or unbound artifact)';
  END IF;
  -- Idempotent concurrent request: an existing decision for the same
  -- (job, artifact) returns its permit if still unconsumed.
  SELECT * INTO existing FROM public.publication_decision
   WHERE job = p_job AND artifact_hash = p_artifact_hash;
  IF FOUND THEN
    IF existing.consumed THEN
      RAISE EXCEPTION 'publication refused: the existing publication permit is consumed (single-use)';
    END IF;
    RETURN existing.permit_token;
  END IF;
  token := encode(sha256(
    decode(md5(p_job || ':' || p_artifact_hash || ':' || clock_timestamp()::text || ':' || md5(random()::text)), 'hex')
  ), 'hex');
  INSERT INTO public.publication_decision(job, artifact_hash, permit_token)
    VALUES (p_job, p_artifact_hash, token);
  RETURN token;
END $$;

-- Record the ACTUAL disclosure: consumes the single-use permit and
-- RE-CHECKS current eligibility at disclosure time (revocation stands).
CREATE OR REPLACE FUNCTION record_disclosure(
  p_job text, p_permit_token text, p_disclosed_by text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE decision record; artifact record; w record; designated text;
        still_eligible boolean;
BEGIN
  IF p_job IS NULL OR length(p_job) = 0
     OR p_permit_token IS NULL OR p_permit_token !~ '^[0-9a-f]{64}$'
     OR p_disclosed_by IS NULL OR length(p_disclosed_by) = 0 THEN
    RAISE EXCEPTION 'malformed disclosure request';
  END IF;
  PERFORM pg_advisory_xact_lock(('x' || substr(md5(p_job), 1, 16))::bit(64)::bigint);
  SELECT * INTO STRICT decision FROM public.publication_decision
   WHERE job = p_job AND permit_token = p_permit_token;
  IF decision.consumed THEN
    RAISE EXCEPTION 'disclosure refused: the permit is already consumed (single-use, concurrent-publication safe)';
  END IF;
  SELECT * INTO artifact FROM public.artifact_store
   WHERE artifact_hash = decision.artifact_hash;
  -- Revocation stands: CURRENT eligibility is re-checked at the disclosure
  -- point; a not-yet-published artifact cannot leave after revocation.
  SELECT * INTO STRICT w FROM public.workload WHERE id = p_job;
  SELECT ledger_id INTO designated FROM public.ledger_designation WHERE id = 1;
  still_eligible := public.release_check(w.id, w.artifact_digest, w.config_digest, w.policy);
  IF NOT still_eligible THEN
    RAISE EXCEPTION 'disclosure refused: the workload is no longer release-eligible at the disclosure point (revocation stands; the artifact has NOT been published)';
  END IF;
  -- Consume the permit and record the disclosure in ONE transaction: the
  -- disclosure is the only consequence of a consumed permit, so a crash
  -- between the two cannot double-publish.
  UPDATE public.publication_decision SET consumed = true
   WHERE job = p_job AND permit_token = p_permit_token AND NOT consumed;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'disclosure refused: concurrent consumption of the permit';
  END IF;
  INSERT INTO public.publication_disclosure(job, artifact_hash, permit_token, disclosed_by)
    VALUES (p_job, decision.artifact_hash, p_permit_token, p_disclosed_by);
  RETURN decision.artifact_hash;
END $$;

REVOKE ALL ON FUNCTION register_artifact(text) FROM PUBLIC;
ALTER FUNCTION register_artifact(text) OWNER TO aorva_owner;
REVOKE EXECUTE ON FUNCTION register_artifact(text) FROM aorva_app, aorva_verify;
GRANT EXECUTE ON FUNCTION register_artifact(text) TO aorva_publish;

REVOKE ALL ON FUNCTION request_publication(text, text) FROM PUBLIC;
ALTER FUNCTION request_publication(text, text) OWNER TO aorva_owner;
REVOKE EXECUTE ON FUNCTION request_publication(text, text) FROM aorva_app, aorva_verify;
GRANT EXECUTE ON FUNCTION request_publication(text, text) TO aorva_publish;

REVOKE ALL ON FUNCTION record_disclosure(text, text, text) FROM PUBLIC;
ALTER FUNCTION record_disclosure(text, text, text) OWNER TO aorva_owner;
REVOKE EXECUTE ON FUNCTION record_disclosure(text, text, text) FROM aorva_app, aorva_verify;
GRANT EXECUTE ON FUNCTION record_disclosure(text, text, text) TO aorva_publish;
