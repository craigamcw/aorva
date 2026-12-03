-- Review 18 (P0): genuine service-identity separation, persisted/accepted
-- root equality, and race-safe provisioning. Published migrations are
-- immutable; 033 corrects 032's residuals.

-- ---------------------------------------------------------------------------
-- 1. Genuine isolation of the service identities
--
-- 032 created the dedicated roles but left the verification identity in
-- possession of both service capabilities (inherited membership plus
-- redundant direct EXECUTE grants). Capability delegation is not separation
-- of duties: the review identity is stripped to receipt verification alone,
-- the authenticator keeps acceptance + permit-issue + audit-policy reads,
-- and the egress service keeps the protected-byte path and its lifecycle.
-- ---------------------------------------------------------------------------

-- The inherited memberships go, in BOTH directions (the egress/authenticator
-- identities must not hold verification authority either).
REVOKE aorva_authenticator FROM aorva_verify;
REVOKE aorva_egress FROM aorva_verify;

-- Redundant direct EXECUTE grants off the verification identity.
REVOKE EXECUTE ON FUNCTION accept_verified_checkpoint(text,bigint,text,text)
  FROM aorva_verify;
REVOKE EXECUTE ON FUNCTION request_model_publication(p_job text, p_artifact_hash text)
  FROM aorva_verify;
REVOKE EXECUTE ON FUNCTION record_model_disclosure(text,text,text)
  FROM aorva_verify;
REVOKE EXECUTE ON FUNCTION confirm_egress(text,text)
  FROM aorva_verify;
REVOKE EXECUTE ON FUNCTION reconcile_egress()
  FROM aorva_verify;
REVOKE EXECUTE ON FUNCTION ensure_publication_healthy()
  FROM aorva_verify;
REVOKE EXECUTE ON FUNCTION model_inclusion_check(p_job text, p_artifact_hash text)
  FROM aorva_verify;
-- Redundant egress-side and authenticator-side authority off each other too.
REVOKE EXECUTE ON FUNCTION accept_verified_checkpoint(text,bigint,text,text)
  FROM aorva_egress;
REVOKE EXECUTE ON FUNCTION request_model_publication(p_job text, p_artifact_hash text)
  FROM aorva_egress;
REVOKE EXECUTE ON FUNCTION record_model_disclosure(text,text,text)
  FROM aorva_authenticator;
REVOKE EXECUTE ON FUNCTION confirm_egress(text,text)
  FROM aorva_authenticator;
REVOKE EXECUTE ON FUNCTION reconcile_egress()
  FROM aorva_authenticator;

-- The isolated grant matrix (exactly one service authority each):
GRANT EXECUTE ON FUNCTION accept_verified_checkpoint(text,bigint,text,text)
  TO aorva_authenticator;
GRANT EXECUTE ON FUNCTION model_inclusion_check(p_job text, p_artifact_hash text)
  TO aorva_authenticator;
GRANT EXECUTE ON FUNCTION ensure_publication_healthy()
  TO aorva_authenticator, aorva_egress;
GRANT EXECUTE ON FUNCTION request_model_publication(p_job text, p_artifact_hash text)
  TO aorva_authenticator, aorva_publish;
GRANT EXECUTE ON FUNCTION record_model_disclosure(text,text,text)
  TO aorva_egress;
GRANT EXECUTE ON FUNCTION confirm_egress(text,text)
  TO aorva_egress;
GRANT EXECUTE ON FUNCTION reconcile_egress()
  TO aorva_egress;
GRANT SELECT ON artifact_egress TO aorva_egress;
-- The publication boundary reads the durable maintenance marker directly
-- (the Rust authority's ensure_recovery_healthy runs inside its own
-- transaction on the service identity's connection).
GRANT SELECT ON ledger_recovery_state TO aorva_authenticator, aorva_egress;
-- The authenticator reads the authoritative receipt identity through its own
-- function (031) - the release gate consumes the same identity function.
GRANT EXECUTE ON FUNCTION authoritative_receipt(text)
  TO aorva_authenticator, aorva_egress;
-- The authenticator reads the ledger's committed events and the persisted
-- checkpoints for the Merkle + signature verification; read-only.
GRANT SELECT ON ledger_events, ledger_designation, ledger_checkpoints
  TO aorva_authenticator;

-- ---------------------------------------------------------------------------
-- 2. Persisted and accepted checkpoint ROOT equality in the inclusion join
-- ---------------------------------------------------------------------------

-- 032 joined persisted and accepted checkpoints on identity and tree size
-- only; the accepted root was not required to be the persisted one. The
-- root equality is an independent integrity coupling and is restored.
DROP FUNCTION IF EXISTS model_inclusion_check(p_job text, p_artifact_hash text);
CREATE OR REPLACE FUNCTION model_inclusion_check(p_job text, p_artifact_hash text)
RETURNS TABLE(leaf_index bigint, tree_size bigint, checkpoint_root text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE designated text; identity record; leaf bigint; covering record;
BEGIN
  SELECT ledger_id INTO designated FROM public.ledger_designation WHERE id = 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'publication refused: no designated ledger identity configured';
  END IF;
  SELECT * INTO identity FROM public.authoritative_receipt(p_job);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'publication refused: no authoritative receipt is associated with the committed evidence digest';
  END IF;
  IF identity.verdict <> 'pass' OR identity.receipt_hash IS NULL THEN
    RAISE EXCEPTION 'publication refused: the authoritative receipt for the committed evidence is not an authenticated pass receipt';
  END IF;
  SELECT e.leaf_index INTO leaf FROM public.ledger_events e
   WHERE e.ledger_id = designated AND e.receipt_hash = identity.receipt_hash;
  IF leaf IS NULL THEN
    RAISE EXCEPTION 'publication refused: the authoritative receipt has NOT been committed to the designated ledger (no inclusion)';
  END IF;
  -- The ACCEPTED checkpoint identity must be the PERSISTED checkpoint: root
  -- equality is required explicitly (032's uniqueness fixed the ambiguity;
  -- the equality coupling is restored here).
  SELECT l.tree_size, a.root INTO covering FROM public.ledger_checkpoints l
    JOIN public.verified_checkpoint a
      ON a.ledger_id = l.ledger_id AND a.tree_size = l.tree_size
     AND a.root = l.root
   WHERE l.ledger_id = designated AND l.protocol_version = 1
     AND l.tree_size > leaf
   ORDER BY l.tree_size ASC LIMIT 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'publication refused: no AUTHENTICATED (accepted) protocol-1 checkpoint whose persisted root equals its accepted root includes the authoritative receipt (leaf %)', leaf;
  END IF;
  leaf_index := leaf;
  tree_size := covering.tree_size;
  checkpoint_root := covering.root;
  RETURN NEXT;
END $$;

REVOKE ALL ON FUNCTION model_inclusion_check(p_job text, p_artifact_hash text) FROM PUBLIC;
ALTER FUNCTION model_inclusion_check(p_job text, p_artifact_hash text) OWNER TO aorva_owner;
ALTER FUNCTION model_inclusion_check(p_job text, p_artifact_hash text) SECURITY DEFINER;
ALTER FUNCTION model_inclusion_check(p_job text, p_artifact_hash text)
  SET search_path = pg_catalog, public, pg_temp;
GRANT EXECUTE ON FUNCTION model_inclusion_check(p_job text, p_artifact_hash text)
  TO aorva_publish, aorva_authenticator;

-- ---------------------------------------------------------------------------
-- 3. Race-safe role provisioning: the 010/028 pattern becomes the rule
--
-- 032's IF-NOT-EXISTS probe re-introduced the known cluster-level role race
-- (migrations lock only the database; two concurrent installers can both
-- observe a role absent and both attempt CREATE ROLE). The replacement uses
-- the established duplicate/unique-violation handlers.
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION provision_service_roles()
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  BEGIN
    CREATE ROLE aorva_authenticator;
  EXCEPTION WHEN duplicate_object THEN
    NULL; -- a concurrent installer created it first: identical definitions
  END;
  BEGIN
    CREATE ROLE aorva_egress;
  EXCEPTION WHEN duplicate_object THEN
    NULL;
  END;
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
     WHERE (rolname = 'aorva_authenticator' OR rolname = 'aorva_egress')
       AND rolcanlogin
  ) THEN
    RAISE EXCEPTION 'integrity incident: the authenticator and egress group roles must be NOLOGIN';
  END IF;
END $$;
SELECT provision_service_roles();
DROP FUNCTION provision_service_roles;

-- ---------------------------------------------------------------------------
-- 4. The freeze path follows the SAME global order (031's supersession is
--    again superseded: LEDGER_MAINTENANCE -> domain -> job).
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION transition_job(
  job text, action text,
  reported_e numeric DEFAULT NULL::numeric, reported_d numeric DEFAULT NULL::numeric,
  artifact text DEFAULT NULL::text, evidence_digest text DEFAULT NULL::text,
  p_auth_id text DEFAULT NULL::text, p_token_digest text DEFAULT NULL::text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'pg_temp' AS $function$
DECLARE dom public.privacy_domain%ROWTYPE; w public.workload%ROWTYPE; next_state text;
BEGIN
 -- Review 18: the freeze path follows the SAME global order - LEDGER_
 -- MAINTENANCE first, then the domain lock, then the per-job lock.
 PERFORM pg_advisory_xact_lock(618970019642690137);
 SELECT * INTO STRICT dom FROM public.privacy_domain WHERE id='population-v1' FOR UPDATE;
 PERFORM pg_advisory_xact_lock(hashtextextended('aorva_domain:' || dom.id, 0));
 PERFORM pg_advisory_xact_lock(hashtextextended('aorva_publication:' || job, 0));
 IF action='reconcile' AND NOT pg_has_role(session_user, 'aorva_verify', 'member') THEN
   RAISE EXCEPTION 'reconcile is restricted to the trusted verification boundary';
 END IF;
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
END $function$;

REVOKE ALL ON FUNCTION transition_job(text,text,numeric,numeric,text,text,text,text) FROM PUBLIC;
ALTER FUNCTION transition_job(text,text,numeric,numeric,text,text,text,text) OWNER TO aorva_owner;
GRANT EXECUTE ON FUNCTION transition_job(text,text,numeric,numeric,text,text,text,text) TO aorva_app, aorva_verify;
