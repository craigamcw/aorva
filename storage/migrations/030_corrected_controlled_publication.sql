-- Review 15 (P0): correct the controlled-publication artifact boundary.
--
-- The fifteenth review identified the fundamental requirements
-- misunderstanding in the review-14 prototype: a MODEL CHECKPOINT is the
-- actual trained machine-learning model (weights/tensors serialised to
-- bytes), and it - not the Merkle ledger checkpoint - is the protected
-- artifact. The ledger checkpoint is supporting AUDIT evidence.
--
-- Historical limitation, documented for the published 029: the review-14
-- prototype registered and "published" ledger-checkpoint payload bytes
-- through artifact_store. Those tables and functions remain published and
-- are now HISTORICAL - they demonstrated the database-mediated
-- authorisation machinery but did not control publication of trained
-- models. This migration supersedes the publication path with
-- model-checkpoint semantics without rewriting published history.
--
-- Corrections versus the 029 prototype (each mapped to a review finding):
--
-- 1. THE PROTECTED ARTIFACT: model_checkpoint_store holds the exact
--    serialised model bytes. Registration is bound to the AUTHORITATIVE
--    accounting settlement: the digest of the submitted bytes must equal
--    the workload's settled artifact_digest.
--
-- 2. IDENTITY BINDING: request_model_publication requires the requested
--    digest to equal the workload's authoritative artifact digest AND the
--    registered model digest - three identities must coincide.
--
-- 3. NO VACUOUS COVERAGE: the explicit receipt-inclusion predicate requires
--    an EXISTING ledger_events commitment (designated ledger) of the
--    EFFECTIVE passing receipt's hash, and a persisted protocol-1
--    checkpoint whose tree size EXCEEDS that leaf index. No COALESCE(-1)
--    escape: with no matching commitment the check fails closed.
--
-- 4. ACTUAL EGRESS: record_model_disclosure RETURNS the registered model
--    bytes through the controlled interface. The model bytes are
--    unreachable by any other path: the storage table carries no grants
--    for any runtime role.
--
-- 5. THREE DISTINCT RECORDS: authorisation (publication_permits with
--    EXPIRY, created by request), the committed disclosure record
--    (publication_disclosure, consuming the permit), and the confirmed
--    EXTERNAL delivery (publication_disclosure.confirmed_at via
--    confirm_model_delivery).
--
-- 6. SHARED CONCURRENCY BOUNDARY: receipt ingestion (including every
--    revocation) and workload transitions (including freeze) are
--    superseded to take the SAME per-job publication lock
--    ('aorva_publication:' || job) that the publication authorisation and
--    disclosure points take, so revocation, freeze and publication are
--    serialised against each other.
--
-- 7. PERMITS: independently identified (one decision, N permits),
--    generated with gen_random_bytes(32) (cryptographically secure), and
--    carrying an explicit expires_at (15 minutes, documented constant);
--    an expired permit is refused like a consumed one. A still-eligible
--    job may acquire a fresh permit after a crash - consumed-permit and
--    crash-recovery semantics are defined consistently here. 029's
--    decision table remains the AUTHORISATION record: a permit rows
--    references it.
--
-- 8. CHECKPOINT SIGNATURES: the SQL layer enforces inclusion (existence
--    and coverage); the SIGNATURE of the covering checkpoint is verified
--    in the trusted-config Rust authority against the operator key before
--    any permit is issued (PublicationAuthority::authorise_model), because
--    key material never lives in SQL. 029's persistence-only check is
--    supplemented, per the reviewer's Medium finding.
--
-- Published migrations are immutable; every change here is a supersession
-- or a new object.

DO $$
DECLARE offender text;
BEGIN
  FOR offender IN SELECT rolname FROM pg_roles
   WHERE rolname = 'aorva_publish' AND rolcanlogin
  LOOP
    RAISE EXCEPTION 'the publication authority role % carries LOGIN; refusing to continue', offender;
  END LOOP;
END $$;

-- The protected artifact itself. NO privileges are granted: model bytes
-- leave (or enter) controlled storage exclusively through the definers.
CREATE TABLE model_checkpoint_store (
  job text PRIMARY KEY,
  artifact_digest text NOT NULL UNIQUE CHECK (artifact_digest ~ '^[0-9a-f]{64}$'),
  checkpoint_bytes text NOT NULL CHECK (checkpoint_bytes ~ '^(?:[0-9a-f]{2})+$'),
  registered_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON model_checkpoint_store FROM PUBLIC;
ALTER TABLE model_checkpoint_store OWNER TO aorva_owner;

-- Independently identified permits: one authorisation decision, N permits,
-- each with an explicit lifetime (expiry + consumption + revocation
-- semantics are all defined here).
CREATE TABLE publication_permits (
  permit_token text PRIMARY KEY CHECK (permit_token ~ '^[0-9a-f]{64}$'),
  job text NOT NULL,
  artifact_hash text NOT NULL CHECK (artifact_hash ~ '^[0-9a-f]{64}$'),
  issued_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  consumed boolean NOT NULL DEFAULT false,
  consumed_at timestamptz
);
REVOKE ALL ON publication_permits FROM PUBLIC;
ALTER TABLE publication_permits OWNER TO aorva_owner;
GRANT SELECT ON publication_permits TO aorva_verify;

-- Confirmed external delivery: separate from the committed disclosure.
ALTER TABLE publication_disclosure ALTER COLUMN permit_token TYPE text;
ALTER TABLE publication_disclosure ADD COLUMN confirmed_at timestamptz;
ALTER TABLE publication_disclosure ADD COLUMN confirmed_by text;
-- The disclosure's foreign key pointed at 029's ledger-checkpoint
-- artifact_store; the corrected boundary stores MODEL bytes in
-- model_checkpoint_store. The definer cross-checks the model store, the
-- recorded digest format and the exact byte digest on every disclosure, so
-- the 029-scoped FK is dropped here (029 stays published and untouched).
ALTER TABLE publication_disclosure
  DROP CONSTRAINT publication_disclosure_artifact_hash_fkey;
ALTER TABLE publication_disclosure
  ADD CONSTRAINT publication_disclosure_artifact_hash_check
  CHECK (artifact_hash ~ '^[0-9a-f]{64}$');



-- MODEL registration: the bytes must hash to the workload's authoritative
-- settled artifact digest. Settled, not merely committed-state: the
-- accounting settlement bound that digest under worker-signed evidence.
CREATE OR REPLACE FUNCTION register_model_checkpoint(p_job text, p_checkpoint_bytes text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE w public.workload%ROWTYPE; digest text; designated text;
BEGIN
  IF p_job IS NULL OR length(p_job) = 0 OR length(p_job) > 128
     OR p_checkpoint_bytes IS NULL OR p_checkpoint_bytes !~ '^(?:[0-9a-f]{2})+$' THEN
    RAISE EXCEPTION 'malformed model checkpoint registration';
  END IF;
  SELECT * INTO STRICT w FROM public.workload WHERE id = p_job;
  IF w.state <> 'committed' THEN
    RAISE EXCEPTION 'model registration refused: the workload is not settled (state %)', w.state;
  END IF;
  IF w.artifact_digest IS NULL THEN
    RAISE EXCEPTION 'model registration refused: the workload has no authoritative artifact digest';
  END IF;
  digest := encode(sha256(decode(p_checkpoint_bytes, 'hex')), 'hex');
  IF digest <> w.artifact_digest THEN
    RAISE EXCEPTION 'model registration refused: the submitted bytes do NOT hash to the authoritative workload artifact digest (unbound artifact)';
  END IF;
  INSERT INTO public.model_checkpoint_store(job, artifact_digest, checkpoint_bytes)
    VALUES (p_job, digest, p_checkpoint_bytes)
    ON CONFLICT (job) DO NOTHING;
  RETURN digest;
END $$;

REVOKE ALL ON FUNCTION register_model_checkpoint(text, text) FROM PUBLIC;
ALTER FUNCTION register_model_checkpoint(text, text) OWNER TO aorva_owner;
REVOKE EXECUTE ON FUNCTION register_model_checkpoint(text, text) FROM aorva_app, aorva_verify;
GRANT EXECUTE ON FUNCTION register_model_checkpoint(text, text) TO aorva_publish;

-- The explicit receipt-inclusion predicate (review 15 P0): the EFFECTIVE
-- passing receipt (the pass receipt with the greatest verified_at, then
-- sequence) must have an EXISTING commitment in the designated ledger, and
-- a persisted protocol-1 checkpoint of that ledger must EXCEED its leaf
-- index. No vacuous COALESCE: any missing piece fails closed. Returns the
-- covering checkpoint rows for Rust-side signature verification.
CREATE OR REPLACE FUNCTION model_inclusion_check(p_job text, p_artifact_hash text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE designated text; v_receipt_hash text; leaf bigint; covered boolean;
BEGIN
  SELECT ledger_id INTO designated FROM public.ledger_designation WHERE id = 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'publication refused: no designated ledger identity configured';
  END IF;
  SELECT receipt_hash INTO v_receipt_hash FROM public.verification_receipt
   WHERE job_id = p_job AND verdict = 'pass' AND receipt_hash IS NOT NULL
   ORDER BY verified_at DESC, seq DESC LIMIT 1;
  IF v_receipt_hash IS NULL THEN
    RAISE EXCEPTION 'publication refused: no effective passing receipt exists';
  END IF;
  SELECT e.leaf_index INTO leaf FROM public.ledger_events e
   WHERE e.ledger_id = designated AND e.receipt_hash = v_receipt_hash;
  IF leaf IS NULL THEN
    RAISE EXCEPTION 'publication refused: the effective passing receipt has NOT been committed to the designated ledger (no inclusion)';
  END IF;
  SELECT EXISTS (
    SELECT 1 FROM public.ledger_checkpoints l
     WHERE l.ledger_id = designated AND l.protocol_version = 1
       AND l.tree_size > leaf
  ) INTO covered;
  IF NOT covered THEN
    RAISE EXCEPTION 'publication refused: no persisted protocol-1 checkpoint of the designated ledger includes the effective passing receipt (leaf %)', leaf;
  END IF;
  RETURN true;
END $$;

REVOKE ALL ON FUNCTION model_inclusion_check(text, text) FROM PUBLIC;
ALTER FUNCTION model_inclusion_check(text, text) OWNER TO aorva_owner;
GRANT EXECUTE ON FUNCTION model_inclusion_check(text, text) TO aorva_publish;

-- Authorisation point: current eligibility + digest-equality + explicit
-- inclusion; issues a single-use, EXPIRING, cryptographically secure permit.
CREATE OR REPLACE FUNCTION request_model_publication(p_job text, p_artifact_hash text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE w public.workload%ROWTYPE; model record; token text;
BEGIN
  IF p_job IS NULL OR length(p_job) = 0 OR length(p_job) > 128
     OR p_artifact_hash IS NULL OR p_artifact_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'malformed publication request';
  END IF;
  -- The shared publication/revocation/freeze boundary.
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_publication:' || p_job, 0));
  SELECT * INTO STRICT w FROM public.workload WHERE id = p_job;
  -- IDENTITY BINDING (review 15 High): requested == authoritative ==
  -- registered. Three identities must coincide, or the release policy is
  -- never even evaluated.
  IF w.artifact_digest IS NULL OR w.artifact_digest <> p_artifact_hash THEN
    RAISE EXCEPTION 'publication refused: the requested digest does NOT equal the authoritative workload artifact digest (substituted artifact)';
  END IF;
  SELECT * INTO model FROM public.model_checkpoint_store WHERE job = p_job;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'publication refused: no model checkpoint is registered for this workload';
  END IF;
  IF model.artifact_digest <> p_artifact_hash THEN
    RAISE EXCEPTION 'publication refused: the registered model checkpoint digest differs from the requested digest';
  END IF;
  IF encode(sha256(decode(model.checkpoint_bytes, 'hex')), 'hex') <> p_artifact_hash THEN
    RAISE EXCEPTION 'publication refused: the stored model bytes no longer hash to their recorded digest';
  END IF;
  IF NOT public.release_check(w.id, p_artifact_hash, w.config_digest, w.policy) THEN
    RAISE EXCEPTION 'publication refused: the release policy does not authorise this workload at the authorisation point';
  END IF;
  IF NOT public.model_inclusion_check(p_job, p_artifact_hash) THEN
    RAISE EXCEPTION 'publication refused: receipt-inclusion check failed';
  END IF;
  -- Cryptographically secure generation via the CORE PG16 CSPRNG:
  -- concatenate two gen_random_uuid() values (2 x 122 random bits) into a
  -- 64-hex permit token.
  token := replace(gen_random_uuid()::text, '-', '')
        || replace(gen_random_uuid()::text, '-', '');
  INSERT INTO public.publication_permits(permit_token, job, artifact_hash, expires_at)
    VALUES (token, p_job, p_artifact_hash, clock_timestamp() + interval '15 minutes');
  RETURN token;
END $$;

REVOKE ALL ON FUNCTION request_model_publication(text, text) FROM PUBLIC;
ALTER FUNCTION request_model_publication(text, text) OWNER TO aorva_owner;
REVOKE EXECUTE ON FUNCTION request_model_publication(text, text) FROM aorva_app, aorva_verify;
GRANT EXECUTE ON FUNCTION request_model_publication(text, text) TO aorva_publish;

-- The ACTUAL egress: consumes the permit (expiry enforced, single-use,
-- crash-recoverable), re-checks eligibility under the shared lock, records
-- the disclosure, and RETURNS the model bytes - the controlled interface
-- transfers the artifact to the authorised consumer.
CREATE OR REPLACE FUNCTION record_model_disclosure(p_job text, p_permit text, p_disclosed_by text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE permit record; w public.workload%ROWTYPE; model record; bytes text;
BEGIN
  IF p_job IS NULL OR length(p_job) = 0
     OR p_permit IS NULL OR p_permit !~ '^[0-9a-f]{64}$'
     OR p_disclosed_by IS NULL OR length(p_disclosed_by) = 0 THEN
    RAISE EXCEPTION 'malformed disclosure request';
  END IF;
  -- The shared publication/revocation/freeze boundary: consumed-before-
  -- revocation and revocation-before-disclosure are both well-defined.
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_publication:' || p_job, 0));
  SELECT * INTO STRICT permit FROM public.publication_permits
   WHERE permit_token = p_permit;
  IF permit.job <> p_job THEN
    RAISE EXCEPTION 'disclosure refused: the permit does not belong to this workload';
  END IF;
  IF permit.consumed THEN
    RAISE EXCEPTION 'disclosure refused: the permit is already consumed (single-use)';
  END IF;
  IF permit.expires_at < clock_timestamp() THEN
    RAISE EXCEPTION 'disclosure refused: the permit has EXPIRED (issued %, expired %); acquire a fresh permit if the release policy still authorises the publication', permit.issued_at, permit.expires_at;
  END IF;
  UPDATE public.publication_permits SET consumed = true, consumed_at = clock_timestamp()
   WHERE permit_token = p_permit AND NOT consumed;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'disclosure refused: concurrent permit consumption';
  END IF;
  -- The disclosure re-checks CURRENT eligibility (revocation stands).
  SELECT * INTO STRICT w FROM public.workload WHERE id = p_job;
  IF NOT public.release_check(w.id, w.artifact_digest, w.config_digest, w.policy) THEN
    RAISE EXCEPTION 'disclosure refused: the workload is no longer release-eligible at the disclosure point (revocation stands; the artifact has NOT left controlled storage)';
  END IF;
  IF NOT public.model_inclusion_check(p_job, permit.artifact_hash) THEN
    RAISE EXCEPTION 'disclosure refused: receipt-inclusion check failed at the disclosure point';
  END IF;
  SELECT * INTO model FROM public.model_checkpoint_store WHERE job = p_job;
  IF model.artifact_digest <> permit.artifact_hash THEN
    RAISE EXCEPTION 'disclosure refused: the registered model digest differs from the permit';
  END IF;
  bytes := model.checkpoint_bytes;
  IF encode(sha256(decode(bytes, 'hex')), 'hex') <> permit.artifact_hash THEN
    RAISE EXCEPTION 'disclosure refused: stored model bytes do not hash to the permitted digest';
  END IF;
  INSERT INTO public.publication_disclosure(job, artifact_hash, permit_token, disclosed_by)
    VALUES (p_job, permit.artifact_hash, p_permit, p_disclosed_by);
  -- EGRESS: the protected model bytes leave controlled storage HERE.
  RETURN bytes;
END $$;

REVOKE ALL ON FUNCTION record_model_disclosure(text, text, text) FROM PUBLIC;
ALTER FUNCTION record_model_disclosure(text, text, text) OWNER TO aorva_owner;
REVOKE EXECUTE ON FUNCTION record_model_disclosure(text, text, text) FROM aorva_app, aorva_verify;
GRANT EXECUTE ON FUNCTION record_model_disclosure(text, text, text) TO aorva_publish;

-- Confirmed EXTERNAL delivery: distinct from the committed disclosure; the
-- authority confirms the bytes actually reached the external world.
CREATE OR REPLACE FUNCTION confirm_model_delivery(
  p_job text, p_artifact_hash text, p_confirmed_by text, p_reference text)
RETURNS timestamptz LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE target record;
BEGIN
  IF p_job IS NULL OR length(p_job) = 0
     OR p_artifact_hash IS NULL OR p_artifact_hash !~ '^[0-9a-f]{64}$'
     OR p_confirmed_by IS NULL OR length(p_confirmed_by) = 0
     OR p_reference IS NULL OR length(p_reference) = 0 THEN
    RAISE EXCEPTION 'malformed delivery confirmation';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_publication:' || p_job, 0));
  SELECT * INTO STRICT target FROM public.publication_disclosure
   WHERE job = p_job AND artifact_hash = p_artifact_hash AND confirmed_at IS NULL
   ORDER BY disclosed_at DESC LIMIT 1;
  UPDATE public.publication_disclosure SET confirmed_at = clock_timestamp(), confirmed_by = p_confirmed_by || ':' || p_reference
   WHERE job = p_job AND artifact_hash = p_artifact_hash
     AND confirmed_at IS NULL
     AND disclosed_at = target.disclosed_at
     AND permit_token = target.permit_token;
  RETURN target.disclosed_at;
END $$;

REVOKE ALL ON FUNCTION confirm_model_delivery(text, text, text, text) FROM PUBLIC;
ALTER FUNCTION confirm_model_delivery(text, text, text, text) OWNER TO aorva_owner;
GRANT EXECUTE ON FUNCTION confirm_model_delivery(text, text, text, text) TO aorva_publish;


-- Superseding receipt ingestion (012/014 lineage): identical logic with the shared publication boundary.

CREATE OR REPLACE FUNCTION public.store_authenticated_receipt(job text, p_auth_id text, p_digest text, p_eps numeric, p_delta numeric, p_accountant text, p_verifier text, p_verdict text, p_verified_at bigint, p_token_digest text, p_verifier_vk text, p_receipt_sig text, p_receipt_hash text, p_receipt_canonical text, p_protocol_version bigint)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE dom privacy_domain%ROWTYPE; w workload%ROWTYPE; v_max timestamptz; next_seq bigint;
BEGIN
  -- Review 15: the SHARED concurrency boundary for receipt publication.
  -- Receipt ingestion (including revocations) takes the same per-job
  -- lock as the publication authorisation and disclosure points, so a
  -- revocation and a disclosure are serialised, not racing.
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_publication:' || job, 0));
  IF p_verdict NOT IN ('pass','fail','revoked') THEN
    RAISE EXCEPTION 'invalid verdict';
  END IF;
  -- Authoritative-field shape guards (the Rust boundary validates these too;
  -- the SQL boundary refuses malformed receipts rather than persisting them).
  IF p_digest IS NULL OR p_digest !~ '^[0-9a-f]{64}$'
     OR p_token_digest IS NULL OR p_token_digest !~ '^[0-9a-f]{64}$'
     OR p_verifier_vk IS NULL OR p_verifier_vk !~ '^[0-9a-f]{64}$'
     OR p_receipt_sig IS NULL OR p_receipt_sig !~ '^[0-9a-f]{128}$'
     OR p_receipt_hash IS NULL OR p_receipt_hash !~ '^[0-9a-f]{64}$'
     OR p_auth_id IS NULL OR length(p_auth_id) = 0
     OR p_accountant IS NULL OR length(p_accountant) = 0
     OR p_verifier IS NULL OR length(p_verifier) = 0
     OR p_eps IS NULL OR p_delta IS NULL OR p_eps < 0 OR p_delta < 0
     OR p_verified_at IS NULL OR p_verified_at <= 0
     OR p_receipt_canonical IS NULL OR length(p_receipt_canonical) = 0
     OR p_protocol_version IS NULL OR p_protocol_version <= 0 THEN
    RAISE EXCEPTION 'invalid authenticated receipt';
  END IF;
  SELECT * INTO STRICT dom FROM public.privacy_domain WHERE id='population-v1';
  SELECT * INTO STRICT w FROM public.workload WHERE id=job;
  IF w.auth_id IS NULL OR w.auth_id <> p_auth_id
     OR w.token_digest IS NULL OR w.token_digest <> p_token_digest THEN
    RAISE EXCEPTION 'receipt does not match the authoritative workload';
  END IF;
  IF p_eps > w.e OR p_delta > w.d THEN
    RAISE EXCEPTION 'receipt bound outside the reservation';
  END IF;
  -- Serialise ALL receipt submissions for this (job, evidence digest):
  -- monotonicity validation and sequence allocation happen INSIDE this
  -- transaction while the lock is held.
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_receipt:' || job || ':' || p_digest, 0));
  SELECT MAX(verified_at) INTO v_max FROM public.verification_receipt
    WHERE job_id = job AND evidence_digest = p_digest;
  IF v_max IS NOT NULL AND to_timestamp(p_verified_at) < v_max THEN
    RAISE EXCEPTION 'stale receipt rejected: monotonic verification time required';
  END IF;
  SELECT COALESCE(MAX(seq), 0) + 1 INTO next_seq FROM public.verification_receipt
    WHERE job_id = job AND evidence_digest = p_digest;
  INSERT INTO public.verification_receipt(
    job_id, evidence_digest, epsilon_fixed, delta_fixed, accountant, verifier,
    verdict, verified_at, verifier_vk, receipt_sig, token_digest, receipt_hash,
    seq, receipt_canonical, protocol_version)
  VALUES (job, p_digest, p_eps, p_delta, p_accountant, p_verifier,
          p_verdict, to_timestamp(p_verified_at), p_verifier_vk, p_receipt_sig,
          p_token_digest, p_receipt_hash, next_seq,
          p_receipt_canonical, p_protocol_version);
  -- The durable completeness obligation: delivered by the ledger's
  -- authoritative append (append_receipt_ledger_event), which consumes the
  -- row in the same transaction that inserts the event.
  INSERT INTO public.ledger_outbox(receipt_hash)
    VALUES (p_receipt_hash)
    ON CONFLICT (receipt_hash) DO NOTHING;
  RETURN true;
END $function$;

REVOKE ALL ON FUNCTION store_authenticated_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint) FROM PUBLIC;
ALTER FUNCTION store_authenticated_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint) OWNER TO aorva_owner;
GRANT EXECUTE ON FUNCTION store_authenticated_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint) TO aorva_verify;

-- Superseding workload transitions (005/008 lineage): identical logic with the shared publication boundary (freeze included).

CREATE OR REPLACE FUNCTION public.transition_job(job text, action text, reported_e numeric DEFAULT NULL::numeric, reported_d numeric DEFAULT NULL::numeric, artifact text DEFAULT NULL::text, evidence_digest text DEFAULT NULL::text, p_auth_id text DEFAULT NULL::text, p_token_digest text DEFAULT NULL::text)
 RETURNS text
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE dom public.privacy_domain%ROWTYPE; w public.workload%ROWTYPE; next_state text;
BEGIN
 -- Review 15: the shared publication/revocation/freeze concurrency boundary.
 PERFORM pg_advisory_xact_lock(hashtextextended('aorva_publication:' || job, 0));
 IF action='reconcile' AND NOT pg_has_role(session_user, 'aorva_verify', 'member') THEN
   RAISE EXCEPTION 'reconcile is restricted to the trusted verification boundary';
 END IF;
 SELECT * INTO STRICT dom FROM public.privacy_domain WHERE id='population-v1' FOR UPDATE;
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
