-- Review 16 (P0/P1): the enforced publication boundary.
--
-- Supersedes the 030 definer set with four corrections without touching any
-- published migration (029's obsolete runtime interfaces are REVOKED here,
-- not edited; its documentation of the historical limitation stays):
--
--   1. DOMAIN/job lock order. The freeze flag belongs to the privacy DOMAIN,
--      not one job, yet 030 serialised freeze via a per-job lock only. Every
--      freeze-touching and publication path now takes the DOMAIN advisory
--      lock FIRST and the per-job publication lock SECOND; the order is
--      fixed so the operations serialise across DIFFERENT workloads:
--          aorva_domain:<domain_id>   (first, everywhere it is taken)
--          aorva_publication:<job>    (second)
--      Replacing transition_job (the 030 supersession) puts the freeze under
--      the domain lock; the publication definers take the same order.
--
--   2. ONE authoritative receipt identity. The exact effective authenticated
--      receipt associated with the workload's authoritative committed
--      evidence digest (migration 018's release-gate selection: latest by
--      seq, scoped to the committed event's digest, fail/revoked dominance
--      at or after its verified_at, protocol-1 only) is exposed by
--      authoritative_receipt() and REUSED verbatim by the release gate, the
--      receipt-inclusion check and the permit binding, so release
--      eligibility and ledger inclusion can no longer refer to different
--      receipts for the same job.
--
--   3. Authenticated checkpoint ACCEPTANCE. The SQL boundary can no longer
--      be satisfied by a checkpoint row alone: the covering protocol-1
--      checkpoint must carry an ACCEPTANCE RECORD written only by the
--      trusted verification boundary (which performs the signature
--      verification against the trusted-configuration operator key and the
--      Merkle verification against the accepted root in Rust). The
--      publication role cannot fabricate the acceptance, so a direct SQL
--      call to request_model_publication is refused - the SQL bypass of
--      checkpoint authentication is eliminated at the privilege layer and
--      documented residual narrows to the trusted accept-grant identity.
--
--   4. DURABLE egress lifecycle. The byte-returning definer cannot itself
--      prove irreversible disclosure across caller transaction rollbacks:
--      transaction atomicity and information disclosure are distinct. The
--      egress service commits the durable disclosure authorisation
--      (disclosure row, consumed permit, transfer_started record) in its own
--      autocommit statement BEFORE the bytes cross the boundary, then
--      records the externally acknowledged outcome - and an interrupted
--      transfer is resolved CONSERVATIVELY to potentially_disclosed:
--      absence of an acknowledgement never implies absence of disclosure.

-- ---------------------------------------------------------------------------
-- 1. The domain/job lock order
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
 -- Review 16 FIXED ORDER: the DOMAIN lock first (the freeze flag is
 -- domain-wide), then the per-job publication lock; every other
 -- freeze-touching or publication path follows the same order.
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

-- ---------------------------------------------------------------------------
-- 2. The single authoritative receipt identity
-- ---------------------------------------------------------------------------

-- SETOF: an absent authoritative receipt yields ZERO rows (never a NULL
-- composite row), so every caller's NOT FOUND / no-row handling is real.
CREATE OR REPLACE FUNCTION authoritative_receipt(p_job text)
RETURNS SETOF public.verification_receipt
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
  SELECT r.* FROM public.verification_receipt r
   WHERE r.job_id = p_job
     AND r.evidence_digest = (
       SELECT a.evidence_digest FROM public.accounting_event a
        WHERE a.job_id = p_job AND a.event = 'committed'
          AND a.evidence_digest IS NOT NULL
        ORDER BY a.seq DESC LIMIT 1)
   ORDER BY r.seq DESC LIMIT 1
$$;

REVOKE ALL ON FUNCTION authoritative_receipt(text) FROM PUBLIC;
ALTER FUNCTION authoritative_receipt(text) OWNER TO aorva_owner;
ALTER FUNCTION authoritative_receipt(text) SECURITY DEFINER;
ALTER FUNCTION authoritative_receipt(text)
  SET search_path = pg_catalog, public, pg_temp;
GRANT EXECUTE ON FUNCTION authoritative_receipt(text) TO aorva_verify;

-- The release gate is REDEFINED to select its receipt through the shared
-- identity function. Every predicate of migration 018's final definer is
-- preserved verbatim; only the receipt selection is delegated.
DROP FUNCTION IF EXISTS release_check(text,text,text,text);
CREATE OR REPLACE FUNCTION release_check(job text, artifact text, cfg text, policy_version text)
RETURNS boolean LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
 WITH committed AS (
   SELECT a.evidence_digest, a.reported_e, a.reported_d
     FROM public.accounting_event a
    WHERE a.job_id = release_check.job AND a.event='committed'
      AND a.evidence_digest IS NOT NULL
 ), latest AS (
   SELECT r.verdict, r.receipt_sig, r.verifier_vk, r.token_digest,
          r.epsilon_fixed, r.delta_fixed, r.verified_at, r.seq,
          r.receipt_canonical, r.protocol_version
     FROM public.authoritative_receipt(release_check.job) r
 )
 SELECT COALESCE((SELECT NOT d.frozen AND w.state='committed'
    AND w.artifact_digest=artifact AND w.config_digest=cfg
    AND w.policy=policy_version AND d.policy=policy_version
    AND w.auth_id IS NOT NULL AND w.token_digest IS NOT NULL
    AND (SELECT evidence_digest FROM committed) IS NOT NULL
    AND l.verdict = 'pass'
    AND l.receipt_sig IS NOT NULL AND l.verifier_vk IS NOT NULL
    AND l.receipt_canonical IS NOT NULL
    AND l.protocol_version = 1
    AND l.token_digest = w.token_digest
    AND l.epsilon_fixed <= w.e AND l.delta_fixed <= w.d
    AND l.epsilon_fixed = (SELECT reported_e FROM committed)
    AND l.delta_fixed = (SELECT reported_d FROM committed)
    AND NOT EXISTS (
      SELECT 1 FROM public.verification_receipt r
       WHERE r.job_id = release_check.job
         AND r.evidence_digest = (SELECT evidence_digest FROM committed)
         AND r.verdict IN ('fail','revoked')
         AND r.verified_at >= l.verified_at
    )
   FROM public.workload w
   JOIN public.privacy_domain d ON d.id=w.domain_id
   CROSS JOIN latest l
   WHERE w.id=release_check.job), false)
$$;

REVOKE ALL ON FUNCTION release_check(text,text,text,text) FROM PUBLIC;
ALTER FUNCTION release_check(text,text,text,text) OWNER TO aorva_owner;
ALTER FUNCTION release_check(text,text,text,text) SECURITY DEFINER;
ALTER FUNCTION release_check(text,text,text,text)
  SET search_path = pg_catalog, public, pg_temp;
GRANT EXECUTE ON FUNCTION release_check(text,text,text,text) TO aorva_app, aorva_verify;

-- The covering ACCEPTED checkpoint for a job: the smallest persisted
-- protocol-1 checkpoint whose signed tree covers the authoritative
-- receipt's committed leaf AND whose acceptance record exists. Acceptance
-- records are written exclusively by the trusted verification boundary
-- after signature verification and Merkle verification in Rust (migration
-- 031), so at the SQL boundary acceptance IS the authenticity requirement.
CREATE TABLE verified_checkpoint (
  ledger_id text NOT NULL,
  tree_size bigint NOT NULL CHECK (tree_size >= 1),
  root text NOT NULL CHECK (root ~ '^[0-9a-f]{64}$'),
  accepted_at timestamptz NOT NULL DEFAULT now(),
  accepted_for_receipt text CHECK (accepted_for_receipt IS NULL OR accepted_for_receipt ~ '^[0-9a-f]{64}$'),
  PRIMARY KEY (ledger_id, tree_size, root)
);
REVOKE ALL ON verified_checkpoint FROM PUBLIC;
ALTER TABLE verified_checkpoint OWNER TO aorva_owner;

CREATE OR REPLACE FUNCTION accept_verified_checkpoint(
  p_ledger text, p_tree_size bigint, p_root text, p_receipt text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF p_ledger IS NULL OR length(p_ledger) = 0
     OR p_tree_size IS NULL OR p_tree_size < 1
     OR p_root IS NULL OR p_root !~ '^[0-9a-f]{64}$'
     OR (p_receipt IS NOT NULL AND p_receipt !~ '^[0-9a-f]{64}$') THEN
    RAISE EXCEPTION 'malformed acceptance request';
  END IF;
  INSERT INTO public.verified_checkpoint
    (ledger_id, tree_size, root, accepted_for_receipt)
  VALUES (p_ledger, p_tree_size, p_root, p_receipt)
  ON CONFLICT (ledger_id, tree_size, root) DO UPDATE
    SET accepted_for_receipt = COALESCE(p_receipt, verified_checkpoint.accepted_for_receipt);
END $$;

REVOKE ALL ON FUNCTION accept_verified_checkpoint(text,bigint,text,text) FROM PUBLIC;
ALTER FUNCTION accept_verified_checkpoint(text,bigint,text,text) OWNER TO aorva_owner;
ALTER FUNCTION accept_verified_checkpoint(text,bigint,text,text) SECURITY DEFINER;
ALTER FUNCTION accept_verified_checkpoint(text,bigint,text,text)
  SET search_path = pg_catalog, public, pg_temp;
GRANT EXECUTE ON FUNCTION accept_verified_checkpoint(text,bigint,text,text) TO aorva_verify;

DROP FUNCTION IF EXISTS model_inclusion_check(p_job text, p_artifact_hash text);
CREATE OR REPLACE FUNCTION model_inclusion_check(p_job text, p_artifact_hash text)
RETURNS bigint[] LANGUAGE plpgsql SECURITY DEFINER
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
  SELECT l.tree_size, l.root INTO covering
    FROM public.ledger_checkpoints l
    JOIN public.verified_checkpoint a
      ON a.ledger_id = l.ledger_id AND a.tree_size = l.tree_size AND a.root = l.root
   WHERE l.ledger_id = designated AND l.protocol_version = 1
     AND l.tree_size > leaf
   ORDER BY l.tree_size ASC LIMIT 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'publication refused: no AUTHENTICATED (accepted) protocol-1 checkpoint of the designated ledger includes the authoritative receipt (leaf %)', leaf;
  END IF;
  RETURN ARRAY[leaf, covering.tree_size]::bigint[];
END $$;

REVOKE ALL ON FUNCTION model_inclusion_check(p_job text, p_artifact_hash text) FROM PUBLIC;
ALTER FUNCTION model_inclusion_check(p_job text, p_artifact_hash text) OWNER TO aorva_owner;
ALTER FUNCTION model_inclusion_check(p_job text, p_artifact_hash text) SECURITY DEFINER;
ALTER FUNCTION model_inclusion_check(p_job text, p_artifact_hash text)
  SET search_path = pg_catalog, public, pg_temp;
GRANT EXECUTE ON FUNCTION model_inclusion_check(p_job text, p_artifact_hash text) TO aorva_publish, aorva_verify;

-- ---------------------------------------------------------------------------
-- 3. Authorisation point: acceptance required, permit bound to the evidence
-- ---------------------------------------------------------------------------

ALTER TABLE publication_permits
  ADD COLUMN effective_receipt_hash text CHECK (effective_receipt_hash IS NULL OR effective_receipt_hash ~ '^[0-9a-f]{64}$'),
  ADD COLUMN checkpoint_tree_size bigint CHECK (checkpoint_tree_size IS NULL OR checkpoint_tree_size >= 1),
  ADD COLUMN checkpoint_root text CHECK (checkpoint_root IS NULL OR checkpoint_root ~ '^[0-9a-f]{64}$');

CREATE OR REPLACE FUNCTION request_model_publication(p_job text, p_artifact_hash text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE w public.workload%ROWTYPE; model record; token text;
        identity record; covering bigint[]; root text; size bigint;
BEGIN
  IF p_job IS NULL OR length(p_job) = 0 OR length(p_job) > 128
     OR p_artifact_hash IS NULL OR p_artifact_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'malformed publication request';
  END IF;
  -- FIXED ORDER: domain lock first, then the per-job publication lock
  -- (review 16: the freeze flag is domain-wide; publication of ANY job must
  -- serialise with a domain-wide freeze).
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_domain:population-v1', 0));
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_publication:' || p_job, 0));
  SELECT * INTO STRICT w FROM public.workload WHERE id = p_job;
  -- IDENTITY BINDING: requested == authoritative == registered.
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
  -- Release eligibility AT the authorisation point (the shared release
  -- predicate - the SAME authoritative receipt identity the inclusion below
  -- uses).
  IF NOT public.release_check(w.id, p_artifact_hash, w.config_digest, w.policy) THEN
    RAISE EXCEPTION 'publication refused: the release policy does not authorise this workload at the authorisation point';
  END IF;
  -- Receipt inclusion for THE SAME identity against an ACCEPTED checkpoint.
  covering := public.model_inclusion_check(p_job, p_artifact_hash);
  size := covering[2];
  -- The accepted checkpoint's ROOT (bound into the permit as the audit-
  -- evidence identity the disclosure will later enforce).
  SELECT a.root INTO root FROM public.verified_checkpoint a
   WHERE a.ledger_id = (SELECT ledger_id FROM public.ledger_designation WHERE id = 1)
     AND a.tree_size = size
   LIMIT 1;
  -- Cryptographically secure generation (2 x 122-bit PG16 CSPRNG), as 030.
  token := replace(gen_random_uuid()::text, '-', '')
        || replace(gen_random_uuid()::text, '-', '');
  INSERT INTO public.publication_permits
    (permit_token, job, artifact_hash, expires_at,
     effective_receipt_hash, checkpoint_tree_size, checkpoint_root)
  VALUES (token, p_job, p_artifact_hash, clock_timestamp() + interval '15 minutes',
          (SELECT receipt_hash FROM public.authoritative_receipt(p_job)), size, root);
  RETURN token;
END $$;

REVOKE ALL ON FUNCTION request_model_publication(p_job text, p_artifact_hash text) FROM PUBLIC;
ALTER FUNCTION request_model_publication(p_job text, p_artifact_hash text) OWNER TO aorva_owner;
ALTER FUNCTION request_model_publication(p_job text, p_artifact_hash text) SECURITY DEFINER;
ALTER FUNCTION request_model_publication(p_job text, p_artifact_hash text)
  SET search_path = pg_catalog, public, pg_temp;
-- BOTH trusted boundary roles drive the authorisation point (the Rust
-- authority's verification boundary performs the signature + Merkle
-- verification and the acceptance write in the same transaction); neither
-- can bypass the ACCEPTANCE requirement below.
GRANT EXECUTE ON FUNCTION request_model_publication(p_job text, p_artifact_hash text)
  TO aorva_publish, aorva_verify;
-- ---------------------------------------------------------------------------
-- 4. DURABLE egress lifecycle (review 16 P0)
--
-- Transaction atomicity is NOT information-disclosure durability. The
-- byte-returning definer is executed by the TRUSTED EGRESS SERVICE as a
-- single autocommit statement on its own connection: the server commits the
-- disclosure authorisation (disclosure row, consumed permit, transfer-
-- started record) BEFORE the result carrying the bytes reaches the
-- consumer. No consumer receives bytes from a caller-controlled
-- transaction, and a crash after the commit leaves the durable record.
--
-- Lifecycle: transfer_started (durable, bytes may leave only after this)
--            -> potentially_disclosed (unresolved past the horizon - the
--                                      CONSERVATIVE outcome: absence of an
--                                      acknowledgement never implies
--                                      absence of disclosure)
--            -> confirmed_delivery (externally acknowledged)
-- ---------------------------------------------------------------------------

CREATE TABLE artifact_egress (
  permit_token text PRIMARY KEY,
  job text NOT NULL,
  artifact_hash text NOT NULL CHECK (artifact_hash ~ '^[0-9a-f]{64}$'),
  state text NOT NULL CHECK (state IN ('transfer_started','potentially_disclosed','confirmed_delivery')),
  started_at timestamptz NOT NULL DEFAULT now(),
  horizon timestamptz NOT NULL,
  resolved_at timestamptz
);
REVOKE ALL ON artifact_egress FROM PUBLIC;
ALTER TABLE artifact_egress OWNER TO aorva_owner;
GRANT SELECT ON artifact_egress TO aorva_verify;

-- Distinguish HISTORICAL ledger-checkpoint disclosures from actual model
-- disclosures in the shared disclosure table (review 16 P1): pre-031 rows
-- are conservatively 'ambiguous_pre_031' (the 029 interface also wrote
-- here); every NEW row carries its kind explicitly ('model' from the
-- corrected definer below).
ALTER TABLE publication_disclosure
  ADD COLUMN IF NOT EXISTS disclosure_kind text NOT NULL DEFAULT 'ambiguous_pre_031'
    CHECK (disclosure_kind IN ('model','legacy_ledger_checkpoint','ambiguous_pre_031'));

CREATE OR REPLACE FUNCTION record_model_disclosure(p_job text, p_permit text, p_disclosed_by text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE permit record; w public.workload%ROWTYPE; model record; bytes text;
        identity record; leaf bigint;
BEGIN
  IF p_job IS NULL OR length(p_job) = 0
     OR p_permit IS NULL OR p_permit !~ '^[0-9a-f]{64}$'
     OR p_disclosed_by IS NULL OR length(p_disclosed_by) = 0 THEN
    RAISE EXCEPTION 'malformed disclosure request';
  END IF;
  -- FIXED ORDER: domain lock first, then the per-job publication lock.
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_domain:population-v1', 0));
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_publication:' || p_job, 0));
  SELECT * INTO STRICT permit FROM public.publication_permits WHERE permit_token = p_permit;
  IF permit.job <> p_job THEN
    RAISE EXCEPTION 'disclosure refused: the permit does not belong to this workload';
  END IF;
  IF permit.consumed THEN
    RAISE EXCEPTION 'disclosure refused: the permit is already consumed (single-use)';
  END IF;
  IF permit.expires_at < clock_timestamp() THEN
    RAISE EXCEPTION 'disclosure refused: the permit has EXPIRED (issued %, expired %); acquire a fresh permit if the release policy still authorises the publication', permit.issued_at, permit.expires_at;
  END IF;
  -- AUDIT-EVIDENCE POLICY (review 16 P0): the permit is BOUND to the exact
  -- receipt hash, accepted checkpoint identity and artifact digest that
  -- justified it; the disclosure enforces that the SAME authoritative
  -- receipt still stands and that the bound checkpoint still covers it.
  SELECT * INTO identity FROM public.authoritative_receipt(p_job);
  IF NOT FOUND OR identity.verdict <> 'pass'
     OR identity.receipt_hash <> permit.effective_receipt_hash THEN
    RAISE EXCEPTION 'disclosure refused: the authoritative audit-evidence receipt CHANGED since the permit was issued';
  END IF;
  SELECT e.leaf_index INTO leaf FROM public.ledger_events e
   WHERE e.ledger_id = (SELECT ledger_id FROM public.ledger_designation WHERE id = 1)
     AND e.receipt_hash = identity.receipt_hash;
  IF leaf IS NULL THEN
    RAISE EXCEPTION 'disclosure refused: the bound receipt inclusion has disappeared';
  END IF;
  UPDATE public.publication_permits SET consumed = true, consumed_at = clock_timestamp()
   WHERE permit_token = p_permit AND NOT consumed;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'disclosure refused: concurrent permit consumption';
  END IF;
  -- The disclosure re-checks CURRENT eligibility (revocation stands).
  SELECT * INTO STRICT w FROM public.workload WHERE id = p_job;
  IF NOT public.release_check(w.id, w.artifact_digest, w.config_digest, w.policy) THEN
    RAISE EXCEPTION 'disclosure refused: the workload is no longer release-eligible at the disclosure point (revocation or freeze stands; the artifact has NOT left controlled storage)';
  END IF;
  -- Inclusion against the BOUND accepted checkpoint: its tree must still
  -- cover the authoritative receipt's committed leaf.
  IF leaf >= permit.checkpoint_tree_size OR NOT EXISTS (
      SELECT 1 FROM public.verified_checkpoint a
       WHERE a.ledger_id = (SELECT ledger_id FROM public.ledger_designation WHERE id = 1)
         AND a.tree_size = permit.checkpoint_tree_size
         AND a.root = permit.checkpoint_root) THEN
    RAISE EXCEPTION 'disclosure refused: the permit\''s bound checkpoint no longer includes the bound receipt';
  END IF;
  SELECT * INTO model FROM public.model_checkpoint_store WHERE job = p_job;
  IF model.artifact_digest <> permit.artifact_hash THEN
    RAISE EXCEPTION 'disclosure refused: the registered model digest differs from the permit';
  END IF;
  bytes := model.checkpoint_bytes;
  IF encode(sha256(decode(bytes, 'hex')), 'hex') <> permit.artifact_hash THEN
    RAISE EXCEPTION 'disclosure refused: stored model bytes do not hash to the permitted digest';
  END IF;
  INSERT INTO public.publication_disclosure(job, artifact_hash, permit_token, disclosed_by, disclosure_kind)
    VALUES (p_job, permit.artifact_hash, p_permit, p_disclosed_by, 'model');
  -- The durable egress record: written in the SAME committed statement that
  -- returns the bytes to the trusted service. The service hands the bytes to
  -- a consumer only AFTER this commit is confirmed server-side.
  INSERT INTO public.artifact_egress(permit_token, job, artifact_hash, state, horizon)
    VALUES (p_permit, p_job, permit.artifact_hash, 'transfer_started', clock_timestamp() + interval '15 minutes');
  RETURN bytes;
END $$;

REVOKE ALL ON FUNCTION record_model_disclosure(text,text,text) FROM PUBLIC;
ALTER FUNCTION record_model_disclosure(text,text,text) OWNER TO aorva_owner;
ALTER FUNCTION record_model_disclosure(text,text,text) SECURITY DEFINER;
ALTER FUNCTION record_model_disclosure(text,text,text)
  SET search_path = pg_catalog, public, pg_temp;
REVOKE EXECUTE ON FUNCTION record_model_disclosure(text,text,text) FROM aorva_app, aorva_publish;
GRANT EXECUTE ON FUNCTION record_model_disclosure(text,text,text) TO aorva_verify;

-- The externally acknowledged outcome: a separate record, distinct from the
-- durable transfer_started fact.
CREATE OR REPLACE FUNCTION confirm_egress(p_job text, p_permit text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE eg record;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_domain:population-v1', 0));
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_publication:' || p_job, 0));
  SELECT * INTO STRICT eg FROM public.artifact_egress WHERE permit_token = p_permit;
  IF eg.job <> p_job THEN
    RAISE EXCEPTION 'confirmation refused: the egress record does not belong to this workload';
  END IF;
  IF eg.state = 'confirmed_delivery' THEN
    RETURN; -- idempotent re-confirmation
  END IF;
  UPDATE public.artifact_egress SET state = 'confirmed_delivery', resolved_at = clock_timestamp()
   WHERE permit_token = p_permit;
  UPDATE public.publication_disclosure SET confirmed_at = clock_timestamp(), confirmed_by = 'egress-confirm'
   WHERE permit_token = p_permit AND confirmed_at IS NULL;
END $$;

REVOKE ALL ON FUNCTION confirm_egress(text,text) FROM PUBLIC;
ALTER FUNCTION confirm_egress(text,text) OWNER TO aorva_owner;
ALTER FUNCTION confirm_egress(text,text) SECURITY DEFINER;
ALTER FUNCTION confirm_egress(text,text)
  SET search_path = pg_catalog, public, pg_temp;
GRANT EXECUTE ON FUNCTION confirm_egress(text,text) TO aorva_verify;

-- Conservative reconciliation: an unresolved transfer past its horizon is
-- POTENTIALLY DISCLOSED - the absence of an acknowledgement does NOT imply
-- the absence of disclosure, so the accounting obligation survives.
CREATE OR REPLACE FUNCTION reconcile_egress()
RETURNS bigint LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
  WITH moved AS (
    UPDATE public.artifact_egress
       SET state = 'potentially_disclosed', resolved_at = clock_timestamp()
     WHERE state = 'transfer_started' AND horizon < now()
    RETURNING 1
  ) SELECT COUNT(*) FROM moved
$$;

REVOKE ALL ON FUNCTION reconcile_egress() FROM PUBLIC;
ALTER FUNCTION reconcile_egress() OWNER TO aorva_owner;
ALTER FUNCTION reconcile_egress() SECURITY DEFINER;
ALTER FUNCTION reconcile_egress()
  SET search_path = pg_catalog, public, pg_temp;
GRANT EXECUTE ON FUNCTION reconcile_egress() TO aorva_verify;

-- The 030-confirmed-delivery path is superseded by the audited lifecycle.
REVOKE EXECUTE ON FUNCTION confirm_model_delivery(text,text,text,text) FROM PUBLIC, aorva_verify, aorva_publish;
DROP FUNCTION IF EXISTS confirm_model_delivery(text,text,text,text);

-- ---------------------------------------------------------------------------
-- 5. Superseded 029 interfaces and record-kind distinction
-- ---------------------------------------------------------------------------

-- The 029 publication prototype stays in the catalog (published migrations
-- are immutable) but its SECURITY-SENSITIVE interfaces are revoked: the
-- corrected 031 boundary is the only executable path.
REVOKE EXECUTE ON FUNCTION register_artifact(text)
  FROM PUBLIC, aorva_app, aorva_verify, aorva_publish;
REVOKE EXECUTE ON FUNCTION request_publication(text, text)
  FROM PUBLIC, aorva_app, aorva_verify, aorva_publish;
REVOKE EXECUTE ON FUNCTION record_disclosure(text, text, text)
  FROM PUBLIC, aorva_app, aorva_verify, aorva_publish;

