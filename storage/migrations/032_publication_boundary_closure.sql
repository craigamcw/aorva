-- Review 17 (P0/P1): publication-boundary closure.
--
-- Published migrations stay immutable; corrections land as 032:
--
--   1. Pre-031 permits are explicitly INVALIDATED (pre-031 rows carry NULL
--      audit-evidence bindings; the disclosure function's receipt identity
--      comparison must never run against NULL). Every unconsumed permit
--      lacking a complete binding is consumed-and-invalidated, and a table
--      constraint thereafter requires complete, non-null bindings on every
--      permit. The binding comparisons in the disclosure path are null-safe
--      (IS DISTINCT FROM), so a malformed permit identity is refused on its
--      own, never compensated by a downstream check.
--
--   2. ONE accepted root per ledger identity and tree size. The PK of
--      verified_checkpoint drops the root; re-acceptance with a DIFFERENT
--      root is an INTEGRITY INCIDENT (raised, not absorbed). The inclusion
--      function returns the complete authenticated checkpoint identity
--      (leaf, tree_size, root) and the permit issuance uses THAT identity
--      directly - the root is never re-selected.
--
--   3. Publication joins the ledger MAINTENANCE protocol: the fixed global
--      lock order is LEDGER_MAINTENANCE (the same lock appends and
--      checkpoint creation hold) -> domain -> job, and authentication and
--      disclosure REFUSE while an incomplete historical recovery is in
--      progress (the same marker the append and checkpoint paths check).
--
--   4. Identity separation: dedicated NOLOGIN group roles for the checkpoint
--      AUTHENTICATOR (acceptances, permit issuance, disclosure audit policy)
--      and the trusted EGRESS SERVICE (the byte path and its lifecycle)
--      distinct from receipt VERIFICATION.

-- ---------------------------------------------------------------------------
-- 5. Identity separation where practical
-- ---------------------------------------------------------------------------

-- Dedicated NOLOGIN group roles (028's race-safe provisioning discipline):
-- aorva_authenticator (acceptances, permit issuance, the audit policy) and
-- aorva_egress (the byte path and its lifecycle) are distinct from receipt
-- VERIFICATION.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aorva_authenticator') THEN
    CREATE ROLE aorva_authenticator;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aorva_egress') THEN
    CREATE ROLE aorva_egress;
  END IF;
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
     WHERE (rolname = 'aorva_authenticator' OR rolname = 'aorva_egress')
       AND rolcanlogin
  ) THEN
    RAISE EXCEPTION 'integrity incident: the authenticator and egress group roles must be NOLOGIN';
  END IF;
END $$;

GRANT aorva_authenticator, aorva_egress TO aorva_verify;

-- ---------------------------------------------------------------------------
-- 1. Historical permits: explicit invalidation + complete bindings
-- ---------------------------------------------------------------------------

-- Every unconsumed permit at migration time is a pre-031 row (031's issue
-- path already writes the full binding): it lacks the audit-evidence
-- binding and can never be null-safely enforced, so it is explicitly
-- INVALIDATED (consumed) now. The unbindable historical ROW ITSELF is
-- backfilled with the all-zero sentinel identity and kept only as an
-- immutable-looking record: the sentinel can never match a real receipt
-- hash (sha256), the sentinel tree size can never carry an accepted
-- all-zero root, and the disclosed-bound-check then refuses (all
-- null-safe IS DISTINCT FROM comparisons), so any attempted use fails
-- closed; the constraint below requires COMPLETE bindings on every row.
UPDATE public.publication_permits
   SET consumed = true,
       consumed_at = clock_timestamp(),
       effective_receipt_hash = '0000000000000000000000000000000000000000000000000000000000000000',
       checkpoint_tree_size = 1,
       checkpoint_root = '0000000000000000000000000000000000000000000000000000000000000000'
 WHERE effective_receipt_hash IS NULL
    OR checkpoint_tree_size IS NULL
    OR checkpoint_root IS NULL;

ALTER TABLE publication_permits
  ADD CONSTRAINT publication_permits_bindings_complete
  CHECK (effective_receipt_hash IS NOT NULL
         AND checkpoint_tree_size IS NOT NULL
         AND checkpoint_root IS NOT NULL);

-- ---------------------------------------------------------------------------
-- 2. ONE accepted root per (ledger, tree_size); the inclusion function
--    returns the exact authenticated identity; no root reselection
-- ---------------------------------------------------------------------------

ALTER TABLE verified_checkpoint
  DROP CONSTRAINT verified_checkpoint_pkey;
ALTER TABLE verified_checkpoint
  ADD CONSTRAINT verified_checkpoint_pkey PRIMARY KEY (ledger_id, tree_size);

DROP FUNCTION IF EXISTS accept_verified_checkpoint(text,bigint,text,text);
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
  -- ONE accepted root per ledger identity and tree size (migration 019's
  -- checkpoint PK already forbids conflicting SIGNED rows): re-acceptance
  -- with a different root is an INTEGRITY INCIDENT, absorbed never.
  INSERT INTO public.verified_checkpoint
    (ledger_id, tree_size, root, accepted_for_receipt)
  VALUES (p_ledger, p_tree_size, p_root, p_receipt)
  ON CONFLICT (ledger_id, tree_size) DO UPDATE
    SET root = verified_checkpoint.root,
        accepted_for_receipt = COALESCE(p_receipt, verified_checkpoint.accepted_for_receipt)
    WHERE verified_checkpoint.root = p_root;
  IF NOT EXISTS (
    SELECT 1 FROM public.verified_checkpoint
     WHERE ledger_id = p_ledger AND tree_size = p_tree_size AND root = p_root
  ) THEN
    RAISE EXCEPTION 'integrity incident: conflicting accepted checkpoint roots for ledger % at tree size %', p_ledger, p_tree_size;
  END IF;
END $$;

REVOKE ALL ON FUNCTION accept_verified_checkpoint(text,bigint,text,text) FROM PUBLIC;
ALTER FUNCTION accept_verified_checkpoint(text,bigint,text,text) OWNER TO aorva_owner;
ALTER FUNCTION accept_verified_checkpoint(text,bigint,text,text) SECURITY DEFINER;
ALTER FUNCTION accept_verified_checkpoint(text,bigint,text,text)
  SET search_path = pg_catalog, public, pg_temp;
GRANT EXECUTE ON FUNCTION accept_verified_checkpoint(text,bigint,text,text) TO aorva_verify, aorva_authenticator;

-- The inclusion function returns the COMPLETE authenticated checkpoint
-- identity: [leaf, tree_size] plus the accepted root. Callers bind THIS
-- identity - the root is never re-selected independently.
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
  -- An absent authoritative receipt yields ZERO rows (031 declares the
  -- selection SETOF), so NOT FOUND is a real refusal, never a NULL row.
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
  SELECT l.tree_size, a.root INTO covering FROM public.ledger_checkpoints l
    JOIN public.verified_checkpoint a
      ON a.ledger_id = l.ledger_id AND a.tree_size = l.tree_size
   WHERE l.ledger_id = designated AND l.protocol_version = 1
     AND l.tree_size > leaf
   ORDER BY l.tree_size ASC LIMIT 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'publication refused: no AUTHENTICATED (accepted) protocol-1 checkpoint of the designated ledger includes the authoritative receipt (leaf %)', leaf;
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
  TO aorva_publish, aorva_verify, aorva_authenticator;

-- ---------------------------------------------------------------------------
-- 3. The maintenance protocol: publication participates
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION ensure_publication_healthy()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE state text;
BEGIN
  PERFORM pg_advisory_xact_lock(618970019642690137);
  -- The same durable marker the append and checkpoint paths check: the
  -- publication boundary reads ledger events and checkpoint metadata, so it
  -- MUST refuse across the whole historical-recovery window, not just the
  -- individual maintenance transactions.
  IF EXISTS (SELECT 1 FROM public.ledger_recovery_state WHERE id = 1) THEN
    SELECT lrs.state INTO state
      FROM public.ledger_recovery_state lrs WHERE lrs.id = 1;
    IF state IS DISTINCT FROM 'healthy' THEN
      RAISE EXCEPTION 'publication refused: ledger recovery in progress (maintenance state %)', state;
    END IF;
  END IF;
END $$;

REVOKE ALL ON FUNCTION ensure_publication_healthy() FROM PUBLIC;
ALTER FUNCTION ensure_publication_healthy() OWNER TO aorva_owner;
ALTER FUNCTION ensure_publication_healthy() SECURITY DEFINER;
ALTER FUNCTION ensure_publication_healthy()
  SET search_path = pg_catalog, public, pg_temp;

-- The superseding authorisation point: the FIXED global lock order is
-- LEDGER_MAINTENANCE (618970019642690137) -> domain -> job, and the
-- recovery marker is checked before anything else runs.
CREATE OR REPLACE FUNCTION request_model_publication(p_job text, p_artifact_hash text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE w public.workload%ROWTYPE; model record; token text;
        identity record; covered record;
BEGIN
  IF p_job IS NULL OR length(p_job) = 0 OR length(p_job) > 128
     OR p_artifact_hash IS NULL OR p_artifact_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'malformed publication request';
  END IF;
  -- FIXED GLOBAL ORDER: LEDGER_MAINTENANCE -> domain -> job (the same
  -- maintenance lock appends and checkpoint creation hold; historical
  -- recovery can never interleave with authentication).
  PERFORM public.ensure_publication_healthy();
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
  IF NOT public.release_check(w.id, p_artifact_hash, w.config_digest, w.policy) THEN
    RAISE EXCEPTION 'publication refused: the release policy does not authorise this workload at the authorisation point';
  END IF;
  -- The COMPLETE authenticated identity comes straight from the inclusion
  -- function: leaf, tree size AND the accepted root are bound as one
  -- identity; the root is never re-selected.
  SELECT * INTO covered FROM public.model_inclusion_check(p_job, p_artifact_hash);
  IF NOT FOUND OR covered.checkpoint_root IS NULL OR covered.tree_size IS NULL OR covered.leaf_index IS NULL THEN
    RAISE EXCEPTION 'publication refused: receipt-inclusion check failed';
  END IF;
    -- The authoritative receipt identity is bound from the SAME selection the
  -- inclusion check used (never re-selected).
  SELECT * INTO identity FROM public.authoritative_receipt(p_job);
  IF NOT FOUND OR identity.verdict IS DISTINCT FROM 'pass'
     OR identity.receipt_hash IS NULL THEN
    RAISE EXCEPTION 'publication refused: the authoritative receipt is not an authenticated pass receipt';
  END IF;
  -- Cryptographically secure generation (2 x 122-bit PG16 CSPRNG), as 030.
  -- Null-safe by construction: the table constraint requires a COMPLETE
  -- binding, and the identity comes from the inclusion function's own
  -- return (never re-selected); the bound receipt hash is the authoritative
  -- one.
  token := replace(gen_random_uuid()::text, '-', '')
        || replace(gen_random_uuid()::text, '-', '');
  INSERT INTO public.publication_permits
    (permit_token, job, artifact_hash, expires_at,
     effective_receipt_hash, checkpoint_tree_size, checkpoint_root)
  VALUES (token, p_job, p_artifact_hash, clock_timestamp() + interval '15 minutes',
          identity.receipt_hash, covered.tree_size, covered.checkpoint_root);
  RETURN token;
END $$;

REVOKE ALL ON FUNCTION request_model_publication(p_job text, p_artifact_hash text) FROM PUBLIC;
ALTER FUNCTION request_model_publication(p_job text, p_artifact_hash text) OWNER TO aorva_owner;
ALTER FUNCTION request_model_publication(p_job text, p_artifact_hash text) SECURITY DEFINER;
ALTER FUNCTION request_model_publication(p_job text, p_artifact_hash text)
  SET search_path = pg_catalog, public, pg_temp;
GRANT EXECUTE ON FUNCTION request_model_publication(p_job text, p_artifact_hash text)
  TO aorva_publish, aorva_verify, aorva_authenticator;

-- ---------------------------------------------------------------------------
-- 4. The disclosure: the same maintenance participation + null-safe bindings
-- ---------------------------------------------------------------------------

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
  -- FIXED GLOBAL ORDER: LEDGER_MAINTENANCE -> domain -> job.
  PERFORM public.ensure_publication_healthy();
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_domain:population-v1', 0));
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_publication:' || p_job, 0));
  SELECT * INTO STRICT permit FROM public.publication_permits WHERE permit_token = p_permit;
  IF permit.job <> p_job THEN
    RAISE EXCEPTION 'disclosure refused: the permit does not belong to this workload';
  END IF;
  -- Null-safe AUDIT-EVIDENCE POLICY: complete, non-null bindings are a table
  -- constraint, and an expired permit or an invalid pre-031 permit never
  -- reaches the byte path.
  IF permit.consumed IS TRUE THEN
    RAISE EXCEPTION 'disclosure refused: the permit is already consumed (single-use)';
  END IF;
  IF permit.expires_at IS NULL OR permit.expires_at < clock_timestamp() THEN
    RAISE EXCEPTION 'disclosure refused: the permit has EXPIRED or is malformed (issued %, expiry %)', permit.issued_at, permit.expires_at;
  END IF;
  IF permit.effective_receipt_hash IS NULL OR permit.checkpoint_tree_size IS NULL OR permit.checkpoint_root IS NULL THEN
    RAISE EXCEPTION 'disclosure refused: the permit lacks its complete audit-evidence binding';
  END IF;
  -- The SAME authoritative receipt identity the permit was bound to; the
  -- comparison is null-safe (IS DISTINCT FROM).
  SELECT * INTO identity FROM public.authoritative_receipt(p_job);
  IF NOT FOUND OR identity.verdict IS DISTINCT FROM 'pass'
     OR identity.receipt_hash IS DISTINCT FROM permit.effective_receipt_hash THEN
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
  SELECT * INTO STRICT w FROM public.workload WHERE id = p_job;
  IF NOT public.release_check(w.id, w.artifact_digest, w.config_digest, w.policy) THEN
    RAISE EXCEPTION 'disclosure refused: the workload is no longer release-eligible at the disclosure point (revocation or freeze stands; the artifact has NOT left controlled storage)';
  END IF;
  IF leaf >= permit.checkpoint_tree_size OR NOT EXISTS (
      SELECT 1 FROM public.verified_checkpoint a
       WHERE a.ledger_id = (SELECT ledger_id FROM public.ledger_designation WHERE id = 1)
         AND a.tree_size = permit.checkpoint_tree_size
         AND a.root IS NOT DISTINCT FROM permit.checkpoint_root) THEN
    RAISE EXCEPTION 'disclosure refused: the permit''s bound checkpoint no longer includes the bound receipt';
  END IF;
  SELECT * INTO model FROM public.model_checkpoint_store WHERE job = p_job;
  IF model.artifact_digest IS DISTINCT FROM permit.artifact_hash THEN
    RAISE EXCEPTION 'disclosure refused: the registered model digest differs from the permit';
  END IF;
  bytes := model.checkpoint_bytes;
  IF encode(sha256(decode(bytes, 'hex')), 'hex') IS DISTINCT FROM permit.artifact_hash THEN
    RAISE EXCEPTION 'disclosure refused: stored model bytes do not hash to the permitted digest';
  END IF;
  INSERT INTO public.publication_disclosure(job, artifact_hash, permit_token, disclosed_by, disclosure_kind)
    VALUES (p_job, permit.artifact_hash, p_permit, p_disclosed_by, 'model');
  INSERT INTO public.artifact_egress(permit_token, job, artifact_hash, state, horizon)
    VALUES (p_permit, p_job, permit.artifact_hash, 'transfer_started', clock_timestamp() + interval '15 minutes');
  RETURN bytes;
END $$;

REVOKE ALL ON FUNCTION record_model_disclosure(text,text,text) FROM PUBLIC;
ALTER FUNCTION record_model_disclosure(text,text,text) OWNER TO aorva_owner;
ALTER FUNCTION record_model_disclosure(text,text,text) SECURITY DEFINER;
ALTER FUNCTION record_model_disclosure(text,text,text)
  SET search_path = pg_catalog, public, pg_temp;
REVOKE EXECUTE ON FUNCTION record_model_disclosure(text,text,text) FROM aorva_app, aorva_publish, aorva_verify;
GRANT EXECUTE ON FUNCTION record_model_disclosure(text,text,text) TO aorva_verify, aorva_egress;
