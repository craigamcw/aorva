-- Issue #13: version-aware receipt admission and ledger delivery.
-- Execution CHECK 034 and release prohibition 041 are UNCHANGED.
-- No historical receipt, event, checkpoint or migration is rewritten.
-- The original 041 admission decision is shared by both versions;
-- only RR adds committed-frame, exact claim and chronology checks.

CREATE FUNCTION public.admit_receipt_core(
  job text, p_auth_id text, p_digest text, p_eps numeric, p_delta numeric,
  p_accountant text, p_verifier text, p_verdict text, p_verified_at bigint,
  p_token_digest text, p_verifier_vk text, p_receipt_sig text,
  p_receipt_hash text, p_receipt_canonical text, p_protocol_version bigint, p_rr boolean)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  dom privacy_domain%ROWTYPE;
  w workload%ROWTYPE;
  v_max timestamptz;
  v_committed text;
  v_next_seq bigint;
  v_frame_max_seq bigint;
  v_settlement public.rr_v2_settlement_evidence%ROWTYPE;
  v_event public.accounting_event%ROWTYPE;
  v_claim jsonb;
  v_token jsonb;
  rr_profile CONSTANT text := 'a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a';
BEGIN
  -- The SHARED publication lock FIRST (review-15 order; the same key the
  -- publication authorisation and disclosure definers hold), then the
  -- frame lock: both before ANY check, held to COMMIT.
  PERFORM pg_advisory_xact_lock(
    hashtextextended('aorva_publication:' || job, 0));
  PERFORM pg_advisory_xact_lock(
    hashtextextended('aorva_receipt:' || job || ':' || p_digest, 0));

  -- Verdict + retention-eligibility classes.
  IF p_verdict NOT IN ('pass', 'fail', 'revoked') THEN
    RAISE EXCEPTION 'invalid verdict';
  END IF;
  -- Supported protocol version.
  IF p_protocol_version IS DISTINCT FROM (CASE WHEN p_rr THEN 2 ELSE 1 END) THEN
    RAISE EXCEPTION 'unsupported receipt protocol version';
  END IF;
  -- Authoritative-field shape guards (non-negative exposure included).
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
     OR p_receipt_canonical IS NULL OR length(p_receipt_canonical) = 0 THEN
    RAISE EXCEPTION 'invalid authenticated receipt';
  END IF;
  -- Valid timestamps: the acceptance ceiling (clock + the documented
  -- 300 s tolerance; 034's exact reason class).
  IF to_timestamp(p_verified_at) > clock_timestamp() + interval '300 seconds' THEN
    RAISE EXCEPTION 'receipt dated beyond the acceptance ceiling';
  END IF;

  -- The authoritative workload and its bindings.
  SELECT * INTO STRICT dom FROM public.privacy_domain WHERE id = 'population-v1';
  SELECT * INTO STRICT w FROM public.workload WHERE id = job;
  IF NOT p_rr AND w.config_digest = rr_profile THEN
    RAISE EXCEPTION 'RR receipt admission disabled';
  END IF;
  IF p_rr AND w.config_digest IS DISTINCT FROM rr_profile THEN
    RAISE EXCEPTION 'RR receipt requires pinned profile';
  END IF;
  IF w.auth_id IS NULL OR w.auth_id <> p_auth_id
     OR w.token_digest IS NULL OR w.token_digest <> p_token_digest THEN
    RAISE EXCEPTION 'receipt does not match the authoritative workload';
  END IF;
  IF p_eps > w.e OR p_delta > w.d THEN
    RAISE EXCEPTION 'receipt bound outside the reservation';
  END IF;
  -- ACTIVE authoritative frame binding: the committed accounting event.
  SELECT a.evidence_digest INTO v_committed
    FROM public.accounting_event a
   WHERE a.job_id = job AND a.event = 'committed'
     AND a.evidence_digest IS NOT NULL
   ORDER BY a.seq DESC LIMIT 1;
  IF v_committed IS NULL OR v_committed <> p_digest THEN
    RAISE EXCEPTION 'admission refused: not an authoritative frame';
  END IF;

  -- Version-2 claims are bound to the exact immutable 041 settlement.
  -- The Rust verification boundary authenticates Ed25519 and canonical
  -- bytes (and, for a pass, the actual artifact). SQL derives/checks the
  -- persisted hash, frame, pinned values and receipt chronology.
  IF p_rr THEN
    IF w.state IS DISTINCT FROM 'committed' THEN
      RAISE EXCEPTION 'RR receipt requires committed state';
    END IF;
    SELECT * INTO v_settlement FROM public.rr_v2_settlement_evidence WHERE job_id = job;
    IF NOT FOUND OR v_settlement.protocol_version IS DISTINCT FROM 2
       OR v_settlement.evidence_digest IS DISTINCT FROM p_digest
       OR v_settlement.token_digest IS DISTINCT FROM p_token_digest THEN
      RAISE EXCEPTION 'RR receipt does not match versioned settlement';
    END IF;
    SELECT * INTO v_event FROM public.accounting_event WHERE seq = v_settlement.event_seq;
    IF NOT FOUND OR v_event.job_id IS DISTINCT FROM job
       OR v_event.event IS DISTINCT FROM 'committed'
       OR v_event.evidence_digest IS DISTINCT FROM p_digest
       OR v_event.reported_e IS DISTINCT FROM 1098612289::numeric
       OR v_event.reported_d IS DISTINCT FROM 0::numeric THEN
      RAISE EXCEPTION 'RR receipt does not match committed event';
    END IF;
    IF p_eps IS DISTINCT FROM 1098612289::numeric OR p_delta IS DISTINCT FROM 0::numeric
       OR p_accountant IS DISTINCT FROM 'aorva-rr-001'
       OR w.d IS DISTINCT FROM 0::numeric
       OR w.artifact_digest IS NULL OR w.artifact_digest !~ '^[0-9a-f]{64}
  IF EXISTS (SELECT 1 FROM public.verification_receipt
             WHERE job_id = job AND receipt_hash = p_receipt_hash) THEN
    RETURN 'accepted_replay';
  END IF;
  IF EXISTS (SELECT 1 FROM public.verification_adverse_journal
             WHERE job_id = job AND receipt_hash = p_receipt_hash) THEN
    RETURN 'retained_duplicate';
  END IF;

  -- The frame's accepted maximum, under the locks.
  SELECT MAX(verified_at) INTO v_max FROM public.verification_receipt
   WHERE job_id = job AND evidence_digest = p_digest;

  IF v_max IS NOT NULL AND to_timestamp(p_verified_at) < v_max THEN
    -- STALE: a verified ADVERSE receipt is RETAINED here, under the same
    -- locks and in the same transaction (R34-H01: no savepoint, no lock
    -- release). A stale PASS is refused unchanged (034 semantics) - only
    -- adverse verdicts are retention candidates.
    IF p_verdict = 'pass' THEN
      RAISE EXCEPTION 'stale receipt rejected: monotonic verification time required';
    END IF;
    SELECT COALESCE(MAX(seq), 0) INTO v_frame_max_seq
      FROM public.verification_receipt
     WHERE job_id = job AND evidence_digest = p_digest;
    INSERT INTO verification_adverse_journal (
      receipt_hash, job_id, evidence_digest, verifier_vk, verdict,
      receipt_canonical, receipt_sig, verified_at,
      frame_max_seq_at_retention)
    VALUES (
      p_receipt_hash, job, p_digest, p_verifier_vk, p_verdict,
      p_receipt_canonical, p_receipt_sig, to_timestamp(p_verified_at),
      v_frame_max_seq)
    ON CONFLICT (receipt_hash) DO NOTHING;
    RETURN 'retained_new';
  END IF;

  -- ADMISSION: the accepted-receipt obligation, atomically with the
  -- retained-journal alternative above (same locks, same transaction).
  SELECT COALESCE(MAX(seq), 0) + 1 INTO v_next_seq
    FROM public.verification_receipt
   WHERE job_id = job AND evidence_digest = p_digest;
  INSERT INTO public.verification_receipt(
    job_id, evidence_digest, epsilon_fixed, delta_fixed, accountant, verifier,
    verdict, verified_at, verifier_vk, receipt_sig, token_digest, receipt_hash,
    seq, receipt_canonical, protocol_version)
  VALUES (job, p_digest, p_eps, p_delta, p_accountant, p_verifier,
          p_verdict, to_timestamp(p_verified_at), p_verifier_vk, p_receipt_sig,
          p_token_digest, p_receipt_hash, v_next_seq,
          p_receipt_canonical, p_protocol_version);
  -- The durable completeness obligation: delivered by the ledger's
  -- authoritative append (append_receipt_ledger_event), which consumes the
  -- row in the same transaction that inserts the event.
  INSERT INTO public.ledger_outbox(receipt_hash)
    VALUES (p_receipt_hash)
    ON CONFLICT (receipt_hash) DO NOTHING;
  RETURN 'accepted';
END;
$$;

       OR left(p_receipt_canonical, length('AORVA-RR-RECEIPT-v2' || chr(10)))
            IS DISTINCT FROM 'AORVA-RR-RECEIPT-v2' || chr(10)
       OR p_receipt_hash IS DISTINCT FROM encode(sha256(convert_to(p_receipt_canonical,'UTF8')), 'hex') THEN
      RAISE EXCEPTION 'RR receipt claims differ from pinned settlement';
    END IF;
    v_claim := substring(p_receipt_canonical FROM length('AORVA-RR-RECEIPT-v2' || chr(10)) + 1)::jsonb;
    IF v_claim IS DISTINCT FROM jsonb_build_object(
       'artifact_digest', w.artifact_digest, 'auth_id', w.auth_id,
       'config_digest', rr_profile, 'delta_fixed', 0, 'epsilon_fixed', 1098612289,
       'evidence_digest', v_settlement.evidence_digest, 'job', w.id,
       'mechanism', 'aorva-rr-001', 'policy', w.policy, 'token_digest', w.token_digest,
       'verdict', p_verdict, 'verified_at', p_verified_at,
       'verifier_id', p_verifier, 'version', 2) THEN
      RAISE EXCEPTION 'RR receipt claims differ from pinned settlement';
    END IF;
    v_token := convert_from(v_settlement.token_payload,'UTF8')::jsonb;
    IF p_verified_at < floor(extract(epoch FROM v_event.happened_at))
       OR p_verified_at > floor(extract(epoch FROM clock_timestamp()))
       OR p_verified_at < (v_token->>'iat')::numeric
       OR (p_verdict = 'pass' AND p_verified_at >= (v_token->>'exp')::numeric) THEN
      RAISE EXCEPTION 'RR receipt outside authoritative time window';
    END IF;
  END IF;

  -- Replay identity FIRST (structured duplicate outcomes, no insert).
  IF EXISTS (SELECT 1 FROM public.verification_receipt
             WHERE job_id = job AND receipt_hash = p_receipt_hash) THEN
    RETURN 'accepted_replay';
  END IF;
  IF EXISTS (SELECT 1 FROM public.verification_adverse_journal
             WHERE job_id = job AND receipt_hash = p_receipt_hash) THEN
    RETURN 'retained_duplicate';
  END IF;

  -- The frame's accepted maximum, under the locks.
  SELECT MAX(verified_at) INTO v_max FROM public.verification_receipt
   WHERE job_id = job AND evidence_digest = p_digest;

  IF v_max IS NOT NULL AND to_timestamp(p_verified_at) < v_max THEN
    -- STALE: a verified ADVERSE receipt is RETAINED here, under the same
    -- locks and in the same transaction (R34-H01: no savepoint, no lock
    -- release). A stale PASS is refused unchanged (034 semantics) - only
    -- adverse verdicts are retention candidates.
    IF p_verdict = 'pass' THEN
      RAISE EXCEPTION 'stale receipt rejected: monotonic verification time required';
    END IF;
    SELECT COALESCE(MAX(seq), 0) INTO v_frame_max_seq
      FROM public.verification_receipt
     WHERE job_id = job AND evidence_digest = p_digest;
    INSERT INTO verification_adverse_journal (
      receipt_hash, job_id, evidence_digest, verifier_vk, verdict,
      receipt_canonical, receipt_sig, verified_at,
      frame_max_seq_at_retention)
    VALUES (
      p_receipt_hash, job, p_digest, p_verifier_vk, p_verdict,
      p_receipt_canonical, p_receipt_sig, to_timestamp(p_verified_at),
      v_frame_max_seq)
    ON CONFLICT (receipt_hash) DO NOTHING;
    RETURN 'retained_new';
  END IF;

  -- ADMISSION: the accepted-receipt obligation, atomically with the
  -- retained-journal alternative above (same locks, same transaction).
  SELECT COALESCE(MAX(seq), 0) + 1 INTO v_next_seq
    FROM public.verification_receipt
   WHERE job_id = job AND evidence_digest = p_digest;
  INSERT INTO public.verification_receipt(
    job_id, evidence_digest, epsilon_fixed, delta_fixed, accountant, verifier,
    verdict, verified_at, verifier_vk, receipt_sig, token_digest, receipt_hash,
    seq, receipt_canonical, protocol_version)
  VALUES (job, p_digest, p_eps, p_delta, p_accountant, p_verifier,
          p_verdict, to_timestamp(p_verified_at), p_verifier_vk, p_receipt_sig,
          p_token_digest, p_receipt_hash, v_next_seq,
          p_receipt_canonical, p_protocol_version);
  -- The durable completeness obligation: delivered by the ledger's
  -- authoritative append (append_receipt_ledger_event), which consumes the
  -- row in the same transaction that inserts the event.
  INSERT INTO public.ledger_outbox(receipt_hash)
    VALUES (p_receipt_hash)
    ON CONFLICT (receipt_hash) DO NOTHING;
  RETURN 'accepted';
END;
$$;


ALTER FUNCTION public.admit_receipt_core(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint,boolean) OWNER TO aorva_owner;
REVOKE ALL ON FUNCTION public.admit_receipt_core(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint,boolean)
  FROM PUBLIC, aorva_app, aorva_verify, aorva_publish, aorva_authenticator, aorva_egress;

-- Same published entry point and privilege, explicitly confined to v1.
CREATE OR REPLACE FUNCTION public.admit_signed_receipt(
  job text, p_auth_id text, p_digest text, p_eps numeric, p_delta numeric,
  p_accountant text, p_verifier text, p_verdict text, p_verified_at bigint,
  p_token_digest text, p_verifier_vk text, p_receipt_sig text,
  p_receipt_hash text, p_receipt_canonical text, p_protocol_version bigint)
RETURNS text LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
  SELECT public.admit_receipt_core(job, p_auth_id, p_digest, p_eps, p_delta,
    p_accountant, p_verifier, p_verdict, p_verified_at, p_token_digest, p_verifier_vk,
    p_receipt_sig, p_receipt_hash, p_receipt_canonical, p_protocol_version, false)
$$;
ALTER FUNCTION public.admit_signed_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint) OWNER TO aorva_owner;
REVOKE ALL ON FUNCTION public.admit_signed_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.admit_signed_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint) TO aorva_verify;

-- RR uses the same authoritative mutation and retained-objection decision.
-- Acquire maintenance/domain/publication before the shared frame lock.
-- Signature authenticity and exact byte canonicalisation remain in the
-- configured trusted Rust service, not a PostgreSQL signature verifier.
CREATE FUNCTION public.admit_rr_v2_receipt(
  p_job text, p_receipt bytea, p_sig bytea, p_verifier_vk text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE dom public.privacy_domain%ROWTYPE; v jsonb; canonical text; recovery text;
BEGIN
  PERFORM pg_advisory_xact_lock(618970019642690137);
  SELECT state INTO recovery FROM public.ledger_recovery_state WHERE id=1;
  IF recovery IS DISTINCT FROM 'healthy' THEN
    RAISE EXCEPTION 'RR receipt refused: ledger recovery in progress';
  END IF;
  SELECT * INTO STRICT dom FROM public.privacy_domain WHERE id='population-v1' FOR UPDATE;
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_domain:' || dom.id, 0));
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_publication:' || p_job, 0));
  IF p_receipt IS NULL OR p_sig IS NULL OR octet_length(p_sig) <> 64
     OR p_verifier_vk IS NULL OR p_verifier_vk !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid RR receipt envelope';
  END IF;
  canonical := convert_from(p_receipt, 'UTF8');
  IF left(canonical, length('AORVA-RR-RECEIPT-v2' || chr(10)))
       IS DISTINCT FROM 'AORVA-RR-RECEIPT-v2' || chr(10) THEN
    RAISE EXCEPTION 'invalid RR receipt domain';
  END IF;
  v := substring(canonical FROM length('AORVA-RR-RECEIPT-v2' || chr(10)) + 1)::jsonb;
  IF v->>'job' IS DISTINCT FROM p_job
     OR v->'version' IS DISTINCT FROM '2'::jsonb
     OR v->>'verdict' IS NULL
     OR jsonb_typeof(v->'verified_at') IS DISTINCT FROM 'number' THEN
    RAISE EXCEPTION 'invalid RR receipt claims';
  END IF;
  RETURN public.admit_receipt_core(p_job, v->>'auth_id', v->>'evidence_digest',
    (v->>'epsilon_fixed')::numeric, (v->>'delta_fixed')::numeric, v->>'mechanism',
    v->>'verifier_id', v->>'verdict', (v->>'verified_at')::bigint, v->>'token_digest',
    p_verifier_vk, encode(p_sig, 'hex'), encode(sha256(p_receipt), 'hex'), canonical, 2, true);
END $$;
ALTER FUNCTION public.admit_rr_v2_receipt(text,bytea,bytea,text) OWNER TO aorva_owner;
REVOKE ALL ON FUNCTION public.admit_rr_v2_receipt(text,bytea,bytea,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.admit_rr_v2_receipt(text,bytea,bytea,text) TO aorva_verify;

-- Retain v1 event and checkpoint framing: the leaf commits exact receipt identity.
CREATE OR REPLACE FUNCTION append_receipt_ledger_event(
  p_ledger text, p_receipt_hash text, p_leaf_payload text, p_event_canonical text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE existing bigint; rec RECORD; decoded text; expected text;
        next_index bigint; designated text; recovery text;
BEGIN
  IF p_ledger IS NULL OR length(p_ledger) = 0
     OR p_receipt_hash IS NULL OR p_receipt_hash !~ '^[0-9a-f]{64}$'
     OR p_leaf_payload IS NULL OR p_leaf_payload !~ '^[0-9a-f]{64}$'
     OR p_event_canonical IS NULL OR p_event_canonical !~ '^(?:[0-9a-f]{2})+$' THEN
    RAISE EXCEPTION 'malformed ledger append arguments';
  END IF;
  -- Maintenance boundary (review 11): historical upgrade preparation and
  -- restoration hold this lock exclusively; runtime appends queue behind it.
  PERFORM pg_advisory_xact_lock(618970019642690137);
  -- Durable maintenance state (review 12 HIGH): refuse runtime appends while
  -- an incomplete historical recovery is in progress, even across the
  -- prepare/complete transaction boundary.
  SELECT ls.state INTO recovery FROM public.ledger_recovery_state ls WHERE ls.id = 1;
  IF recovery IS NOT NULL AND recovery <> 'healthy' THEN
    RAISE EXCEPTION 'append refused: ledger recovery in progress (maintenance state %)', recovery;
  END IF;
  -- Designated-ledger binding.
  SELECT ledger_id INTO designated FROM public.ledger_designation WHERE id = 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'append refused: no designated ledger identity configured';
  END IF;
  IF designated <> p_ledger THEN
    RAISE EXCEPTION 'append refused: % is not the designated ledger', p_ledger;
  END IF;
  -- Serialise appends for this ledger id (leaf index allocation).
  PERFORM pg_advisory_xact_lock(('x' || substr(md5(p_ledger), 1, 16))::bit(64)::bigint);
  -- Idempotent re-commit. The existing commitment proves E_L(r) = 1, so any
  -- surviving obligation for this receipt is redundant: consume it in THIS
  -- transaction (review 12 MEDIUM - idempotent delivery must not leave both
  -- a valid commitment and an outstanding obligation).
  SELECT leaf_index INTO existing FROM public.ledger_events
    WHERE ledger_id = p_ledger AND receipt_hash = p_receipt_hash;
  IF existing IS NOT NULL THEN
    DELETE FROM public.ledger_outbox WHERE receipt_hash = p_receipt_hash;
    RETURN existing;
  END IF;
  SELECT * INTO rec FROM public.verification_receipt
    WHERE receipt_hash = p_receipt_hash;
  IF rec IS NULL THEN
    RAISE EXCEPTION 'unknown receipt: no persisted receipt for the referenced hash';
  END IF;
  IF rec.protocol_version IS NULL OR rec.protocol_version NOT IN (1,2)
     OR rec.receipt_canonical IS NULL OR length(rec.receipt_canonical) = 0 THEN
    RAISE EXCEPTION 'unsupported receipt protocol version for ledger commitment';
  END IF;
  IF rec.protocol_version = 2 AND (
    left(rec.receipt_canonical, length('AORVA-RR-RECEIPT-v2' || chr(10)))
      IS DISTINCT FROM 'AORVA-RR-RECEIPT-v2' || chr(10)
    OR rec.receipt_hash IS DISTINCT FROM encode(sha256(convert_to(rec.receipt_canonical,'UTF8')), 'hex')
    OR NOT EXISTS (
      SELECT 1 FROM public.rr_v2_settlement_evidence s JOIN public.workload w ON w.id=s.job_id
      WHERE s.job_id=rec.job_id AND s.evidence_digest=rec.evidence_digest
        AND s.token_digest=rec.token_digest AND s.protocol_version=2
        AND w.config_digest='a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a')
  ) THEN
    RAISE EXCEPTION 'RR ledger receipt does not bind versioned settlement';
  END IF;
  -- STRUCTURAL validation (as in 025): the authoritative receipt determines
  -- the event bytes exactly. Reconstruct the expected canonical payload in
  -- SQL and require byte equality; to_json escapes the job identifier per
  -- the JSON spec, consistently with the Rust side.
  decoded := convert_from(decode(p_event_canonical, 'hex'), 'UTF8');
  expected := 'AORVA-LEDGER-EVENT-v1' || chr(10)
    || '{"committed_at":"' || (EXTRACT(EPOCH FROM rec.verified_at)::bigint)::text
    || '","evidence_digest":"' || rec.evidence_digest
    || '","job_id":' || (to_json(rec.job_id))::text
    || ',"kind":"receipt-recorded","receipt_hash":"' || rec.receipt_hash
    || '","seq":"' || rec.seq::text
    || '","version":"1"}';
  IF decoded <> expected THEN
    RAISE EXCEPTION
      'ledger event does not exactly encode the authoritative receipt (structural mismatch)';
  END IF;
  -- The committed leaf payload is the SHA-256 of those exact bytes.
  IF encode(sha256(decode(p_event_canonical, 'hex')), 'hex') <> p_leaf_payload THEN
    RAISE EXCEPTION 'ledger event payload does not hash the canonical bytes';
  END IF;
  SELECT COALESCE(MAX(leaf_index) + 1, 0) INTO next_index
    FROM public.ledger_events WHERE ledger_id = p_ledger;
  INSERT INTO public.ledger_events(ledger_id, leaf_index, leaf_payload, receipt_hash, event_canonical)
    VALUES (p_ledger, next_index, p_leaf_payload, p_receipt_hash, p_event_canonical);
  -- Consume the obligation in the same transaction - which can only be the
  -- designated ledger's.
  DELETE FROM public.ledger_outbox WHERE receipt_hash = p_receipt_hash;
  RETURN next_index;
END $$;

REVOKE ALL ON FUNCTION append_receipt_ledger_event(text, text, text, text) FROM PUBLIC;
ALTER FUNCTION append_receipt_ledger_event(text, text, text, text) OWNER TO aorva_owner;
REVOKE EXECUTE ON FUNCTION append_receipt_ledger_event(text, text, text, text) FROM aorva_app;
GRANT EXECUTE ON FUNCTION append_receipt_ledger_event(text, text, text, text) TO aorva_verify;

-- Superseding designation (supersedes 024's bare INSERT): a DEFINER function
-- that refuses divergence and RECONCILES the outstanding obligations
-- transactionally at first configuration (review 12 MEDIUM). Designation is
-- an ADMIN step of the recovery procedure itself (restoration requires the
-- designation to scope obligation consumption), so unlike runtime appends it
-- is NOT refused during recovery; the maintenance lock still serialises it
-- with prepare and completion. Returns TRUE when the designation was newly
-- inserted (reconciliation ran), FALSE when an identical designation existed.
CREATE OR REPLACE FUNCTION designate_ledger(p_ledger text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE current_ledger text;
BEGIN
  IF p_ledger IS NULL OR length(p_ledger) = 0 OR length(p_ledger) > 128 THEN
    RAISE EXCEPTION 'malformed ledger designation';
  END IF;
  PERFORM pg_advisory_xact_lock(618970019642690137);
  SELECT ledger_id INTO current_ledger FROM public.ledger_designation WHERE id = 1;
  IF FOUND THEN
    IF current_ledger <> p_ledger THEN
      RAISE EXCEPTION 'designation refused: ledger % is already designated', current_ledger;
    END IF;
    RETURN false;
  END IF;
  INSERT INTO public.ledger_designation(id, ledger_id) VALUES (1, p_ledger);
  -- Transactional reconciliation (the fix for the unset-state edge):
  -- obligations redundant against commitments in the newly-designated
  -- ledger are removed; obligations for eligible receipts lacking a
  -- commitment there are created. One transaction with the designation
  -- insert, so the invariant E_L(r) + O_L(r) = 1 holds from the first
  -- configuration onward.
  DELETE FROM public.ledger_outbox o
   WHERE EXISTS (
     SELECT 1 FROM public.ledger_events e
      WHERE e.receipt_hash = o.receipt_hash AND e.ledger_id = p_ledger);
  INSERT INTO public.ledger_outbox(receipt_hash)
  SELECT r.receipt_hash
  FROM public.verification_receipt r
  WHERE r.receipt_hash IS NOT NULL
    AND r.protocol_version IN (1,2)
    AND r.receipt_canonical IS NOT NULL
    AND r.verifier_vk IS NOT NULL
    AND r.receipt_sig IS NOT NULL
    AND NOT EXISTS (
      SELECT 1 FROM public.ledger_events e
      WHERE e.receipt_hash = r.receipt_hash AND e.ledger_id = p_ledger)
  ON CONFLICT (receipt_hash) DO NOTHING;
  RETURN true;
END $$;

REVOKE ALL ON FUNCTION designate_ledger(text) FROM PUBLIC;
ALTER FUNCTION designate_ledger(text) OWNER TO aorva_owner;
REVOKE EXECUTE ON FUNCTION designate_ledger(text) FROM aorva_app, aorva_verify;
GRANT EXECUTE ON FUNCTION designate_ledger(text) TO aorva_admin;
