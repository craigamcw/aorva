-- Review 12 (P0): durable maintenance state, designation reconciliation and
-- the idempotent fast-path closure.
--
-- Three defects from the twelfth review:
--
-- 1. HIGH - the historical upgrade spans MULTIPLE transactions (prepare
--    commits and releases the advisory lock; migrations install; complete
--    re-acquires), so transaction-scoped locks alone leave a window in which
--    runtime appends and checkpoints can observe temporarily-absent history.
--    A DURABLE maintenance-state marker now spans the entire procedure:
--    prepare sets it inside its transaction and it survives the commit;
--    complete clears it atomically with the restoration. The superseding
--    append function refuses any runtime append while recovery is
--    incomplete, and the Rust checkpoint path refuses the same way. The
--    marker is advisory for OLDER runtimes (they predate the protocol and do
--    not read it): operators MUST quiesce release-20 runtime sessions before
--    beginning the procedure - documented here and in README.md.
--
-- 2. MEDIUM - 025's backfill predicate, evaluated while no ledger is
--    designated (the subquery returns NULL and matches nothing), creates
--    obligations for receipts that already have commitments in the ledger
--    the operator LATER designates. The old designation path was a bare
--    INSERT with no reconciliation, and 025's idempotent fast path returned
--    the existing leaf without consuming the surviving obligation: a state
--    with E_L(r) = 1 AND O_L(r) = 1 could persist forever. This migration
--    supersedes designation with a DEFINER function that reconciles
--    transactionally at first configuration: obligations redundant against
--    commitments in the newly-designated ledger are removed, and the
--    corrected backfill predicate (now that the designation is set) creates
--    obligations only for receipts lacking them; the superseding append
--    consumer ALSO deletes the redundant obligation on the fast path in the
--    same transaction that proves the commitment. Either repair alone
--    closes the edge; together the invariant cannot re-open.
--
-- 3. Published migrations are immutable: 024's and 025's predicates are
--    superseded by replacement DEFINERS (this file), never rewritten.
--
-- The maintenance lock key stays the documented constant shared with the
-- Rust procedures: 618970019642690137.

CREATE TABLE IF NOT EXISTS ledger_recovery_state (
  id smallint PRIMARY KEY CHECK (id = 1),
  state text NOT NULL CHECK (state IN ('healthy', 'preparing')),
  updated_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON ledger_recovery_state FROM PUBLIC;
GRANT SELECT ON ledger_recovery_state TO aorva_verify, aorva_app;
ALTER TABLE ledger_recovery_state OWNER TO aorva_owner;
INSERT INTO ledger_recovery_state(id, state) VALUES (1, 'healthy')
ON CONFLICT (id) DO NOTHING;

-- Superseding definer append (supersedes 023 and 025): identical structural
-- validation and binding, PLUS the durable recovery refusal and the
-- idempotent fast-path obligation consume.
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
  IF rec.protocol_version IS NULL OR rec.protocol_version <> 1
     OR rec.receipt_canonical IS NULL OR length(rec.receipt_canonical) = 0 THEN
    RAISE EXCEPTION 'unsupported receipt protocol version for ledger commitment';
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
    AND r.protocol_version = 1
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
GRANT EXECUTE ON FUNCTION designate_ledger(text) TO aorva_app, aorva_verify;
