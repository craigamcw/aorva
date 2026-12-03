-- Review 11 (P1): structural event validation, designation-scoped backfill
-- and the maintenance boundary.
--
-- 1. Substring matching replaced with EXACT structural validation: the
-- submitted canonical bytes must byte-equal the event reconstructed in SQL
-- from the authoritative receipt. The receipt therefore determines the event
-- semantics completely - malformed JSON, duplicate keys, nested fields,
-- extra content and ambiguous encodings are rejected because the byte
-- equality cannot hold for them. JSON escaping is consistent in both
-- directions (PostgreSQL to_json and Rust serde_json escape string values
-- per the JSON specification), which removes the earlier accepted-but-
-- undeliverable limitation for quoting workload identifiers. Published
-- migration 024's substring checks are superseded by this replacement
-- function, never rewritten.
--
-- 2. The 024 backfill predicate excluded a receipt from the obligation
-- backfill when an event existed in ANY ledger; if that ledger is not the
-- designated one, the designated ledger shows neither commitment nor
-- obligation - the historical form of the wrong-ledger issue. The corrected
-- backfill below scopes the exclusion to the DESIGNATED ledger (no-op while
-- unset: nothing is designated so nothing is excluded) and re-runs
-- idempotently, so databases upgraded before this correction converge.
--
-- 3. Every append also takes a fixed maintenance-mode advisory lock, and the
-- historical upgrade procedures prepare/complete take the same lock:
-- historical migration preparation and restoration are therefore EXCLUSIVELY
-- serialised against runtime appends (review 10, Medium), enforced rather
-- than expected.

-- Corrected historical backfill (designated-ledger scoped).
INSERT INTO ledger_outbox(receipt_hash)
SELECT r.receipt_hash
FROM verification_receipt r
WHERE r.receipt_hash IS NOT NULL
  AND r.protocol_version = 1
  AND r.receipt_canonical IS NOT NULL
  AND r.verifier_vk IS NOT NULL
  AND r.receipt_sig IS NOT NULL
  AND NOT EXISTS (
    SELECT 1 FROM ledger_events e
    WHERE e.receipt_hash = r.receipt_hash
      AND e.ledger_id = (SELECT ledger_id FROM ledger_designation WHERE id = 1)
  )
  AND NOT EXISTS (
    SELECT 1 FROM ledger_outbox o WHERE o.receipt_hash = r.receipt_hash
  )
ON CONFLICT (receipt_hash) DO NOTHING;

-- The maintenance-mode advisory lock key, shared by the definer append and
-- the historical upgrade procedures. Documented constant; appends, prepare
-- and complete all take it first, so historical validation, stashing and
-- restoration are exclusive with every runtime append.
CREATE OR REPLACE FUNCTION append_receipt_ledger_event(
  p_ledger text, p_receipt_hash text, p_leaf_payload text, p_event_canonical text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE existing bigint; rec RECORD; decoded text; expected text;
        next_index bigint; designated text; committed_count bigint;
BEGIN
  IF p_ledger IS NULL OR length(p_ledger) = 0
     OR p_receipt_hash IS NULL OR p_receipt_hash !~ '^[0-9a-f]{64}$'
     OR p_leaf_payload IS NULL OR p_leaf_payload !~ '^[0-9a-f]{64}$'
     OR p_event_canonical IS NULL OR p_event_canonical !~ '^(?:[0-9a-f]{2})+$' THEN
    RAISE EXCEPTION 'malformed ledger append arguments';
  END IF;
  -- Maintenance boundary: historical upgrade preparation and restoration
  -- hold this lock exclusively; runtime appends queue behind it (and vice
  -- versa: prepare/complete take it before reading ANY historical data).
  PERFORM pg_advisory_xact_lock(618970019642690137);
  -- Designated-ledger binding (as in 024).
  SELECT ledger_id INTO designated FROM public.ledger_designation WHERE id = 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'append refused: no designated ledger identity configured';
  END IF;
  IF designated <> p_ledger THEN
    RAISE EXCEPTION 'append refused: % is not the designated ledger', p_ledger;
  END IF;
  -- Serialise appends for this ledger id (leaf index allocation).
  PERFORM pg_advisory_xact_lock(('x' || substr(md5(p_ledger), 1, 16))::bit(64)::bigint);
  -- Idempotent re-commit.
  SELECT leaf_index INTO existing FROM public.ledger_events
    WHERE ledger_id = p_ledger AND receipt_hash = p_receipt_hash;
  IF existing IS NOT NULL THEN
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
  -- STRUCTURAL validation: the authoritative receipt determines the event
  -- bytes exactly. Reconstruct the expected canonical payload in SQL and
  -- require byte equality; no substring matching remains. to_json escapes
  -- the job identifier per the JSON spec, consistently with the Rust side.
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
