-- Database-level enforcement of the receipt-derived ledger append
-- (review 9 items 6-7). Rust computes the canonical event bytes (byte-exact
-- canonicalisation stays in one language); SQL verifies the bindings:
-- the committed leaf hash is the SHA-256 of the canonical bytes, the bytes
-- carry the versioned domain prefix and embed the referenced receipt hash,
-- and the referenced receipt exists with protocol version 1. Direct INSERT
-- on the ledger tables is withdrawn from runtime roles: every append flows
-- through the definer function, mirroring the accounting store's
-- architectural discipline.
ALTER TABLE ledger_events
  ADD COLUMN event_canonical text NOT NULL CHECK (event_canonical ~ '^(?:[0-9a-f]{2})+$');
COMMENT ON COLUMN ledger_events.event_canonical IS
  'hex of the exact canonical event bytes the leaf commits - the auditor retrieves and re-hashes these';

CREATE OR REPLACE FUNCTION append_receipt_ledger_event(
  p_ledger text, p_receipt_hash text, p_leaf_payload text, p_event_canonical text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE existing bigint; rec RECORD; decoded text; next_index bigint;
BEGIN
  IF p_ledger IS NULL OR length(p_ledger) = 0
     OR p_receipt_hash IS NULL OR p_receipt_hash !~ '^[0-9a-f]{64}$'
     OR p_leaf_payload IS NULL OR p_leaf_payload !~ '^[0-9a-f]{64}$'
     OR p_event_canonical IS NULL OR p_event_canonical !~ '^(?:[0-9a-f]{2})+$' THEN
    RAISE EXCEPTION 'malformed ledger append arguments';
  END IF;
  -- Serialise all appends for this ledger id: the leaf index is allocated
  -- only while the lock is held, inside this transaction.
  PERFORM pg_advisory_xact_lock(('x' || substr(md5(p_ledger), 1, 16))::bit(64)::bigint);
  -- Idempotent re-commit: one receipt commits at most once per ledger.
  SELECT leaf_index INTO existing FROM public.ledger_events
    WHERE ledger_id = p_ledger AND receipt_hash = p_receipt_hash;
  IF existing IS NOT NULL THEN
    RETURN existing;
  END IF;
  -- The authoritative source: a persisted version-1 receipt with canonical
  -- bytes. Unknown receipt and unsupported version are distinguished.
  SELECT * INTO rec FROM public.verification_receipt
    WHERE receipt_hash = p_receipt_hash;
  IF rec IS NULL THEN
    RAISE EXCEPTION 'unknown receipt: no persisted receipt for the referenced hash';
  END IF;
  IF rec.protocol_version IS NULL OR rec.protocol_version <> 1
     OR rec.receipt_canonical IS NULL OR length(rec.receipt_canonical) = 0 THEN
    RAISE EXCEPTION 'unsupported receipt protocol version for ledger commitment';
  END IF;
  decoded := convert_from(decode(p_event_canonical, 'hex'), 'UTF8');
  -- Binding 1: the committed leaf hash is the SHA-256 of the canonical bytes.
  IF encode(sha256(decode(p_event_canonical, 'hex')), 'hex') <> p_leaf_payload THEN
    RAISE EXCEPTION 'ledger event payload does not hash the canonical bytes';
  END IF;
  -- Binding 2: the bytes carry the version-1 ledger event domain prefix.
  IF decoded NOT LIKE 'AORVA-LEDGER-EVENT-v1%' THEN
    RAISE EXCEPTION 'ledger event does not carry the version-1 domain separator';
  END IF;
  -- Binding 3: the canonical bytes embed the receipt they commit.
  IF position(('"receipt_hash":"' || p_receipt_hash || '"') in decoded) = 0 THEN
    RAISE EXCEPTION 'ledger event does not embed the referenced receipt hash';
  END IF;
  SELECT COALESCE(MAX(leaf_index) + 1, 0) INTO next_index
    FROM public.ledger_events WHERE ledger_id = p_ledger;
  INSERT INTO public.ledger_events(ledger_id, leaf_index, leaf_payload, receipt_hash, event_canonical)
    VALUES (p_ledger, next_index, p_leaf_payload, p_receipt_hash, p_event_canonical);
  -- The completeness obligation is consumed in the same transaction that
  -- inserts the event: an accepted receipt leaves either an event or a
  -- pending obligation, never both, never neither.
  DELETE FROM public.ledger_outbox WHERE receipt_hash = p_receipt_hash;
  RETURN next_index;
END $$;

REVOKE ALL ON FUNCTION append_receipt_ledger_event(text, text, text, text) FROM PUBLIC;
ALTER FUNCTION append_receipt_ledger_event(text, text, text, text) OWNER TO aorva_owner;
GRANT EXECUTE ON FUNCTION append_receipt_ledger_event(text, text, text, text) TO aorva_verify,
  aorva_app;

-- The definer identity owns the event table it writes.
ALTER TABLE ledger_events OWNER TO aorva_owner;
-- Receipt-derived appends are definer-only; direct event INSERT is
-- withdrawn from runtime roles. Checkpoint rows remain operator-written at
-- runtime (the checkpoint() service holds INSERT, as migration 019 granted):
-- they are signed by trusted configuration, not derived from receipts.
REVOKE INSERT ON ledger_events FROM aorva_verify;
