-- Receipt-to-ledger invariant for ALL states (review 10, P0) and full
-- semantic validation at the append boundary (review 10, P1). The invariant
-- (docs/TRANSPARENCY_LEDGER.md): for the designated ledger L,
--   forall r in R_accepted: E_L(r) + O_L(r) = 1
-- where E counts commitments for r in L and O counts outstanding
-- obligations for r. It must hold after migration (backfill below), after
-- receipt acceptance (migration 022), after interrupted delivery (the
-- obligation persists), after successful delivery (consumed atomically with
-- the event: migration 023) and under concurrent retries (idempotent
-- append + advisory lock).

-- The designated ledger identity is trusted configuration stored IN the
-- database, set once by the operator through the store's administrative
-- path (Store::designate_ledger). Delivery is refused while unset and when
-- the appending service names any other ledger, so committing to ledger B
-- can never discharge an obligation for ledger A.
CREATE TABLE ledger_designation (
  id smallint PRIMARY KEY CHECK (id = 1),
  ledger_id text NOT NULL CHECK (ledger_id <> '')
);
REVOKE ALL ON ledger_designation FROM PUBLIC;
GRANT SELECT ON ledger_designation TO aorva_verify, aorva_app;
-- The definer append reads the designation; the definer identity owns it.
ALTER TABLE ledger_designation OWNER TO aorva_owner;

-- Backfill obligations for eligible HISTORICAL authenticated receipts
-- lacking ledger commitments: receipts predating migration 022 otherwise
-- have neither an event nor a pending obligation, violating the invariant
-- for existing state. Eligibility is receipts that carry a persisted
-- receipt hash (the ledger commits the receipt hash; earlier receipts
-- without one are outside the commitment scope) plus complete canonical
-- authentication metadata (migration 015 fields). Receipts already
-- committed in the designated ledger keep E = 1, O = 0.
INSERT INTO ledger_outbox(receipt_hash)
SELECT r.receipt_hash
FROM verification_receipt r
WHERE r.receipt_hash IS NOT NULL
  AND r.protocol_version = 1
  AND r.receipt_canonical IS NOT NULL
  AND r.verifier_vk IS NOT NULL
  AND r.receipt_sig IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM ledger_events e WHERE e.receipt_hash = r.receipt_hash)
  AND NOT EXISTS (SELECT 1 FROM ledger_outbox o WHERE o.receipt_hash = r.receipt_hash)
ON CONFLICT (receipt_hash) DO NOTHING;

-- Full semantic validation at the append boundary: a correctly hashed
-- statement is not necessarily a correct statement (review 10, High). The
-- canonical event bytes must now match EVERY authoritative receipt field -
-- job, evidence digest, receipt hash, sequence, event kind, version and
-- timestamp - so a forged field variant fails despite a valid payload hash.
CREATE OR REPLACE FUNCTION append_receipt_ledger_event(
  p_ledger text, p_receipt_hash text, p_leaf_payload text, p_event_canonical text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE existing bigint; rec RECORD; decoded text; next_index bigint; designated text;
BEGIN
  IF p_ledger IS NULL OR length(p_ledger) = 0
     OR p_receipt_hash IS NULL OR p_receipt_hash !~ '^[0-9a-f]{64}$'
     OR p_leaf_payload IS NULL OR p_leaf_payload !~ '^[0-9a-f]{64}$'
     OR p_event_canonical IS NULL OR p_event_canonical !~ '^(?:[0-9a-f]{2})+$' THEN
    RAISE EXCEPTION 'malformed ledger append arguments';
  END IF;
  -- Designated-ledger binding: only the designated ledger may append, so
  -- committing to any other ledger can never discharge an obligation.
  -- (Unset designation = fail closed: obligations persist undelivered.)
  SELECT ledger_id INTO designated FROM public.ledger_designation WHERE id = 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'append refused: no designated ledger identity configured';
  END IF;
  IF designated <> p_ledger THEN
    RAISE EXCEPTION 'append refused: % is not the designated ledger', p_ledger;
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
  -- Binding 2: the EXACT version-1 domain separator (prefix + newline).
  IF left(decoded, 21) <> 'AORVA-LEDGER-EVENT-v1'
     OR substr(decoded, 22, 1) <> chr(10) THEN
    RAISE EXCEPTION 'ledger event does not carry the exact version-1 domain separator';
  END IF;
  -- Binding 3: every event field must match the authoritative receipt.
  -- (Canonical JSON is alphabetical-key compact UTF-8 with string numerics;
  -- job ids are JSON-plain tokens - a quoting job id fails closed here and
  -- is a documented ingestion limitation.)
  IF position(('"receipt_hash":"' || p_receipt_hash || '"') in decoded) = 0 THEN
    RAISE EXCEPTION 'ledger event does not embed the referenced receipt hash';
  END IF;
  IF position(('"job_id":"' || rec.job_id || '"') in decoded) = 0 THEN
    RAISE EXCEPTION 'ledger event job does not match the authoritative receipt';
  END IF;
  IF position(('"evidence_digest":"' || rec.evidence_digest || '"') in decoded) = 0 THEN
    RAISE EXCEPTION 'ledger event evidence digest does not match the authoritative receipt';
  END IF;
  IF position(('"seq":"' || rec.seq::text || '"') in decoded) = 0 THEN
    RAISE EXCEPTION 'ledger event sequence does not match the authoritative receipt';
  END IF;
  IF EXTRACT(EPOCH FROM rec.verified_at)::bigint IS NULL
     OR position(('"committed_at":"' || (EXTRACT(EPOCH FROM rec.verified_at)::bigint)::text || '"') in decoded) = 0 THEN
    RAISE EXCEPTION 'ledger event timestamp does not match the authoritative receipt';
  END IF;
  IF position('"kind":"receipt-recorded"' in decoded) = 0 THEN
    RAISE EXCEPTION 'ledger event kind is not the supported receipt-recorded';
  END IF;
  IF position('"version":"1"' in decoded) = 0 THEN
    RAISE EXCEPTION 'ledger event version is not the supported version 1';
  END IF;
  SELECT COALESCE(MAX(leaf_index) + 1, 0) INTO next_index
    FROM public.ledger_events WHERE ledger_id = p_ledger;
  INSERT INTO public.ledger_events(ledger_id, leaf_index, leaf_payload, receipt_hash, event_canonical)
    VALUES (p_ledger, next_index, p_leaf_payload, p_receipt_hash, p_event_canonical);
  -- The completeness obligation is consumed in the same transaction that
  -- inserts the event: an accepted receipt leaves either an event or a
  -- pending obligation, never both, never neither - and only in the
  -- designated ledger.
  DELETE FROM public.ledger_outbox WHERE receipt_hash = p_receipt_hash;
  RETURN next_index;
END $$;

REVOKE ALL ON FUNCTION append_receipt_ledger_event(text, text, text, text) FROM PUBLIC;
ALTER FUNCTION append_receipt_ledger_event(text, text, text, text) OWNER TO aorva_owner;
-- The ledger service runs under the verification identity; the application
-- identity has no append privilege (review 10, P1: restrict to the trusted
-- service).
REVOKE EXECUTE ON FUNCTION append_receipt_ledger_event(text, text, text, text) FROM aorva_app;

-- Historical checkpoint recovery policy (review 10, P0): checkpoints
-- written before migration 021 have no signed timestamp or canonical
-- payload. They are NOT rewritten or re-signed: the NULL columns mark them
-- as pre-canonical permanently, retrieval refuses them with a distinct
-- error naming the policy, and previously witnessed commitments remain
-- distinguishable from newly generated ones. See
-- docs/TRANSPARENCY_LEDGER.md (historical checkpoint recovery) and the
-- documented populated-database upgrade procedure (migration 023's
-- non-null column, resolved by aorva_ledger::repair_historical_events
-- before completing the upgrade - never by silently regenerating
-- commitments; reconstruction is validated against each stored leaf hash).
COMMENT ON CONSTRAINT ledger_checkpoints_pkey ON ledger_checkpoints IS
  'one canonical checkpoint per (ledger, size); pre-021 rows lack signed metadata and are retrieval-refused by policy';
