-- Ledger events derive from authoritative persisted receipts (review 8,
-- P1): every committed event names the verification receipt hash it
-- commits, one receipt commits at most once per ledger, and the commit
-- transaction itself refuses any event whose receipt is absent (the
-- authoritative append reads the receipt row inside the same transaction).
-- Receipt identity is the receipt_hash: the globally unique SHA-256 of the
-- exact canonical signed payload (migrations 012/015), not the scope-local
-- sequence.
ALTER TABLE ledger_events
  ADD COLUMN receipt_hash text CHECK (receipt_hash ~ '^[0-9a-f]{64}$');
CREATE UNIQUE INDEX ledger_events_ledger_receipt_unique
  ON ledger_events(ledger_id, receipt_hash) WHERE receipt_hash IS NOT NULL;
-- Checkpoint identity: one checkpoint row per (ledger, size); the operator
-- identity is enforced when writing (root mismatch is a hard error).
COMMENT ON COLUMN ledger_events.receipt_hash IS
  'the authoritative verification receipt hash this existence event commits';
