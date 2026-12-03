-- Signed checkpoints become fully durable and retrievable (review 9 item 3):
-- the exact timestamp that was signed, the canonical signed payload bytes
-- and the checkpoint protocol version join the root and signature, so a
-- later request at a different time returns the ORIGINAL authenticated
-- checkpoint instead of reconstructing one around a fresh timestamp.
ALTER TABLE ledger_checkpoints
  ADD COLUMN signed_at_epoch bigint CHECK (signed_at_epoch > 0);
ALTER TABLE ledger_checkpoints
  ADD COLUMN canonical_payload text CHECK (canonical_payload ~ '^(?:[0-9a-f]{2})+$');
ALTER TABLE ledger_checkpoints
  ADD COLUMN protocol_version bigint NOT NULL DEFAULT 1 CHECK (protocol_version = 1);
-- Reconstructing the checkpoint from its own canonical bytes is the only
-- supported retrieval path; the stored payload is authoritative.
COMMENT ON COLUMN ledger_checkpoints.signed_at_epoch IS
  'the exact unix-seconds value inside the signed payload - not the write time';
COMMENT ON COLUMN ledger_checkpoints.canonical_payload IS
  'hex of the canonical signed checkpoint bytes: the authority for retrieval';
