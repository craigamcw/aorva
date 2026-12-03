-- Transparency ledger (research milestone): append-only, RFC 6962-style
-- Merkle tree of authenticated receipt events with signed tree checkpoints.
-- The ledger is TAMPER-EVIDENT, not tamper-preventing: integrity holds for
-- as long as checkpoints are witnessed outside the ledger service
-- (docs/TRANSPARENCY_LEDGER.md).
CREATE TABLE ledger_events (
  ledger_id text NOT NULL,
  leaf_index bigint NOT NULL,
  leaf_payload text NOT NULL CHECK (leaf_payload ~ '^[0-9a-f]{64}$'),
  inserted_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (ledger_id, leaf_index)
);
CREATE TABLE ledger_checkpoints (
  ledger_id text NOT NULL,
  tree_size bigint NOT NULL,
  root text NOT NULL CHECK (root ~ '^[0-9a-f]{64}$'),
  signature text NOT NULL CHECK (signature ~ '^[0-9a-f]{128}$'),
  signed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (ledger_id, tree_size)
);
REVOKE ALL ON ledger_events, ledger_checkpoints FROM PUBLIC;
GRANT SELECT ON ledger_events, ledger_checkpoints TO aorva_app, aorva_verify;
GRANT INSERT ON ledger_events TO aorva_verify;
GRANT INSERT, SELECT ON ledger_checkpoints TO aorva_verify;
