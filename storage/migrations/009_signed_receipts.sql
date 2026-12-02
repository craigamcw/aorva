-- Receipts are produced by the independent verifier and authenticated: the
-- consuming boundary verifies the Ed25519 signature over the canonical
-- receipt payload against the trusted verifier key, and the signature is
-- persisted for the transparency ledger milestone.
ALTER TABLE verification_receipt
  ADD COLUMN IF NOT EXISTS verifier_vk text,
  ADD COLUMN IF NOT EXISTS receipt_sig text
    CHECK (receipt_sig IS NULL OR receipt_sig ~ '^[0-9a-f]{128}$'),
  ADD COLUMN IF NOT EXISTS token_digest text
    CHECK (token_digest IS NULL OR token_digest ~ '^[0-9a-f]{64}$');
