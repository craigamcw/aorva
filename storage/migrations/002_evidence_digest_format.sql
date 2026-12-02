-- Accounting events that settle a reconciliation carry the canonical
-- evidence digest; constrain its shape at the persistence boundary.
ALTER TABLE accounting_event
  DROP CONSTRAINT IF EXISTS accounting_event_evidence_digest_format;
ALTER TABLE accounting_event
  ADD CONSTRAINT accounting_event_evidence_digest_format
  CHECK (evidence_digest IS NULL OR evidence_digest ~ '^[0-9a-f]{64}$');
