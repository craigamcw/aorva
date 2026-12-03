-- Migration checksums: published migrations are treated as immutable
-- historical artefacts from this point forward. The installer records the
-- SHA-256 of each migration file when applying it, verifies already-recorded
-- checksums against the repository files on every subsequent install, and
-- backfills checksums for versions recorded before this column existed.
-- Corrections to published behaviour land as NEW migrations only; a file that
-- diverges from its recorded checksum must fail the install loudly.
ALTER TABLE schema_migrations
  ADD COLUMN IF NOT EXISTS checksum text;
