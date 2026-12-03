# Migration policy

Published migration files are IMMUTABLE historical artefacts.

Rules for every future schema change:

1. **Immutability.** Never edit an existing migration file. Corrections land
   as new, sequentially numbered migration files that transform the schema
   forward. Two databases that report the same schema version must have been
   built from byte-identical definitions.
2. **Checksums.** The installer records the SHA-256 of each migration file
   when applying it (`schema_migrations.checksum`, migration 016) and
   verifies every already-recorded version against the repository file on
   each subsequent install. A file that diverges from its recorded checksum
   fails the install loudly; a recorded version whose file is absent from
   the repository fails the install.
3. **Historical baseline.** Migrations 001–015 predate this policy and were
   edited in place during the development sprints that produced them (role
   provisioning races, hard-coded test credentials, definer hardening). The
   checksum regime records the corrected contents as the canonical baseline
   and enforces immutability from now on. This is a prototype-era exception,
   documented here rather than hidden.
4. **Reproduce-from-history.** Upgrades are tested against databases built
   from earlier historical states (the migration test harness applies the
   full sequence; a populated-database upgrade is part of the suite).
5. **No test fixtures in migrations.** Test identities, fixtures and debug
   switches belong exclusively to the test harness (see AGENTS.md).

Note: `pg_get_functiondef` normalises SQL text; the checksum covers the FILE
bytes only. Function definitions are reconciled against migration files, not
against catalog normalisation.

## Populated-database upgrades and migration 023 (review 10)

Migration 023 adds a non-null `event_canonical` column without a default.
On a populated version-20 database the upgrade fails by design until the
documented compatibility procedure runs:
`aorva_ledger::prepare_populated_v20_upgrade` (validated reconstruction of
historical event bytes - see docs/TRANSPARENCY_LEDGER.md), then the
installer, then `aorva_ledger::complete_populated_v20_upgrade`. Migration
023's checksum is never altered.
