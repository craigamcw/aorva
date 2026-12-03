-- Review 13 (P0, HIGH): ledger designation is a TRUSTED CONFIRMATION
-- operation restricted to a dedicated administrative identity.
--
-- Migration 026 defined designation as an administrative operation but
-- granted EXECUTE to aorva_app and aorva_verify. Because designation is
-- effectively immutable, an ordinary application or verification identity
-- could establish the initial ledger identity before the trusted operator
-- configures it, after which the intended ledger could never be selected
-- through the normal interface. Publication migrations are immutable, so
-- this migration revokes those grants and restricts the definer to a
-- dedicated NOLOGIN administration group; operational deployments grant
-- their ledger-administration service membership in aorva_admin (granted
-- from trusted configuration, never from the reconciliation request).
--
-- The test harness provisions its own session roles and grants them
-- membership as needed (never by adding them here).

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aorva_admin') THEN
    CREATE ROLE aorva_admin NOLOGIN;
  END IF;
END
$$;

REVOKE EXECUTE ON FUNCTION designate_ledger(text) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION designate_ledger(text) FROM aorva_app;
REVOKE EXECUTE ON FUNCTION designate_ledger(text) FROM aorva_verify;
GRANT EXECUTE ON FUNCTION designate_ledger(text) TO aorva_admin;
