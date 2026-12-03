-- Review 14 (P1): race-safe trusted-administration provisioning.
--
-- Migration 027 provisioned aorva_admin with an IF NOT EXISTS check on
-- pg_roles. Roles are CLUSTER-level objects while migration locks are
-- DATABASE-local: two concurrent installs could both observe the role as
-- absent and both attempt CREATE ROLE, which is exactly the concurrency
-- failure class the race-safe provisioning discipline (migration 010, and
-- the original 005/006) already solved. 027 is published and immutable, so
-- this migration corrects compatibly WITHOUT rewriting history:
--
-- 1. aorva_admin is provisioned with the duplicate/unique-violation
--    handlers, not an existence check.
--
-- 2. The security attributes of every existing group role are VERIFIED:
--    aorva_owner, aorva_admin, aorva_app and aorva_verify must all be
--    NOLOGIN. A migration upgrade could theoretically leave a LOGIN
--    attribute behind from manual provisioning; the verification fails the
--    migration (fail-closed) instead of silently inheriting a usable
--    account in the authoritative schema.

DO $$
BEGIN
  BEGIN
    EXECUTE 'CREATE ROLE aorva_admin NOLOGIN';
  EXCEPTION WHEN unique_violation OR duplicate_object THEN
    NULL;  -- a parallel runner created it first
  END;
END $$;

DO $$
DECLARE offender text;
BEGIN
  FOR offender IN SELECT rolname FROM pg_roles
   WHERE rolname IN ('aorva_owner', 'aorva_admin', 'aorva_app', 'aorva_verify')
     AND rolcanlogin
  LOOP
    RAISE EXCEPTION 'authoritative group role % carries LOGIN; refusing to continue', offender;
  END LOOP;
END $$;
