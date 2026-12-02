-- Race-safe role provisioning. Roles are CLUSTER-level objects while
-- advisory locks are DATABASE-level, so parallel installs of this schema
-- into separate databases can collide inside CREATE ROLE. Creation is
-- therefore guarded by duplicate/unique-violation handlers, not IF NOT
-- EXISTS checks.
--
-- Login accounts (including any previously provisioned test identities) are
-- NOT created by the authoritative schema: runtime credentials are
-- provisioned out-of-band, and temporary test identities belong to the test
-- harness.
DO $$
DECLARE r record;
BEGIN
  FOR r IN SELECT * FROM (VALUES
    ('aorva_owner', false),
    ('aorva_app', false),
    ('aorva_verify', false)
  ) AS t(name, lg) LOOP
    BEGIN
      EXECUTE format('CREATE ROLE %I NOLOGIN', r.name);
    EXCEPTION WHEN unique_violation OR duplicate_object THEN
      NULL;  -- a parallel runner created it first
    END;
  END LOOP;
END $$;
