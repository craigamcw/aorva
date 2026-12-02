-- Race-safe role provisioning. Roles are CLUSTER-level objects while
-- advisory locks are DATABASE-level, so parallel installs of this schema
-- into separate databases can collide inside CREATE ROLE. Creation is
-- therefore guarded by duplicate_object handlers, not IF NOT EXISTS checks.
DO $$
DECLARE r record;
BEGIN
  FOR r IN SELECT * FROM (VALUES
    ('aorva_owner', false, NULL::text),
    ('aorva_app', false, NULL::text),
    ('aorva_verify', false, NULL::text),
    ('aorva_app_session', true, 'aorva_pw'),
    ('aorva_verify_session', true, 'aorva_pw')
  ) AS t(name, lg, pw) LOOP
    BEGIN
      IF r.lg THEN
        EXECUTE format('CREATE ROLE %I LOGIN PASSWORD %L', r.name, r.pw);
      ELSE
        EXECUTE format('CREATE ROLE %I NOLOGIN', r.name);
      END IF;
    EXCEPTION WHEN unique_violation OR duplicate_object THEN
      NULL;  -- a parallel runner created it first
    END;
  END LOOP;
END $$;

DO $$ BEGIN
  BEGIN GRANT aorva_app TO aorva_app_session;
  EXCEPTION WHEN others THEN NULL; END;
  BEGIN GRANT aorva_verify TO aorva_verify_session;
  EXCEPTION WHEN others THEN NULL; END;
END $$;
