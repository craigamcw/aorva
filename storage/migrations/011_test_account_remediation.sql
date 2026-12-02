-- Remediation for installs that ran earlier versions of the schema, which
-- provisioned hard-coded test login accounts from the authoritative schema.
-- Best-effort within this database: where an account still holds CONNECT
-- grants on OTHER databases it cannot be dropped from here, so the fallback
-- DISABLES it (NOLOGIN), because an unusable account is as good as absent
-- for authentication purposes.
DO $$
DECLARE r record;
BEGIN
  FOR r IN SELECT * FROM (VALUES
    ('aorva_app_session'),
    ('aorva_verify_session')
  ) AS t(name) LOOP
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r.name) THEN
        EXECUTE format('REVOKE aorva_app, aorva_verify FROM %I', r.name);
        EXECUTE format('REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM %I', r.name);
        EXECUTE format('REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM %I', r.name);
        EXECUTE format('REVOKE ALL PRIVILEGES ON DATABASE "current_database"() FROM %I', r.name);
        BEGIN
          EXECUTE format('DROP OWNED BY %I', r.name);
          EXECUTE format('DROP ROLE %I', r.name);
        EXCEPTION WHEN others THEN
          -- cannot drop here (dependencies in other databases): disable the
          -- account so it cannot authenticate anywhere in the cluster.
          EXECUTE format('ALTER ROLE %I NOLOGIN', r.name);
        END;
      END IF;
    EXCEPTION WHEN others THEN
      EXECUTE format('ALTER ROLE %I NOLOGIN', r.name);
    END;
  END LOOP;
END $$;
