-- If the deployment uses a separate application role named abgard_app (see
-- deploy/compose/postgres/10-roles.sh), take away what it must not have.
-- The audit_log trigger already refuses changes; this is a second layer.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'abgard_app') THEN
        REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM abgard_app;
        REVOKE TRUNCATE ON events, event_subjects, decisions, decision_evidence, allowlist, settings FROM abgard_app;
        REVOKE ALL ON schema_migrations FROM abgard_app;
    END IF;
END
$$;
