-- Dedicated interactive connection endpoint. Never an app, migration or worker login.
BEGIN;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='sandbox_terminal' AND rolcanlogin
        AND NOT (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication))
        OR EXISTS (SELECT 1 FROM pg_auth_members
            WHERE 'sandbox_terminal'::regrole IN (member,roleid))
        OR EXISTS (SELECT 1 FROM pg_class WHERE relnamespace='public'::regnamespace
            AND relowner='sandbox_terminal'::regrole) THEN
        RAISE EXCEPTION 'terminal requires a dedicated unprivileged login';
    END IF;
END $$;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM sandbox_terminal;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM sandbox_terminal;
GRANT USAGE ON SCHEMA public TO sandbox_terminal;
GRANT SELECT(version,success,checksum) ON _sqlx_migrations TO sandbox_terminal;
GRANT EXECUTE ON FUNCTION sandbox_current_tenant_id(),sandbox_principal_enabled(uuid),
    sandbox_resolve_identity(text,text,text) TO sandbox_terminal;
GRANT SELECT ON tenants,projects,grants,platform_configuration,
    template_versions,security_policy_versions,external_resources TO sandbox_terminal;
-- PostgreSQL requires an UPDATE privilege to take the existing workspace row lock.
GRANT SELECT,UPDATE(id) ON workspaces TO sandbox_terminal;
GRANT SELECT,UPDATE(slot_held,activity_kind,activity_id,activity_generation,idle_since,
    last_activity_at,spec_version,updated_at) ON instances TO sandbox_terminal;
GRANT SELECT(tenant_id,instance_id,runtime_generation,process_status) ON file_transfers TO sandbox_terminal;
GRANT SELECT,INSERT(tenant_id,project_id,instance_id,id,principal_id,identity_issuer,identity_subject,
    identity_client_id,principal_version,binding_generation,grant_versions,instance_version,
    runtime_generation,launch_id,pod_uid,cluster_epoch,issued_at,ticket_expires_at,expires_at,ticket_hash,request_key_hash,port_approval_id),
    UPDATE(ticket_hash,redeemed_at,dispatch_attempt_id,supervisor_until,interrupted_at,process_exited_at,process_exit_code)
    ON terminal_sessions TO sandbox_terminal;
GRANT SELECT ON instance_port_approvals TO sandbox_terminal;
GRANT INSERT ON audit_events,domain_events TO sandbox_terminal;
DO $$
BEGIN
    IF to_regprocedure('public.sandbox_workspace_restore_binding(uuid,uuid)') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION sandbox_workspace_restore_binding(uuid,uuid) TO sandbox_terminal;
    END IF;
END $$;
COMMIT;
