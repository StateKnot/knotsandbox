-- Operator-issued, single-launch allowlist. A project grant alone never
-- authorizes any TCP destination. Runtime logins cannot create or change rows.
CREATE TABLE instance_port_approvals (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid() CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    project_id uuid NOT NULL,
    instance_id uuid NOT NULL,
    principal_id uuid NOT NULL REFERENCES principals(id),
    runtime_generation bigint NOT NULL CHECK (runtime_generation > 0),
    launch_id uuid NOT NULL,
    pod_uid uuid NOT NULL,
    cluster_epoch uuid NOT NULL,
    port integer NOT NULL CHECK (port BETWEEN 1024 AND 65535),
    approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    approved_by name NOT NULL DEFAULT session_user,
    PRIMARY KEY (tenant_id,id),
    FOREIGN KEY (tenant_id,project_id,instance_id) REFERENCES instances(tenant_id,project_id,id),
    CHECK (isfinite(approved_at) AND isfinite(expires_at) AND approved_at < expires_at),
    CHECK (revoked_at IS NULL OR (isfinite(revoked_at) AND revoked_at >= approved_at))
);
ALTER TABLE instance_port_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE instance_port_approvals FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON instance_port_approvals
    USING (tenant_id=sandbox_current_tenant_id()) WITH CHECK (tenant_id=sandbox_current_tenant_id());
REVOKE ALL ON instance_port_approvals FROM PUBLIC;

CREATE FUNCTION sandbox_guard_port_approval() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF TG_OP='UPDATE' AND OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
        AND (to_jsonb(OLD)-'revoked_at')=(to_jsonb(NEW)-'revoked_at') THEN
        NEW.revoked_at:=clock_timestamp();
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'port approvals can only be revoked' USING ERRCODE='42501';
END $$;
REVOKE ALL ON FUNCTION sandbox_guard_port_approval() FROM PUBLIC;
CREATE TRIGGER port_approval_immutable BEFORE UPDATE OR DELETE ON instance_port_approvals
    FOR EACH ROW EXECUTE FUNCTION sandbox_guard_port_approval();

ALTER TABLE terminal_sessions ADD COLUMN port_approval_id uuid,
    ADD FOREIGN KEY (tenant_id,port_approval_id) REFERENCES instance_port_approvals(tenant_id,id);

-- NULL approval means PTY. Deny either purpose on a mismatch, even during
-- rolling upgrades where an older gateway still knows only the PTY function.
ALTER FUNCTION sandbox_admit_terminal_connect(uuid,uuid,uuid,uuid,uuid,bigint,uuid,uuid,uuid,text)
    RENAME TO sandbox_admit_interactive_v54;
DO $$
BEGIN
    IF to_regrole('sandbox_admission') IS NOT NULL THEN
        REVOKE EXECUTE ON FUNCTION sandbox_admit_interactive_v54(uuid,uuid,uuid,uuid,uuid,bigint,uuid,uuid,uuid,text)
            FROM sandbox_admission;
    END IF;
END $$;

CREATE FUNCTION sandbox_admit_terminal_connect(uuid,uuid,uuid,uuid,uuid,bigint,uuid,uuid,uuid,text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER STRICT SET search_path=pg_catalog AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.terminal_sessions
        WHERE tenant_id=public.sandbox_current_tenant_id() AND id=$3 AND port_approval_id IS NULL)
    THEN RETURN false; END IF;
    RETURN public.sandbox_admit_interactive_v54($1,$2,$3,$4,$5,$6,$7,$8,$9,$10);
END $$;
REVOKE ALL ON FUNCTION sandbox_admit_terminal_connect(uuid,uuid,uuid,uuid,uuid,bigint,uuid,uuid,uuid,text) FROM PUBLIC;

CREATE FUNCTION sandbox_admit_port_connect(uuid,uuid,uuid,uuid,uuid,bigint,uuid,uuid,uuid,text,integer,bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER STRICT SET search_path=pg_catalog AS $$
BEGIN
    -- Check immutable command arguments BEFORE recording any admission.
    -- A rejected or stale command must not consume another review.
    IF NOT EXISTS (
        SELECT 1 FROM public.terminal_sessions s JOIN public.instance_port_approvals a
          ON (a.tenant_id,a.id)=(s.tenant_id,s.port_approval_id)
        WHERE s.tenant_id=public.sandbox_current_tenant_id() AND s.id=$3
          AND (a.project_id,a.instance_id,a.principal_id)=(s.project_id,s.instance_id,s.principal_id)
          AND (a.runtime_generation,a.launch_id,a.pod_uid,a.cluster_epoch)=($6,$7,$8,$9)
          AND a.port=$11 AND floor(extract(epoch FROM s.expires_at)*1000)::bigint=$12
          AND a.approved_at<=s.issued_at AND a.expires_at>=s.expires_at AND a.revoked_at IS NULL
    ) THEN RETURN false; END IF;
    IF NOT public.sandbox_admit_interactive_v54($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
        THEN RETURN false; END IF;
    -- Re-read after all waits. Raising rolls back a newly recorded admission.
    IF NOT EXISTS (
        SELECT 1 FROM public.terminal_sessions s JOIN public.instance_port_approvals a
          ON (a.tenant_id,a.id)=(s.tenant_id,s.port_approval_id)
        WHERE s.tenant_id=public.sandbox_current_tenant_id() AND s.id=$3
          AND a.revoked_at IS NULL AND clock_timestamp()<s.supervisor_until
    ) THEN RAISE EXCEPTION 'expired port approval' USING ERRCODE='42501'; END IF;
    RETURN true;
END $$;
REVOKE ALL ON FUNCTION sandbox_admit_port_connect(uuid,uuid,uuid,uuid,uuid,bigint,uuid,uuid,uuid,text,integer,bigint) FROM PUBLIC;
