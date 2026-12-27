-- Store the explicit, revocable delegation separately from the legacy
-- instances.idle_timeout_seconds clock. Older workers see NULL on managed VMs.
CREATE TABLE instance_idle_policies (
    tenant_id uuid NOT NULL,
    project_id uuid NOT NULL,
    instance_id uuid NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    version bigint NOT NULL CHECK (version > 0),
    mode text NOT NULL CHECK (mode IN ('ENABLED','PAUSED','REVOKED','EXEMPT')),
    timeout_seconds bigint CHECK (timeout_seconds BETWEEN 1 AND 86400),
    enabled_at timestamptz,
    delegation_expires_at timestamptz,
    protected_until timestamptz,
    principal_id uuid REFERENCES principals(id),
    identity_issuer text,
    identity_subject text,
    identity_client_id text,
    principal_version bigint,
    binding_generation bigint,
    grant_versions jsonb,
    PRIMARY KEY (tenant_id, instance_id),
    FOREIGN KEY (tenant_id,project_id,instance_id) REFERENCES instances(tenant_id,project_id,id),
    CHECK ((mode IN ('ENABLED','PAUSED')) = (timeout_seconds IS NOT NULL)),
    CHECK (CASE WHEN mode='ENABLED' THEN
        num_nonnulls(enabled_at,delegation_expires_at,principal_id,identity_issuer,identity_subject,
                     identity_client_id,principal_version,binding_generation,grant_versions)=9
        AND delegation_expires_at > enabled_at
        AND delegation_expires_at <= enabled_at + interval '24 hours'
        AND (protected_until IS NULL OR protected_until <= delegation_expires_at)
        AND jsonb_typeof(grant_versions)='object'
    ELSE num_nonnulls(enabled_at,delegation_expires_at,principal_id,identity_issuer,
                      identity_subject,identity_client_id,principal_version,binding_generation,grant_versions)=0 END)
);
ALTER TABLE instance_idle_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE instance_idle_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON instance_idle_policies
    USING (tenant_id=sandbox_current_tenant_id()) WITH CHECK (tenant_id=sandbox_current_tenant_id());
REVOKE ALL ON instance_idle_policies FROM PUBLIC;

-- Freeze only grants that cover the entire requested delegation. A replacement
-- grant or a disabled and subsequently re-enabled grant cannot revive it.
CREATE FUNCTION sandbox_idle_grant_versions(t uuid, project uuid, actor uuid, expiry timestamptz)
RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
    SELECT jsonb_object_agg(g.id::text,g.version)
    FROM public.grants g WHERE t=public.sandbox_current_tenant_id() AND g.tenant_id=t
      AND (g.project_id=project OR g.project_id IS NULL) AND g.principal_id=actor
      AND g.action IN ('*','automations:write','instances:stop','instances:hard_stop')
      AND g.enabled AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at>=expiry)
    HAVING bool_or(g.action='*') OR count(DISTINCT g.action)=3
$$;
REVOKE ALL ON FUNCTION sandbox_idle_grant_versions(uuid,uuid,uuid,timestamptz) FROM PUBLIC;

CREATE FUNCTION sandbox_idle_authorized(t uuid, target uuid) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT t=public.sandbox_current_tenant_id() AND EXISTS (
        SELECT 1 FROM public.instance_idle_policies d
        JOIN public.instances i ON (i.tenant_id,i.id,i.runtime_generation)=(d.tenant_id,d.instance_id,d.generation)
        JOIN public.platform_configuration c ON c.singleton AND NOT c.safe_mode AND c.cluster_epoch=i.cluster_epoch
        JOIN public.projects p ON (p.tenant_id,p.id)=(d.tenant_id,d.project_id)
        JOIN public.tenants a ON a.id=d.tenant_id
        WHERE d.tenant_id=t AND d.instance_id=target AND d.mode='ENABLED' AND p.enabled AND a.enabled
          AND d.delegation_expires_at>clock_timestamp() AND d.delegation_expires_at<=i.compute_lease_expires_at
          AND public.sandbox_principal_enabled(d.principal_id)
          AND EXISTS (SELECT 1 FROM public.sandbox_resolve_identity(d.identity_issuer,d.identity_subject,d.identity_client_id) r
              WHERE r.enabled AND r.kind IN ('USER','SERVICE') AND r.principal_id=d.principal_id
                AND r.authz_version=d.principal_version AND r.binding_generation=d.binding_generation)
          AND public.sandbox_idle_grant_versions(t,d.project_id,d.principal_id,d.delegation_expires_at) @> d.grant_versions
    )
$$;
REVOKE ALL ON FUNCTION sandbox_idle_authorized(uuid,uuid) FROM PUBLIC;

-- The existing AFTER trigger also fires on the policy writer's explicit
-- idle_timeout_seconds=NULL update. It maintains only a scheduling hint.
CREATE OR REPLACE FUNCTION sandbox_update_instance_timer() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE idle_deadline timestamptz; policy public.instance_idle_policies%ROWTYPE;
BEGIN
    IF NEW.desired_state='RUNNING' AND NEW.stop_accepted_at IS NULL THEN
        IF NOT NEW.slot_held AND NEW.idle_since IS NOT NULL THEN
            SELECT * INTO policy FROM public.instance_idle_policies
                WHERE tenant_id=NEW.tenant_id AND instance_id=NEW.id;
            IF FOUND THEN
                IF policy.mode='ENABLED' AND policy.generation=NEW.runtime_generation THEN
                    idle_deadline:=greatest(policy.protected_until,
                        greatest(NEW.idle_since,policy.enabled_at)+make_interval(secs=>policy.timeout_seconds::double precision));
                    IF idle_deadline>=policy.delegation_expires_at THEN idle_deadline:=NULL; END IF;
                END IF;
            ELSIF NEW.idle_timeout_seconds IS NOT NULL THEN
                idle_deadline:=NEW.idle_since+make_interval(secs=>NEW.idle_timeout_seconds::double precision);
            END IF;
        END IF;
        INSERT INTO public.instance_timers(instance_id,tenant_id,due_at)
        VALUES(NEW.id,NEW.tenant_id,least(NEW.compute_lease_expires_at,idle_deadline))
        ON CONFLICT(instance_id) DO UPDATE SET due_at=EXCLUDED.due_at;
    ELSE
        DELETE FROM public.instance_timers WHERE instance_id=NEW.id;
    END IF;
    RETURN NEW;
END $$;
