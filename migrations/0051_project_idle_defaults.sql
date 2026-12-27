-- A project may supply a duration, never a stop delegation. No row is
-- equivalent to version 1 / disabled. First writers materialize it under lock.
CREATE TABLE project_idle_defaults (
    tenant_id uuid NOT NULL,
    project_id uuid NOT NULL,
    version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
    timeout_seconds bigint CHECK (timeout_seconds BETWEEN 1 AND 86399),
    PRIMARY KEY (tenant_id, project_id),
    FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id)
);
ALTER TABLE project_idle_defaults ENABLE ROW LEVEL SECURITY;
ALTER TABLE project_idle_defaults FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON project_idle_defaults
    USING (tenant_id=sandbox_current_tenant_id()) WITH CHECK (tenant_id=sandbox_current_tenant_id());
REVOKE ALL ON project_idle_defaults FROM PUBLIC;

-- Append once in the instance creation transaction. Never derive an old
-- instance's policy from a project's current settings during an upgrade.
CREATE TABLE instance_idle_origins (
    tenant_id uuid NOT NULL,
    project_id uuid NOT NULL,
    instance_id uuid NOT NULL,
    project_version bigint NOT NULL CHECK (project_version > 0),
    persistent_service boolean NOT NULL,
    timeout_seconds bigint CHECK (timeout_seconds BETWEEN 1 AND 86399),
    PRIMARY KEY (tenant_id, instance_id),
    FOREIGN KEY (tenant_id, project_id, instance_id) REFERENCES instances(tenant_id, project_id, id),
    CHECK (NOT persistent_service OR timeout_seconds IS NULL)
);
ALTER TABLE instance_idle_origins ENABLE ROW LEVEL SECURITY;
ALTER TABLE instance_idle_origins FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON instance_idle_origins
    USING (tenant_id=sandbox_current_tenant_id()) WITH CHECK (tenant_id=sandbox_current_tenant_id());
REVOKE ALL ON instance_idle_origins FROM PUBLIC;

ALTER TABLE instance_idle_policies ADD COLUMN project_default_version bigint
    CHECK (project_default_version IS NULL
           OR (project_default_version > 0 AND mode IN ('ENABLED','PAUSED')));
-- Even an older API writer cannot enable a service. A referenced default
-- must match the immutable version AND duration, never just the current project.
CREATE POLICY frozen_idle_source ON instance_idle_policies AS RESTRICTIVE
    USING (true) WITH CHECK (
        (mode <> 'ENABLED' OR (NOT EXISTS (
            SELECT 1 FROM instance_idle_origins o
            WHERE o.tenant_id=instance_idle_policies.tenant_id
              AND o.instance_id=instance_idle_policies.instance_id AND o.persistent_service)
        AND EXISTS (
            SELECT 1 FROM instances i JOIN template_versions t
              ON (t.tenant_id,t.id)=(i.tenant_id,i.template_version_id)
            WHERE i.tenant_id=instance_idle_policies.tenant_id AND i.id=instance_idle_policies.instance_id
              AND coalesce(t.capabilities->>'workload_profile','TASK')='TASK')))
        AND (project_default_version IS NULL OR EXISTS (
            SELECT 1 FROM instance_idle_origins o
            WHERE o.tenant_id=instance_idle_policies.tenant_id
              AND o.instance_id=instance_idle_policies.instance_id
              AND o.project_version=instance_idle_policies.project_default_version
              AND o.timeout_seconds=instance_idle_policies.timeout_seconds))
    );
