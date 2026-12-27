-- Preserve grant delegation and revocation semantics. No existing principal receives a new grant.
CREATE OR REPLACE FUNCTION sandbox_mutate_project_grant(actor uuid,project uuid,mutation text,grant_id uuid,target_principal uuid,delegated_action text,requested_expiry timestamptz,will_enable boolean,expected_version bigint)
RETURNS public.grants LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE tenant uuid:=public.sandbox_current_tenant_id();result public.grants;
BEGIN
    PERFORM public.sandbox_lock_identity_tenant(tenant);
    IF delegated_action IS NULL OR delegated_action NOT IN('instances:create','instances:read','instances:start','instances:stop','instances:restart','instances:renew','instances:delete','instances:hard_stop','workspaces:read','workspaces:manage_retention','workspaces:delete','operations:read','events:read','audit:read','capabilities:read','executions:create','executions:read','executions:cancel','executions:output:read','grants:read','grants:write','backups:create','backups:read','diagnoses:create','diagnoses:read','files:read','files:write','automations:read','automations:write') THEN
        RAISE EXCEPTION 'unsupported grant action' USING ERRCODE='P4000';END IF;
    IF mutation NOT IN('CREATE','UPDATE','REVOKE') THEN RAISE EXCEPTION 'unknown grant mutation' USING ERRCODE='P4000';END IF;
    IF mutation<>'CREATE' THEN
        SELECT g.* INTO result FROM public.grants g WHERE g.tenant_id=tenant AND g.project_id=project AND g.id=grant_id FOR UPDATE;
        IF NOT FOUND THEN RAISE EXCEPTION 'grant not found' USING ERRCODE='P4040';END IF;
        IF expected_version IS DISTINCT FROM result.version THEN RAISE EXCEPTION 'grant version mismatch' USING ERRCODE='P4120';END IF;
        IF (target_principal,delegated_action) IS DISTINCT FROM(result.principal_id,result.action) THEN
            RAISE EXCEPTION 'grant identity is immutable' USING ERRCODE='P4000';END IF;
    END IF;
    IF will_enable AND mutation<>'REVOKE' AND requested_expiry IS NOT NULL AND requested_expiry<=clock_timestamp() THEN
        RAISE EXCEPTION 'grant expiry must be in the future' USING ERRCODE='P4000';END IF;
    PERFORM public.sandbox_check_grant_delegation(actor,project,delegated_action,requested_expiry,will_enable AND mutation<>'REVOKE');
    IF NOT EXISTS(SELECT 1 FROM public.tenant_principals tp JOIN public.principals p ON p.id=tp.principal_id
        WHERE tp.tenant_id=tenant AND tp.principal_id=target_principal AND p.kind<>'SYSTEM') THEN
        RAISE EXCEPTION 'grant target not found' USING ERRCODE='P4040';END IF;
    IF mutation='CREATE' THEN
        IF EXISTS(SELECT 1 FROM public.grants g WHERE g.tenant_id=tenant AND g.project_id=project AND g.principal_id=target_principal AND g.action=delegated_action) THEN
            RAISE EXCEPTION 'grant already exists' USING ERRCODE='P4090';END IF;
        INSERT INTO public.grants(id,tenant_id,project_id,principal_id,action,enabled,expires_at)
        VALUES(grant_id,tenant,project,target_principal,delegated_action,will_enable,requested_expiry) RETURNING * INTO result;
    ELSE
        UPDATE public.grants SET enabled=will_enable AND mutation<>'REVOKE',expires_at=CASE WHEN mutation='REVOKE' THEN result.expires_at ELSE requested_expiry END,
            revoked_at=CASE WHEN mutation='REVOKE' THEN clock_timestamp() WHEN will_enable THEN NULL ELSE revoked_at END
        WHERE tenant_id=tenant AND id=grant_id RETURNING * INTO result;
    END IF;
    RETURN result;
END $$;

-- Only an explicit authenticated PATCH can create a delegation. Retention
-- alone, including all legacy rows, conveys no authority to delete data.
CREATE TABLE workspace_delete_delegations (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    project_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    version bigint NOT NULL CHECK(version>0),
    cluster_epoch uuid NOT NULL,
    attachment_generation bigint NOT NULL,
    volume_handle text NOT NULL CHECK(volume_handle<>''),
    retention_until timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    principal_id uuid NOT NULL REFERENCES principals(id),
    identity_issuer text NOT NULL,
    identity_subject text NOT NULL,
    identity_client_id text,
    principal_version bigint NOT NULL,
    binding_generation bigint NOT NULL,
    grant_versions jsonb NOT NULL CHECK(jsonb_typeof(grant_versions)='object' AND grant_versions<>'{}'::jsonb),
    UNIQUE(tenant_id,workspace_id,version),
    FOREIGN KEY(tenant_id,project_id,workspace_id) REFERENCES workspaces(tenant_id,project_id,id),
    CHECK(isfinite(retention_until) AND expires_at>retention_until AND expires_at<=retention_until+interval '24 hours')
);
ALTER TABLE workspace_delete_delegations ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_delete_delegations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON workspace_delete_delegations
 USING(tenant_id=sandbox_current_tenant_id()) WITH CHECK(tenant_id=sandbox_current_tenant_id());
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON workspace_delete_delegations
 FOR EACH ROW EXECUTE FUNCTION sandbox_prevent_audit_mutation();
REVOKE ALL ON workspace_delete_delegations FROM PUBLIC;

CREATE FUNCTION sandbox_reclamation_grants(t uuid,project uuid,actor uuid,expiry timestamptz)
RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
 SELECT jsonb_object_agg(g.id::text,g.version) FROM public.grants g
 WHERE t=public.sandbox_current_tenant_id() AND g.tenant_id=t AND g.principal_id=actor
   AND (g.project_id=project OR g.project_id IS NULL)
   AND g.action IN ('*','workspaces:read','workspaces:manage_retention','workspaces:delete')
   AND g.enabled AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at>=expiry)
 HAVING bool_or(g.action='*') OR count(DISTINCT g.action)=3
$$;
REVOKE ALL ON FUNCTION sandbox_reclamation_grants(uuid,uuid,uuid,timestamptz) FROM PUBLIC;

-- Check the same identity, grants, epoch and disk before accepting the
-- tombstone and again before dispatching any irreversible cloud mutation.
CREATE FUNCTION sandbox_reclamation_authorized(t uuid,workspace uuid,delegation uuid)
RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT coalesce(t=public.sandbox_current_tenant_id() AND EXISTS (
   SELECT 1 FROM public.workspace_delete_delegations d
   JOIN public.workspaces w ON (w.tenant_id,w.project_id,w.id)=(d.tenant_id,d.project_id,d.workspace_id)
   JOIN public.platform_configuration cfg ON cfg.singleton AND NOT cfg.safe_mode AND cfg.cluster_epoch=d.cluster_epoch
   JOIN public.tenants a ON a.id=t AND a.enabled
   JOIN public.projects p ON p.tenant_id=t AND p.id=d.project_id AND p.enabled
   WHERE d.id=delegation AND d.tenant_id=t AND d.workspace_id=workspace
     AND w.delete_authorization_ref=d.id::text AND w.retention_until=d.retention_until
     AND w.attachment_generation=d.attachment_generation AND w.csi_volume_id=d.volume_handle
     AND ((w.delete_requested_at IS NULL AND w.spec_version=d.version)
       OR (w.status='DELETING' AND w.active_operation_id=d.id AND w.spec_version=d.version+1))
     AND d.expires_at>clock_timestamp() AND public.sandbox_principal_enabled(d.principal_id)
     AND EXISTS(SELECT 1 FROM public.sandbox_resolve_identity(d.identity_issuer,d.identity_subject,d.identity_client_id) r
       WHERE r.enabled AND r.kind IN ('USER','SERVICE') AND r.principal_id=d.principal_id
        AND r.authz_version=d.principal_version AND r.binding_generation=d.binding_generation)
     AND public.sandbox_reclamation_grants(t,d.project_id,d.principal_id,d.expires_at) @> d.grant_versions
 ),false)
$$;
REVOKE ALL ON FUNCTION sandbox_reclamation_authorized(uuid,uuid,uuid) FROM PUBLIC;

-- As with operation_dispatch, the global timer index contains no payload.
-- Only owner functions access it. A hint can never authorize a mutation.
CREATE TABLE workspace_retention_dispatch (
    workspace_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    due_at timestamptz NOT NULL,
    eligible_at timestamptz NOT NULL,
    FOREIGN KEY(tenant_id,workspace_id) REFERENCES workspaces(tenant_id,id)
);
CREATE INDEX workspace_retention_next ON workspace_retention_dispatch(eligible_at,workspace_id);
REVOKE ALL ON workspace_retention_dispatch FROM PUBLIC;
CREATE FUNCTION sandbox_queue_workspace_retention() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF NEW.retention_until IS NULL OR NEW.delete_requested_at IS NOT NULL OR NEW.status IN ('DELETING','DELETED') THEN
   DELETE FROM public.workspace_retention_dispatch WHERE workspace_id=NEW.id AND tenant_id=NEW.tenant_id;
 ELSE
   INSERT INTO public.workspace_retention_dispatch(workspace_id,tenant_id,due_at,eligible_at)
   VALUES(NEW.id,NEW.tenant_id,NEW.retention_until,NEW.retention_until)
   ON CONFLICT(workspace_id) DO UPDATE SET due_at=excluded.due_at,eligible_at=excluded.eligible_at;
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION sandbox_queue_workspace_retention() FROM PUBLIC;
CREATE TRIGGER workspace_retention_schedule AFTER INSERT OR UPDATE OF retention_until,delete_authorization_ref,delete_requested_at
 ON workspaces FOR EACH ROW EXECUTE FUNCTION sandbox_queue_workspace_retention();

-- Lock the workspace before the dispatch row, like PATCH, start, backup,
-- restore and manual DELETE. A skipped or crashing claimant loses no work.
CREATE FUNCTION sandbox_accept_due_workspace() RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET lock_timeout='100ms' AS $$
DECLARE
 previous_tenant text:=current_setting('app.tenant_id',true);
 hint record; w public.workspaces%ROWTYPE; d public.workspace_delete_delegations%ROWTYPE;
 request uuid:=gen_random_uuid(); accepted boolean:=false; reason text; instant timestamptz;
BEGIN
 FOR hint IN SELECT * FROM public.workspace_retention_dispatch WHERE eligible_at<=statement_timestamp()
             ORDER BY eligible_at,workspace_id LIMIT 32 LOOP
   PERFORM set_config('app.tenant_id',hint.tenant_id::text,true);
   SELECT * INTO w FROM public.workspaces WHERE tenant_id=hint.tenant_id AND id=hint.workspace_id
     AND retention_until=hint.due_at AND delete_requested_at IS NULL FOR UPDATE SKIP LOCKED;
   IF NOT FOUND THEN CONTINUE; END IF;
   instant:=clock_timestamp();
   IF instant<w.retention_until OR NOT EXISTS(
     SELECT 1 FROM public.workspace_retention_dispatch q WHERE q.workspace_id=w.id
       AND q.tenant_id=w.tenant_id AND q.due_at=w.retention_until AND q.eligible_at<=instant
   ) THEN CONTINUE; END IF;
   SELECT * INTO d FROM public.workspace_delete_delegations
     WHERE tenant_id=w.tenant_id AND workspace_id=w.id AND version=w.spec_version
       AND id::text=w.delete_authorization_ref;
   reason:=CASE
     WHEN d.id IS NULL THEN 'NO_AUTHORIZATION'
     WHEN instant>=d.expires_at THEN 'AUTHORIZATION_EXPIRED'
     WHEN NOT public.sandbox_reclamation_authorized(w.tenant_id,w.id,d.id) THEN 'AUTHORIZATION_INACTIVE'
     WHEN w.status<>'AVAILABLE' OR w.active_operation_id IS NOT NULL
       OR NOT public.sandbox_workspace_writers_closed(w.tenant_id,w.id) THEN 'WORKSPACE_BLOCKED'
   END;
   IF reason IS NOT NULL THEN
     IF NOT EXISTS(SELECT 1 FROM public.domain_events WHERE tenant_id=w.tenant_id
         AND aggregate_id=w.id AND aggregate_version=w.spec_version AND event_type='workspace.retention.elapsed') THEN
       INSERT INTO public.domain_events(tenant_id,project_id,aggregate_id,aggregate_version,event_type,request_id,payload)
       VALUES(w.tenant_id,w.project_id,w.id,w.spec_version,'workspace.retention.elapsed',request,
              jsonb_build_object('reason',reason,'retention_until',w.retention_until));
     END IF;
     IF d.id IS NULL OR instant>=d.expires_at THEN
       DELETE FROM public.workspace_retention_dispatch WHERE workspace_id=w.id;
     ELSE
       UPDATE public.workspace_retention_dispatch SET eligible_at=least(instant+interval '30 seconds',d.expires_at)
       WHERE workspace_id=w.id;
     END IF;
     EXIT;
   END IF;
   INSERT INTO public.operations(id,tenant_id,project_id,workspace_id,kind,request,actor_principal_id,request_id,deadline)
   VALUES(d.id,w.tenant_id,w.project_id,w.id,'DELETE_WORKSPACE',
       jsonb_build_object('confirm_workspace_id',w.id,'automatic_reclamation',true),d.principal_id,request,instant+interval '24 hours');
   INSERT INTO public.workspace_delete_intents(operation_id,tenant_id,project_id,workspace_id,cluster_epoch,confirmed_workspace_id,accepted_version)
   VALUES(d.id,w.tenant_id,w.project_id,w.id,d.cluster_epoch,w.id,w.spec_version);
   UPDATE public.workspaces SET status='DELETING',spec_version=w.spec_version+1,
     active_operation_id=d.id,delete_requested_at=instant,updated_at=instant WHERE tenant_id=w.tenant_id AND id=w.id;
   UPDATE public.operations SET next_attempt_at=next_attempt_at WHERE tenant_id=w.tenant_id AND id=d.id;
   INSERT INTO public.audit_events(tenant_id,project_id,actor_principal_id,request_id,operation_id,resource_id,action,outcome,details)
   VALUES(w.tenant_id,w.project_id,d.principal_id,request,d.id,w.id,'workspaces:delete','ACCEPTED',
      jsonb_build_object('confirmed_workspace_id',w.id,'automatic_reclamation',true,'authorization_expires_at',d.expires_at));
   INSERT INTO public.domain_events(tenant_id,project_id,aggregate_id,aggregate_version,event_type,operation_id,request_id,payload)
   VALUES(w.tenant_id,w.project_id,w.id,w.spec_version+1,'workspace.delete.accepted',d.id,request,
      jsonb_build_object('status','DELETING','automatic_reclamation',true));
   IF NOT public.sandbox_reclamation_authorized(w.tenant_id,w.id,d.id)
      OR clock_timestamp()<w.retention_until OR NOT public.sandbox_workspace_writers_closed(w.tenant_id,w.id) THEN
     RAISE EXCEPTION 'reclamation authority changed during acceptance' USING ERRCODE='P4090';
   END IF;
   accepted:=true;
   EXIT;
 END LOOP;
 PERFORM set_config('app.tenant_id',coalesce(previous_tenant,''),true);
 RETURN accepted;
END $$;
REVOKE ALL ON FUNCTION sandbox_accept_due_workspace() FROM PUBLIC;


-- Manual operations carry an independent confirmation. Automatic ones must
-- retain their append-only binding even when the worker resumes after a crash.
CREATE FUNCTION sandbox_workspace_dispatch_allowed(t uuid,workspace uuid,operation uuid)
RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT coalesce(t=public.sandbox_current_tenant_id() AND EXISTS (
    SELECT 1 FROM public.workspace_delete_intents i
    JOIN public.operations o ON o.tenant_id=i.tenant_id AND o.id=i.operation_id AND o.workspace_id=i.workspace_id
    LEFT JOIN public.workspace_delete_delegations d ON d.tenant_id=i.tenant_id AND d.id=i.operation_id
    WHERE i.tenant_id=t AND i.workspace_id=workspace AND i.operation_id=operation
      AND CASE WHEN d.id IS NULL THEN NOT (o.request ? 'automatic_reclamation')
               ELSE d.principal_id=o.actor_principal_id AND d.version=i.accepted_version
                    AND public.sandbox_reclamation_authorized(t,workspace,operation) END
 ),false)
$$;
REVOKE ALL ON FUNCTION sandbox_workspace_dispatch_allowed(uuid,uuid,uuid) FROM PUBLIC;
