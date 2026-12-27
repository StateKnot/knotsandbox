-- A review identifies an API-server CONNECT, not a user-provided session token.
-- Keep admitted, exited and VM-terminated states distinct during rolling upgrades.
ALTER TABLE terminal_sessions
    ADD COLUMN exec_admission_uid uuid UNIQUE,
    ADD COLUMN exec_admitted_at timestamptz,
    ADD COLUMN process_exited_at timestamptz,
    ADD COLUMN process_exit_code integer,
    ADD CHECK ((exec_admission_uid IS NULL)=(exec_admitted_at IS NULL)),
    ADD CHECK (exec_admission_uid IS NULL OR (
        exec_admission_uid <> '00000000-0000-0000-0000-000000000000'::uuid
        AND redeemed_at IS NOT NULL AND exec_admitted_at>=redeemed_at
        AND exec_admitted_at<supervisor_until)),
    ADD CHECK ((process_exited_at IS NULL)=(process_exit_code IS NULL)),
    ADD CHECK (process_exited_at IS NULL OR (
        exec_admitted_at IS NOT NULL AND process_exited_at>=exec_admitted_at
        AND process_exited_at<supervisor_until AND process_exit_code BETWEEN 0 AND 255
        AND interrupted_at IS NULL AND termination_proof_id IS NULL));

DROP INDEX terminal_one_active;
CREATE UNIQUE INDEX terminal_one_active ON terminal_sessions(tenant_id,instance_id)
    WHERE dispatch_attempt_id IS NOT NULL AND termination_proof_id IS NULL AND process_exited_at IS NULL;

-- Use the transaction's tenant under forced RLS. Only the admission service
-- can call this function. It has no access to ticket hashes or identity fields.
CREATE FUNCTION sandbox_admit_terminal_connect(
    requested_project uuid, requested_instance uuid, requested_session uuid,
    requested_attempt uuid, review_uid uuid, observed_generation bigint,
    observed_launch uuid, observed_pod uuid, observed_epoch uuid, observed_namespace text
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER STRICT SET search_path=pg_catalog AS $$
DECLARE
    tenant uuid := public.sandbox_current_tenant_id();
    deadline timestamptz;
    prior uuid;
BEGIN
    IF tenant IS NULL OR review_uid='00000000-0000-0000-0000-000000000000'::uuid THEN
        RETURN false;
    END IF;
    -- Match the lock order used for redemption, stop, heartbeat and exit.
    PERFORM 1 FROM public.workspaces w JOIN public.instances i
        ON (w.tenant_id,w.id)=(i.tenant_id,i.workspace_id)
        WHERE i.tenant_id=tenant AND i.project_id=requested_project AND i.id=requested_instance
        FOR UPDATE OF w;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM 1 FROM public.instances WHERE tenant_id=tenant AND id=requested_instance FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT exec_admission_uid,supervisor_until INTO prior,deadline FROM public.terminal_sessions
        WHERE tenant_id=tenant AND project_id=requested_project AND instance_id=requested_instance
          AND id=requested_session AND dispatch_attempt_id=requested_attempt
        FOR UPDATE;
    IF NOT FOUND OR (prior IS NOT NULL AND prior<>review_uid) THEN RETURN false; END IF;

    -- Re-read mutable facts after the locks. Neither a retry nor a fresh
    -- connection may outlive any part of the original authorization.
    IF NOT EXISTS (
        SELECT 1 FROM public.terminal_sessions s
        JOIN public.instances i ON (i.tenant_id,i.project_id,i.id)=(s.tenant_id,s.project_id,s.instance_id)
        JOIN public.workspaces w ON (w.tenant_id,w.id)=(i.tenant_id,i.workspace_id)
        JOIN public.projects p ON p.tenant_id=i.tenant_id AND p.id=i.project_id AND p.enabled
        JOIN public.tenants t ON t.id=p.tenant_id AND t.enabled
        JOIN public.platform_configuration c ON c.singleton AND NOT c.safe_mode AND c.cluster_epoch=i.cluster_epoch
        JOIN public.template_versions v ON v.tenant_id=i.tenant_id AND v.id=i.template_version_id AND v.status='APPROVED'
        JOIN public.security_policy_versions k ON k.tenant_id=i.tenant_id AND k.id=i.security_policy_version_id AND k.status='APPROVED'
        JOIN public.sandbox_instance_certification(tenant,requested_instance) cert
          ON cert.assigned AND cert.valid_until>=i.compute_lease_expires_at
        JOIN LATERAL public.sandbox_resolve_identity(s.identity_issuer,s.identity_subject,s.identity_client_id) r
          ON r.enabled AND r.kind IN ('USER','SERVICE')
          AND (r.principal_id,r.authz_version,r.binding_generation)=(s.principal_id,s.principal_version,s.binding_generation)
        WHERE s.tenant_id=tenant AND s.id=requested_session
          AND s.interrupted_at IS NULL AND s.process_exited_at IS NULL AND s.termination_proof_id IS NULL
          AND s.expires_at<=i.compute_lease_expires_at AND clock_timestamp()>=s.redeemed_at
          AND i.desired_state='RUNNING' AND i.observed_state='RUNNING'
          AND i.active_operation_id IS NULL AND i.stop_accepted_at IS NULL
          AND i.slot_held AND i.activity_kind='TERMINAL' AND i.activity_id=s.id AND i.activity_generation=i.runtime_generation
          AND i.namespace=observed_namespace AND p.runtime_namespace=i.namespace
          AND i.pod_name='sbx-ws-'||i.workspace_id::text AND w.namespace=i.namespace
          AND w.status='IN_USE' AND w.active_operation_id IS NULL AND w.delete_requested_at IS NULL
          AND (i.runtime_generation,i.launch_id,i.pod_uid,i.cluster_epoch)
              =(observed_generation,observed_launch,observed_pod,observed_epoch)
          AND (s.runtime_generation,s.launch_id,s.pod_uid,s.cluster_epoch)
              =(i.runtime_generation,i.launch_id,i.pod_uid,i.cluster_epoch)
          AND (i.ready_generation,i.ready_launch_id,i.ready_pod_uid,i.ready_cluster_epoch)
              =(i.runtime_generation,i.launch_id,i.pod_uid,i.cluster_epoch)
          AND i.ready_observed_at BETWEEN i.compute_lease_started_at AND clock_timestamp()
          AND (SELECT count(*)=count(g.id)
                 AND bool_or(g.action IN ('*','sessions:create'))
                 AND bool_or(g.action IN ('*','instances:hard_stop'))
               FROM jsonb_each_text(s.grant_versions) snapshot
               LEFT JOIN public.grants g ON g.tenant_id=s.tenant_id AND g.id=snapshot.key::uuid
                 AND g.version=snapshot.value::bigint AND g.enabled AND g.revoked_at IS NULL
                 AND g.principal_id=s.principal_id AND (g.project_id=s.project_id OR g.project_id IS NULL)
                 AND (g.expires_at IS NULL OR g.expires_at>=s.expires_at))
    ) OR clock_timestamp()>=deadline THEN RETURN false; END IF;
    IF prior IS NULL THEN
        UPDATE public.terminal_sessions SET exec_admission_uid=review_uid,exec_admitted_at=clock_timestamp()
            WHERE tenant_id=tenant AND id=requested_session AND exec_admission_uid IS NULL;
        IF NOT FOUND THEN RETURN false; END IF;
    END IF;
    RETURN clock_timestamp()<deadline;
END $$;
REVOKE ALL ON FUNCTION sandbox_admit_terminal_connect(uuid,uuid,uuid,uuid,uuid,bigint,uuid,uuid,uuid,text) FROM PUBLIC;

-- Retain migration 0036's runtime release guard and every existing proof
-- requirement. Add only the terminal process-exit case for a running VM.
CREATE OR REPLACE FUNCTION sandbox_guard_runtime_release() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE selected_proof uuid;expected_instance uuid;expected_generation bigint;expected_launch uuid;expected_pod uuid;expected_epoch uuid;
BEGIN
    IF pg_has_role(current_user,(SELECT relowner FROM pg_class WHERE oid=TG_RELID),'MEMBER') THEN RETURN NEW;END IF;
    IF TG_TABLE_NAME='instances' THEN
        IF NOT ((OLD.slot_held AND NOT NEW.slot_held) OR (NEW.observed_state='STOPPED' AND OLD.observed_state<>'STOPPED')) THEN RETURN NEW;END IF;
        -- A completed platform runner may free its activity slot without claiming
        -- whole-VM termination. The independent gateway evidence guard still applies.
        IF OLD.slot_held AND NOT NEW.slot_held AND NEW.observed_state<>'STOPPED'
           AND OLD.activity_kind='EXECUTION' AND EXISTS(SELECT 1 FROM public.executions e
             WHERE e.tenant_id=OLD.tenant_id AND e.id=OLD.activity_id AND e.instance_id=OLD.id
               AND e.runtime_generation=OLD.runtime_generation AND e.launch_id=OLD.launch_id
               AND NOT e.slot_held AND e.activity_completion_kind='EXEC_PROCESS_EXITED'
               AND e.exec_process_exit_code=0 AND e.termination_status='NOT_REQUESTED') THEN RETURN NEW;END IF;
        IF OLD.slot_held AND NOT NEW.slot_held AND NEW.observed_state<>'STOPPED' AND OLD.activity_kind='FILE_WRITE' AND EXISTS(SELECT 1 FROM public.file_transfers f WHERE f.tenant_id=OLD.tenant_id AND f.id=OLD.activity_id AND f.instance_id=OLD.id AND(f.runtime_generation,f.launch_id,f.pod_uid,f.cluster_epoch)=(OLD.runtime_generation,OLD.launch_id,OLD.pod_uid,OLD.cluster_epoch) AND NOT f.slot_held AND f.process_status='EXITED' AND f.process_exit_code=0 AND f.exec_admission_uid IS NOT NULL) THEN RETURN NEW;END IF;
        -- A terminal command may exit nonzero. Only a confirmed process exit
        -- can release this slot. This cannot stop a VM or release its workspace.
        IF current_user='sandbox_app' AND OLD.activity_kind='TERMINAL'
          AND OLD.slot_held AND NOT NEW.slot_held AND OLD.activity_generation=OLD.runtime_generation
          AND OLD.observed_state='RUNNING' AND NEW.observed_state='RUNNING'
          AND OLD.desired_state='RUNNING' AND NEW.desired_state='RUNNING'
          AND OLD.active_operation_id IS NULL AND NEW.active_operation_id IS NULL
          AND OLD.stop_accepted_at IS NULL AND NEW.stop_accepted_at IS NULL
          AND (NEW.runtime_generation,NEW.launch_id,NEW.pod_uid,NEW.cluster_epoch,NEW.compute_lease_id,NEW.compute_lease_expires_at)
             =(OLD.runtime_generation,OLD.launch_id,OLD.pod_uid,OLD.cluster_epoch,OLD.compute_lease_id,OLD.compute_lease_expires_at)
        THEN
            IF EXISTS (SELECT 1 FROM public.terminal_sessions s
              WHERE (s.tenant_id,s.project_id,s.instance_id,s.id)=(OLD.tenant_id,OLD.project_id,OLD.id,OLD.activity_id)
                AND (s.runtime_generation,s.launch_id,s.pod_uid,s.cluster_epoch)
                    =(OLD.runtime_generation,OLD.launch_id,OLD.pod_uid,OLD.cluster_epoch)
                AND s.exec_admission_uid IS NOT NULL AND s.process_exited_at IS NOT NULL
                AND s.interrupted_at IS NULL AND s.termination_proof_id IS NULL
                AND s.supervisor_until>clock_timestamp()) THEN RETURN NEW; END IF;
        END IF;
        selected_proof:=NEW.last_termination_proof_id;expected_instance:=OLD.id;expected_generation:=OLD.runtime_generation;
        expected_launch:=OLD.launch_id;expected_pod:=OLD.pod_uid;expected_epoch:=OLD.cluster_epoch;
    ELSE
        IF NEW.status<>'AVAILABLE' OR OLD.status='AVAILABLE' THEN RETURN NEW;END IF;
        SELECT i.last_termination_proof_id,i.id,i.runtime_generation,i.launch_id,i.pod_uid,i.cluster_epoch
          INTO selected_proof,expected_instance,expected_generation,expected_launch,expected_pod,expected_epoch
          FROM public.instances i WHERE i.tenant_id=NEW.tenant_id AND i.workspace_id=NEW.id
          ORDER BY i.created_at DESC LIMIT 1;
    END IF;
    IF current_user<>'sandbox_termination' THEN RAISE EXCEPTION 'only termination controller may release runtime resources' USING ERRCODE='42501';END IF;
    IF selected_proof IS NULL THEN RAISE EXCEPTION 'termination proof required' USING ERRCODE='42501';END IF;
    IF NOT EXISTS(
       SELECT 1 FROM public.local_termination_proofs p JOIN public.termination_cleanup_receipts c ON c.tenant_id=p.tenant_id AND c.proof_id=p.id
       WHERE p.tenant_id=NEW.tenant_id AND p.id=selected_proof AND p.instance_id=expected_instance
         AND p.generation=expected_generation AND p.launch_id=expected_launch AND p.pod_uid=expected_pod AND p.cluster_epoch=expected_epoch) THEN
        RAISE EXCEPTION 'runtime release requires exact trusted termination and cleanup' USING ERRCODE='42501';END IF;
    RETURN NEW;
END $$;
