-- Internal callers before the HTTP gateway had no idempotency key.
-- A repeated POST must never return the bearer secret or mint a second ticket.
ALTER TABLE terminal_sessions ADD COLUMN request_key_hash bytea
    CHECK (octet_length(request_key_hash) = 32);
CREATE UNIQUE INDEX terminal_one_ticket_per_request
    ON terminal_sessions(tenant_id,principal_id,instance_id,request_key_hash)
    WHERE request_key_hash IS NOT NULL;
CREATE INDEX terminal_ticket_window ON terminal_sessions(tenant_id,instance_id,ticket_expires_at)
    WHERE dispatch_attempt_id IS NULL;

-- Preserve 0054 proof requirements. Check terminal exit before touching
-- execution tables, which the separate terminal login cannot read.
CREATE OR REPLACE FUNCTION sandbox_guard_runtime_release() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE selected_proof uuid;expected_instance uuid;expected_generation bigint;expected_launch uuid;expected_pod uuid;expected_epoch uuid;
BEGIN
    IF pg_has_role(current_user,(SELECT relowner FROM pg_class WHERE oid=TG_RELID),'MEMBER') THEN RETURN NEW;END IF;
    IF TG_TABLE_NAME='instances' THEN
        IF NOT ((OLD.slot_held AND NOT NEW.slot_held) OR (NEW.observed_state='STOPPED' AND OLD.observed_state<>'STOPPED')) THEN RETURN NEW;END IF;
        -- A terminal command may exit nonzero. Only a confirmed process exit
        -- can release this slot. This cannot stop a VM or release its workspace.
        IF current_user IN ('sandbox_app','sandbox_terminal') AND OLD.activity_kind='TERMINAL'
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
        IF current_user='sandbox_terminal' THEN
            RAISE EXCEPTION 'terminal cannot release another activity or an unverified exit' USING ERRCODE='42501';
        END IF;
        -- A completed platform runner may free its activity slot without claiming
        -- whole-VM termination. The independent gateway evidence guard still applies.
        IF OLD.slot_held AND NOT NEW.slot_held AND NEW.observed_state<>'STOPPED'
           AND OLD.activity_kind='EXECUTION' AND EXISTS(SELECT 1 FROM public.executions e
             WHERE e.tenant_id=OLD.tenant_id AND e.id=OLD.activity_id AND e.instance_id=OLD.id
               AND e.runtime_generation=OLD.runtime_generation AND e.launch_id=OLD.launch_id
               AND NOT e.slot_held AND e.activity_completion_kind='EXEC_PROCESS_EXITED'
               AND e.exec_process_exit_code=0 AND e.termination_status='NOT_REQUESTED') THEN RETURN NEW;END IF;
        IF OLD.slot_held AND NOT NEW.slot_held AND NEW.observed_state<>'STOPPED' AND OLD.activity_kind='FILE_WRITE' AND EXISTS(SELECT 1 FROM public.file_transfers f WHERE f.tenant_id=OLD.tenant_id AND f.id=OLD.activity_id AND f.instance_id=OLD.id AND(f.runtime_generation,f.launch_id,f.pod_uid,f.cluster_epoch)=(OLD.runtime_generation,OLD.launch_id,OLD.pod_uid,OLD.cluster_epoch) AND NOT f.slot_held AND f.process_status='EXITED' AND f.process_exit_code=0 AND f.exec_admission_uid IS NOT NULL) THEN RETURN NEW;END IF;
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
