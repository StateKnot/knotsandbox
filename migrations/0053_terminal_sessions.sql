-- A ticket never reserves the activity slot. Only redemption does, in the
-- same transaction as the instance fence. Never store terminal bytes or tokens.
CREATE TABLE terminal_sessions (
    tenant_id uuid NOT NULL,
    project_id uuid NOT NULL,
    instance_id uuid NOT NULL,
    id uuid NOT NULL,
    principal_id uuid NOT NULL REFERENCES principals(id),
    identity_issuer text NOT NULL,
    identity_subject text NOT NULL,
    identity_client_id text,
    principal_version bigint NOT NULL,
    binding_generation bigint NOT NULL,
    grant_versions jsonb NOT NULL CHECK (jsonb_typeof(grant_versions)='object' AND grant_versions <> '{}'::jsonb),
    instance_version bigint NOT NULL CHECK(instance_version>0),
    runtime_generation bigint NOT NULL CHECK(runtime_generation>0),
    launch_id uuid NOT NULL,
    pod_uid uuid NOT NULL,
    cluster_epoch uuid NOT NULL,
    issued_at timestamptz NOT NULL,
    ticket_expires_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    ticket_hash text CHECK(ticket_hash ~ '^[0-9a-f]{64}$'),
    dispatch_attempt_id uuid UNIQUE,
    redeemed_at timestamptz,
    supervisor_until timestamptz,
    interrupted_at timestamptz,
    CHECK ((dispatch_attempt_id IS NULL) = (supervisor_until IS NULL)),
    CHECK (supervisor_until>redeemed_at AND supervisor_until<=expires_at),
    CHECK (interrupted_at IS NULL OR (redeemed_at IS NOT NULL AND interrupted_at>=redeemed_at)),
    termination_proof_id uuid REFERENCES termination_cleanup_receipts(proof_id),
    CHECK (termination_proof_id IS NULL OR dispatch_attempt_id IS NOT NULL),
    FOREIGN KEY (tenant_id,termination_proof_id,instance_id,runtime_generation,launch_id,pod_uid,cluster_epoch)
        REFERENCES local_termination_proofs(tenant_id,id,instance_id,generation,launch_id,pod_uid,cluster_epoch),
    PRIMARY KEY (tenant_id,id),
    FOREIGN KEY (tenant_id,project_id,instance_id) REFERENCES instances(tenant_id,project_id,id),
    CHECK (issued_at<ticket_expires_at AND ticket_expires_at<=issued_at+interval '30 seconds'
        AND ticket_expires_at<=expires_at AND expires_at<=issued_at+interval '1 hour'),
    CHECK ((ticket_hash IS NOT NULL AND dispatch_attempt_id IS NULL AND redeemed_at IS NULL)
        OR (ticket_hash IS NULL AND dispatch_attempt_id IS NOT NULL AND redeemed_at IS NOT NULL
            AND redeemed_at>=issued_at AND redeemed_at<ticket_expires_at))
);
CREATE UNIQUE INDEX terminal_one_active ON terminal_sessions(tenant_id,instance_id)
    WHERE dispatch_attempt_id IS NOT NULL AND termination_proof_id IS NULL;
ALTER TABLE terminal_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE terminal_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON terminal_sessions
    USING (tenant_id=sandbox_current_tenant_id()) WITH CHECK (tenant_id=sandbox_current_tenant_id());
REVOKE ALL ON terminal_sessions FROM PUBLIC;

-- Extend the existing scheduling hint, including on a later compute renewal.
-- The worker must still check the current terminal and launch under both locks.
CREATE OR REPLACE FUNCTION sandbox_update_instance_timer() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE idle_deadline timestamptz; terminal_deadline timestamptz; policy public.instance_idle_policies%ROWTYPE;
BEGIN
    IF NEW.desired_state='RUNNING' AND NEW.stop_accepted_at IS NULL THEN
        IF NEW.slot_held AND NEW.activity_kind='TERMINAL' THEN
            SELECT least(s.interrupted_at,s.supervisor_until,s.expires_at) INTO terminal_deadline FROM public.terminal_sessions s
                WHERE s.tenant_id=NEW.tenant_id AND s.instance_id=NEW.id AND s.id=NEW.activity_id
                  AND s.dispatch_attempt_id IS NOT NULL AND s.termination_proof_id IS NULL;
        ELSIF NOT NEW.slot_held AND NEW.idle_since IS NOT NULL THEN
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
        VALUES(NEW.id,NEW.tenant_id,least(NEW.compute_lease_expires_at,idle_deadline,terminal_deadline))
        ON CONFLICT(instance_id) DO UPDATE SET due_at=EXCLUDED.due_at;
    ELSE
        DELETE FROM public.instance_timers WHERE instance_id=NEW.id;
    END IF;
    RETURN NEW;
END $$;
