-- A position is a scheduling hint for one queue, never a claim. Keep this
-- table private like operation_dispatch; workers enter through their existing
-- role-specific SECURITY DEFINER wrappers.
CREATE TABLE operation_dispatch_scan_positions (
    queue_role text PRIMARY KEY CHECK (queue_role IN
        ('WORKER', 'GATEWAY', 'TERMINATION', 'VOLUME', 'BACKUP', 'FILE_TRANSFER')),
    after_eligible_at timestamptz,
    after_operation_id uuid,
    scan_until timestamptz,
    CHECK (num_nonnulls(after_eligible_at, after_operation_id, scan_until) IN (0, 3)),
    CHECK (after_eligible_at <= scan_until)
);
REVOKE ALL ON operation_dispatch_scan_positions FROM PUBLIC;
INSERT INTO operation_dispatch_scan_positions (queue_role)
VALUES ('WORKER'), ('GATEWAY'), ('TERMINATION'), ('VOLUME'), ('BACKUP'), ('FILE_TRANSFER');

CREATE OR REPLACE FUNCTION sandbox_claim_routed_operation(worker_id text, requested_role text)
RETURNS TABLE (tenant_id uuid, operation_id uuid, lease_token bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    previous_tenant text := current_setting('app.tenant_id', true);
    saved public.operation_dispatch_scan_positions%ROWTYPE;
    page_size CONSTANT integer := 64;
    page_number integer;
    seen integer;
    through_at timestamptz := clock_timestamp();
    start_at timestamptz := '-infinity';
    start_id uuid := '00000000-0000-0000-0000-000000000000';
    last_at timestamptz;
    last_id uuid;
    next_at timestamptz;
    next_id uuid;
    next_until timestamptz;
    candidate record;
    found_id uuid;
BEGIN
    IF worker_id IS NULL OR char_length(worker_id) NOT BETWEEN 1 AND 128
        OR requested_role IS NULL OR requested_role NOT IN
            ('WORKER', 'GATEWAY', 'TERMINATION', 'VOLUME', 'BACKUP', 'FILE_TRANSFER') THEN
        RAISE EXCEPTION 'invalid worker identity or queue role' USING ERRCODE = '22023';
    END IF;
    SELECT s.* INTO STRICT saved FROM public.operation_dispatch_scan_positions s
    WHERE s.queue_role = requested_role;
    <<pages>>
    FOR page_number IN 1..2 LOOP
        seen := 0;
        -- The role/due/id index seeks even with a generic plan. Keep the
        -- inclusive lower index bound for both pages; page two skips its
        -- boundary row. A deleted or rescheduled boundary needs no lookup.
        FOR candidate IN
            SELECT d.tenant_id, d.operation_id, d.eligible_at
            FROM public.operation_dispatch d
            WHERE d.queue_role = requested_role AND d.eligible_at <= through_at
              AND (d.eligible_at, d.operation_id) >= (start_at, start_id)
              AND (page_number = 1 OR (d.eligible_at, d.operation_id) <> (start_at, start_id))
            ORDER BY d.eligible_at, d.operation_id LIMIT page_size
        LOOP
            seen := seen + 1;
            last_at := candidate.eligible_at;
            last_id := candidate.operation_id;
            PERFORM set_config('app.tenant_id', candidate.tenant_id::text, true);
            SELECT o.id INTO found_id FROM public.operations o
            WHERE o.tenant_id = candidate.tenant_id AND o.id = candidate.operation_id
              AND CASE requested_role
                    WHEN 'FILE_TRANSFER' THEN o.kind = 'FILE_TRANSFER'
                    WHEN 'BACKUP' THEN o.kind = 'BACKUP'
                    WHEN 'VOLUME' THEN o.kind = 'DELETE_WORKSPACE'
                    WHEN 'GATEWAY' THEN o.kind = 'EXECUTE'
                    WHEN 'TERMINATION' THEN o.kind IN ('STOP', 'DELETE')
                        OR (o.kind = 'RESTART' AND o.restart_generation IS NULL)
                    ELSE o.kind NOT IN ('EXECUTE', 'STOP', 'DELETE', 'DELETE_WORKSPACE', 'BACKUP', 'FILE_TRANSFER')
                        AND (o.kind <> 'RESTART' OR o.restart_generation IS NOT NULL)
                  END
              AND o.status IN ('QUEUED', 'RUNNING', 'WAITING') AND o.next_attempt_at <= clock_timestamp()
              AND (o.lease_until IS NULL OR o.lease_until <= clock_timestamp())
              -- Recheck storage routing and the active epoch in this lock
              -- statement's snapshot. Stale hints count toward the page
              -- budget but confer no authority over old storage work.
              AND (requested_role NOT IN ('VOLUME', 'BACKUP') OR EXISTS (
                    SELECT 1
                    FROM public.operation_dispatch d
                    JOIN public.platform_configuration p ON p.singleton
                    WHERE d.operation_id = o.id AND d.tenant_id = o.tenant_id AND d.queue_role = requested_role
                      AND CASE requested_role WHEN 'VOLUME' THEN d.workspace_delete_epoch
                               ELSE d.backup_epoch END = p.cluster_epoch
                  ))
            FOR UPDATE OF o SKIP LOCKED;
            IF FOUND THEN
                -- Only the operation is locked, in the same operation-before-
                -- dispatch order as every normal operation update.
                RETURN QUERY UPDATE public.operations o
                    SET status = 'RUNNING', lease_owner = worker_id, lease_token = o.lease_token + 1,
                        lease_until = clock_timestamp() + interval '30 seconds', attempts = o.attempts + 1,
                        updated_at = clock_timestamp()
                    WHERE o.tenant_id = candidate.tenant_id AND o.id = found_id
                    RETURNING o.tenant_id, o.id, o.lease_token;
                EXIT pages;
            END IF;
        END LOOP;
        EXIT WHEN seen < page_size;
        IF page_number = 1 THEN
            -- Always revisit the oldest page. Other claims may have moved the
            -- old cursor behind it. Freeze the next page's horizon for the
            -- whole cycle so incoming work cannot indefinitely delay wrap.
            start_at := last_at;
            start_id := last_id;
            IF (saved.after_eligible_at, saved.after_operation_id) > (last_at, last_id) THEN
                start_at := saved.after_eligible_at;
                start_id := saved.after_operation_id;
            END IF;
            through_at := COALESCE(saved.scan_until, through_at);
        ELSE
            next_at := last_at;
            next_id := last_id;
            next_until := through_at;
        END IF;
    END LOOP pages;

    -- Only a full, unclaimable second page advances the position. A claim
    -- or reaching the end resets it. Ordinary claims and empty polls with
    -- no saved position take no cursor lock and perform no cursor write.
    IF (next_at, next_id, next_until) IS DISTINCT FROM
            (saved.after_eligible_at, saved.after_operation_id, saved.scan_until) THEN
        WITH available AS MATERIALIZED (
            SELECT s.queue_role FROM public.operation_dispatch_scan_positions s
            WHERE s.queue_role = requested_role
              AND (s.after_eligible_at, s.after_operation_id, s.scan_until) IS NOT DISTINCT FROM
                  (saved.after_eligible_at, saved.after_operation_id, saved.scan_until)
            FOR UPDATE SKIP LOCKED
        )
        UPDATE public.operation_dispatch_scan_positions s
        SET after_eligible_at = next_at, after_operation_id = next_id, scan_until = next_until
        FROM available a WHERE s.queue_role = a.queue_role;
    END IF;
    PERFORM set_config('app.tenant_id', COALESCE(previous_tenant, ''), true);
END;
$$;
