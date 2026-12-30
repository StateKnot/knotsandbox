-- A local wall clock is always explicit. Keep all ONCE/UTC/EVENT shapes
-- and the UTC expression limit. Historical automations need no rewrite.
ALTER TABLE automations
    DROP CONSTRAINT automations_trigger_kind_check,
    -- 0039's first multi-column constraint enforces emitted_runs <=
    -- run_budget. Only the second constraint describes the trigger shape.
    DROP CONSTRAINT automations_check1,
    DROP CONSTRAINT automations_cron_expression_check,
    ADD CONSTRAINT automations_trigger_kind_check CHECK (trigger_kind IN ('ONCE','CRON_UTC','CRON_LOCAL','EVENT')),
    ADD CONSTRAINT automations_trigger_shape CHECK (
        (trigger_kind='ONCE' AND scheduled_at IS NOT NULL AND cron_expression IS NULL AND event_type IS NULL AND event_aggregate_id IS NULL)
        OR (trigger_kind IN ('CRON_UTC','CRON_LOCAL') AND scheduled_at IS NULL AND cron_expression IS NOT NULL AND event_type IS NULL AND event_aggregate_id IS NULL)
        OR (trigger_kind='EVENT' AND scheduled_at IS NULL AND cron_expression IS NULL AND event_type IS NOT NULL AND event_aggregate_id IS NOT NULL AND next_due_at IS NULL)),
    ADD CONSTRAINT automations_cron_expression_check CHECK (
        CASE WHEN trigger_kind='CRON_LOCAL' THEN
            cron_expression COLLATE "C" ~ '^TZ=[A-Za-z0-9_+/-]{1,64} 0 '
            AND octet_length(substr(cron_expression,strpos(cron_expression,' ')+1)) BETWEEN 7 AND 128
        ELSE cron_expression IS NULL OR octet_length(cron_expression) BETWEEN 7 AND 128 END);
