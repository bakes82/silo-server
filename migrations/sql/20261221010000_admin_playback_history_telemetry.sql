-- +goose Up
-- Optional playback history telemetry enrichments: exact buffering/stall
-- counters, startup error classification, termination reason/actor metadata,
-- and finalized viewer egress bytes. All columns are nullable so pre-upgrade
-- rows and sessions without telemetry remain distinguishable from zeros.
ALTER TABLE admin_playback_history
    ADD COLUMN rebuffer_count INTEGER
        CONSTRAINT admin_playback_history_rebuffer_count_nonneg CHECK (rebuffer_count IS NULL OR rebuffer_count >= 0),
    ADD COLUMN rebuffer_seconds DOUBLE PRECISION
        CONSTRAINT admin_playback_history_rebuffer_seconds_nonneg CHECK (rebuffer_seconds IS NULL OR rebuffer_seconds >= 0),
    ADD COLUMN startup_error_code TEXT,
    ADD COLUMN termination_reason TEXT,
    ADD COLUMN terminated_by TEXT,
    ADD COLUMN egress_bytes BIGINT
        CONSTRAINT admin_playback_history_egress_bytes_nonneg CHECK (egress_bytes IS NULL OR egress_bytes >= 0);

-- +goose Down
ALTER TABLE admin_playback_history
    DROP CONSTRAINT IF EXISTS admin_playback_history_egress_bytes_nonneg,
    DROP CONSTRAINT IF EXISTS admin_playback_history_rebuffer_seconds_nonneg,
    DROP CONSTRAINT IF EXISTS admin_playback_history_rebuffer_count_nonneg,
    DROP COLUMN IF EXISTS egress_bytes,
    DROP COLUMN IF EXISTS terminated_by,
    DROP COLUMN IF EXISTS termination_reason,
    DROP COLUMN IF EXISTS startup_error_code,
    DROP COLUMN IF EXISTS rebuffer_seconds,
    DROP COLUMN IF EXISTS rebuffer_count;
