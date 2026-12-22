-- +goose Up
CREATE INDEX IF NOT EXISTS invite_codes_access_group_id_idx
    ON invite_codes (access_group_id)
    WHERE access_group_id IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS invite_codes_access_group_id_idx;
