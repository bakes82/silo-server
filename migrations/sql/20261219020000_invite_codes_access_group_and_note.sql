-- +goose Up
ALTER TABLE invite_codes
    ADD COLUMN access_group_id BIGINT REFERENCES access_groups(id) ON DELETE SET NULL,
    ADD COLUMN note TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE invite_codes
    DROP COLUMN note,
    DROP COLUMN access_group_id;
