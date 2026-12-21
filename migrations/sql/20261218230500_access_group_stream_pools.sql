-- +goose Up
-- Group-wide concurrent stream and video transcode ceilings shared across all
-- members of an access group. 0 disables the group-level pool cap.
ALTER TABLE access_groups
    ADD COLUMN group_max_streams INTEGER NOT NULL DEFAULT 0
        CONSTRAINT access_groups_group_max_streams_nonneg CHECK (group_max_streams >= 0),
    ADD COLUMN group_max_transcodes INTEGER NOT NULL DEFAULT 0
        CONSTRAINT access_groups_group_max_transcodes_nonneg CHECK (group_max_transcodes >= 0),
    ADD CONSTRAINT access_groups_max_streams_within_group
        CHECK (group_max_streams = 0 OR max_streams <= group_max_streams),
    ADD CONSTRAINT access_groups_max_transcodes_within_group
        CHECK (group_max_transcodes = 0 OR max_transcodes <= group_max_transcodes);

-- +goose Down
ALTER TABLE access_groups
    DROP CONSTRAINT IF EXISTS access_groups_max_transcodes_within_group,
    DROP CONSTRAINT IF EXISTS access_groups_max_streams_within_group,
    DROP COLUMN group_max_transcodes,
    DROP COLUMN group_max_streams;
