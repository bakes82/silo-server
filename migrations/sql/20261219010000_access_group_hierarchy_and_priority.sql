-- +goose Up
-- 1-level access group hierarchy (parent_group_id) for nested sub-pools, plus
-- numeric stream priority and shared-pool eviction policy for VIP preemption.
ALTER TABLE access_groups
    ADD COLUMN parent_group_id BIGINT REFERENCES access_groups(id) ON DELETE RESTRICT,
    ADD COLUMN stream_priority INTEGER NOT NULL DEFAULT 0
        CONSTRAINT access_groups_stream_priority_nonneg CHECK (stream_priority >= 0),
    ADD COLUMN group_eviction_policy TEXT NOT NULL DEFAULT 'none'
        CONSTRAINT access_groups_group_eviction_policy_valid CHECK (
            group_eviction_policy IN (
                'none',
                'longest_remaining',
                'shortest_remaining',
                'newest_started',
                'oldest_started'
            )
        ),
    ADD COLUMN group_evict_paused_first BOOLEAN NOT NULL DEFAULT true,
    ADD CONSTRAINT access_groups_parent_not_self CHECK (parent_group_id IS NULL OR parent_group_id <> id),
    ADD CONSTRAINT access_groups_child_not_default CHECK (NOT (is_default AND parent_group_id IS NOT NULL));

CREATE INDEX access_groups_parent_group_id_idx
    ON access_groups(parent_group_id)
    WHERE parent_group_id IS NOT NULL;

ALTER TABLE users
    ADD COLUMN stream_priority INTEGER
        CONSTRAINT users_stream_priority_nonneg CHECK (stream_priority IS NULL OR stream_priority >= 0);

-- +goose Down
ALTER TABLE users
    DROP COLUMN stream_priority;

DROP INDEX IF EXISTS access_groups_parent_group_id_idx;

ALTER TABLE access_groups
    DROP CONSTRAINT IF EXISTS access_groups_child_not_default,
    DROP CONSTRAINT IF EXISTS access_groups_parent_not_self,
    DROP COLUMN group_evict_paused_first,
    DROP COLUMN group_eviction_policy,
    DROP COLUMN stream_priority,
    DROP COLUMN parent_group_id;
