-- +goose Up
-- This is the verified catalog download digest, separate from pending_checksum,
-- which identifies the exact packaged archive reviewed by the administrator.
ALTER TABLE plugin_permission_grants ADD COLUMN pending_download_checksum text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE plugin_permission_grants DROP COLUMN pending_download_checksum;
