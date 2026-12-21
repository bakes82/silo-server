-- +goose Up
ALTER TABLE api_keys ADD COLUMN plugin_installation_id bigint REFERENCES plugin_installations(id) ON DELETE CASCADE;
CREATE INDEX idx_api_keys_plugin_installation ON api_keys(plugin_installation_id) WHERE plugin_installation_id IS NOT NULL;
ALTER TABLE api_keys ADD CONSTRAINT plugin_api_keys_scoped CHECK (plugin_installation_id IS NULL OR cardinality(scopes)>0);
CREATE TABLE plugin_permission_grants (
    plugin_installation_id bigint PRIMARY KEY REFERENCES plugin_installations(id) ON DELETE CASCADE,
    required_scopes text[] NOT NULL DEFAULT '{}', optional_scopes text[] NOT NULL DEFAULT '{}', approved_scopes text[] NOT NULL DEFAULT '{}',
    revision bigint NOT NULL DEFAULT 1,
    approved_by_user_id integer REFERENCES users(id) ON DELETE SET NULL, approved_at timestamptz,
    api_key_id bigint, api_key_ciphertext text,
    pending_version text NOT NULL DEFAULT '', pending_checksum text NOT NULL DEFAULT '',
    pending_required_scopes text[] NOT NULL DEFAULT '{}', pending_optional_scopes text[] NOT NULL DEFAULT '{}', pending_approved_scopes text[] NOT NULL DEFAULT '{}',
    pending_api_key_id bigint, pending_api_key_ciphertext text
);
-- No reverse key foreign keys: deleting a key revokes it without locking a
-- grant behind an account deletion. Authentication requires the active key.
INSERT INTO plugin_permission_grants(plugin_installation_id) SELECT id FROM plugin_installations WHERE kind <> 'builtin';

-- +goose Down
DELETE FROM api_keys WHERE plugin_installation_id IS NOT NULL;
DROP TABLE plugin_permission_grants;
ALTER TABLE api_keys DROP COLUMN plugin_installation_id;
