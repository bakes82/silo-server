-- +goose Up
-- A plugin credential cannot become an account key or change installations.
-- Mixed profile/plugin bindings have no valid authority and cannot be retained.
DELETE FROM api_keys WHERE plugin_installation_id IS NOT NULL AND profile_id IS NOT NULL;
ALTER TABLE api_keys ADD CONSTRAINT plugin_api_keys_not_profile_bound
    CHECK (plugin_installation_id IS NULL OR profile_id IS NULL);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION advance_api_key_configuration_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.revision := nextval('api_key_configuration_revision_seq');
    ELSE
        IF ROW(NEW.id,NEW.user_id,NEW.key_hash,NEW.key_prefix,NEW.profile_id,NEW.plugin_installation_id)
           IS DISTINCT FROM ROW(OLD.id,OLD.user_id,OLD.key_hash,OLD.key_prefix,OLD.profile_id,OLD.plugin_installation_id) THEN
            RAISE EXCEPTION 'API key identity, owner, profile, plugin binding, and credential are immutable' USING ERRCODE='23514';
        END IF;
        IF ROW(NEW.label,NEW.rate_tier,COALESCE(NEW.scopes,'{}'::text[]),NEW.created_at)
           IS DISTINCT FROM ROW(OLD.label,OLD.rate_tier,COALESCE(OLD.scopes,'{}'::text[]),OLD.created_at) THEN
            NEW.revision := nextval('api_key_configuration_revision_seq');
        ELSE
            NEW.revision := OLD.revision;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

-- +goose Down
ALTER TABLE api_keys DROP CONSTRAINT plugin_api_keys_not_profile_bound;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION advance_api_key_configuration_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.revision := nextval('api_key_configuration_revision_seq');
    ELSE
        IF ROW(NEW.id,NEW.user_id,NEW.key_hash,NEW.key_prefix,NEW.profile_id)
           IS DISTINCT FROM ROW(OLD.id,OLD.user_id,OLD.key_hash,OLD.key_prefix,OLD.profile_id) THEN
            RAISE EXCEPTION 'API key identity, owner, profile, and credential are immutable' USING ERRCODE='23514';
        END IF;
        IF ROW(NEW.label,NEW.rate_tier,COALESCE(NEW.scopes,'{}'::text[]),NEW.created_at)
           IS DISTINCT FROM ROW(OLD.label,OLD.rate_tier,COALESCE(OLD.scopes,'{}'::text[]),OLD.created_at) THEN
            NEW.revision := nextval('api_key_configuration_revision_seq');
        ELSE
            NEW.revision := OLD.revision;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
