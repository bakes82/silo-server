package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/Silo-Server/silo-server/internal/auditmutation"
	"github.com/Silo-Server/silo-server/internal/models"
)

// PluginHostAPIKeys issues installation-bound keys under an approving admin.
type PluginHostAPIKeys struct{ Keys *APIKeyRepository }

func (PluginHostAPIKeys) KnownScopes() []string {
	out := []string{}
	for _, s := range APIKeyScopeCatalog() {
		if s.Audience == APIKeyScopeAudienceAdmin {
			out = append(out, s.Name)
		}
	}
	return out
}

func (PluginHostAPIKeys) LockActor(ctx context.Context, tx pgx.Tx, id int) error {
	ids := append([]int{id}, auditmutation.ActorIDs(ctx)...)
	rows, err := tx.Query(ctx, `SELECT id,role,enabled FROM users WHERE id=ANY($1) ORDER BY id FOR SHARE`, ids)
	if err != nil {
		return err
	}
	valid := false
	for rows.Next() {
		var userID int
		var role string
		var enabled bool
		if err = rows.Scan(&userID, &role, &enabled); err != nil {
			rows.Close()
			return err
		}
		if userID == id {
			valid = role == models.RoleAdmin && enabled
		}
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	if !valid {
		return errors.New("plugin permissions require an enabled administrator")
	}
	return requestCredentialLive(ctx, tx)
}

func (k PluginHostAPIKeys) IssueTx(ctx context.Context, tx pgx.Tx, actorID, installationID int, label string, scopes []string) (int64, string, func(), error) {
	if len(scopes) == 0 {
		return 0, "", nil, errors.New("plugin credentials require nonempty scopes")
	}
	normalized, err := NormalizeAPIKeyScopes(scopes)
	if err != nil {
		return 0, "", nil, err
	}
	for _, scope := range normalized {
		found := false
		for _, known := range k.KnownScopes() {
			if scope == known {
				found = true
				break
			}
		}
		if !found {
			return 0, "", nil, fmt.Errorf("unsupported plugin permission %q", scope)
		}
	}
	token, err := generateAPIKey()
	if err != nil {
		return 0, "", nil, err
	}
	created, err := scanAPIKey(tx.QueryRow(ctx, `INSERT INTO api_keys(user_id,label,key_hash,key_prefix,scopes,plugin_installation_id,rate_tier)
	VALUES($1,$2,$3,$4,$5,$6,'elevated') RETURNING `+apiKeyColumns, actorID, label, HashLinkToken(token), token[:11], normalized, installationID))
	if err != nil {
		return 0, "", nil, err
	}
	entry, err := recordAPIKeyMutation(ctx, tx, nil, &models.APIKeyMetadata{ID: created.ID, UserID: created.UserID, Label: label, RateTier: created.RateTier, Scopes: normalized})
	if err != nil {
		return 0, "", nil, err
	}
	return created.ID, token, func() { auditmutation.CommitMutation(ctx, entry) }, nil
}

// This predicate is applied at authentication, including socket authority
// rechecks. A pending candidate key and a disabled installation cannot use it.
func pluginAPIKeyActive(alias string) string {
	return `(` + alias + `.plugin_installation_id IS NULL OR EXISTS(SELECT 1 FROM plugin_permission_grants g JOIN plugin_installations i ON i.id=g.plugin_installation_id
	JOIN users owner ON owner.id=` + alias + `.user_id
	WHERE g.plugin_installation_id=` + alias + `.plugin_installation_id AND g.api_key_id=` + alias + `.id AND i.enabled AND owner.enabled AND owner.role='admin'
	AND cardinality(g.approved_scopes)>0 AND ` + alias + `.scopes=g.approved_scopes))`
}
