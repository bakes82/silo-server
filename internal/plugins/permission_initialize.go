package plugins

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// EnsurePermissionGrants initializes restored and pre-feature installations
// without importing approval. It runs before plugin startup or auto-updates.
func (s *InstallationStore) EnsurePermissionGrants(ctx context.Context) error {
	rows, err := s.pool.Query(ctx, `SELECT i.id FROM plugin_installations i LEFT JOIN plugin_permission_grants g ON g.plugin_installation_id=i.id
	WHERE i.kind<>'builtin' AND (g.plugin_installation_id IS NULL OR (g.revision=1 AND g.required_scopes='{}' AND g.optional_scopes='{}')) ORDER BY i.id`)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err = s.initializePermissionGrant(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *InstallationStore) initializePermissionGrant(ctx context.Context, id int) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = lockPluginInstallation(ctx, tx, id); errors.Is(err, ErrInstallationNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	r, readErr := readPermissionRecord(ctx, tx, id)
	if readErr != nil && !errors.Is(readErr, pgx.ErrNoRows) {
		return readErr
	}
	if r != nil && (r.Revision != 1 || len(r.RequiredScopes) > 0 || len(r.OptionalScopes) > 0) {
		return nil
	}
	var manifest []byte
	err = tx.QueryRow(ctx, `SELECT manifest_json FROM plugin_archives WHERE plugin_installation_id=$1`, id).Scan(&manifest)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	d, parseErr := manifestPermissions(manifest)
	if parseErr != nil {
		d = HostAPIPermissions{Required: []string{}, Optional: []string{}}
	}
	if r == nil {
		if err = createPermissionGrant(ctx, tx, id, d); err != nil {
			return err
		}
	} else {
		// Revision one is the migration's uninspected placeholder. Mark even
		// empty or malformed declarations inspected so startup does this once.
		if _, err = tx.Exec(ctx, `UPDATE plugin_permission_grants SET required_scopes=$2,optional_scopes=$3,revision=revision+1 WHERE plugin_installation_id=$1`, id, d.Required, d.Optional); err != nil {
			return err
		}
	}
	if len(d.Required) > 0 || parseErr != nil {
		if _, err = tx.Exec(ctx, `UPDATE plugin_installations SET enabled=false,runtime_generation=runtime_generation+1 WHERE id=$1 AND enabled`, id); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
