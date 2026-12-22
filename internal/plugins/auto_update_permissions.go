package plugins

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

var errPermissionUpdateHeld = errors.New("plugin update is already awaiting permission approval")

// permissionUpdateHeld skips only a previously inspected binary with the same
// resolved download digest. Version alone cannot identify a package; legacy
// archives without a trusted digest must still be downloaded and inspected.
// This is an optimization, never an approval: Apply still checks the exact
// archive and current grants in its transaction when an update can proceed.
func (s *AutoUpdateService) permissionUpdateHeld(ctx context.Context, id int, target *ResolvedCatalogInstall) (bool, error) {
	store, ok := s.installations.(*InstallationStore)
	if !ok || target == nil || target.LegacyArchive || target.Checksum == "" {
		return false, nil
	}
	r, err := readPermissionRecord(ctx, store.pool, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	pending := r.PendingUpdate
	if pending == nil || pending.Version != target.Version {
		return false, nil
	}
	checker := &PermissionService{cipher: store.cipher}
	// Current grants might have been expanded since staging, or the exact
	// pending proposal might now be approved. Both must get another Apply.
	if len(pending.RequiredScopes) == 0 ||
		(permissionSubset(pending.RequiredScopes, r.ApprovedScopes) && r.keyValid && checker.opens(id, r.keyID, r.ciphertext)) ||
		(permissionSubset(pending.RequiredScopes, pending.ApprovedScopes) && r.pendingKeyValid && checker.opens(id, r.pendingKeyID, r.pendingCiphertext)) {
		return false, nil
	}
	var held bool
	err = store.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM plugin_permission_grants
  WHERE plugin_installation_id=$1 AND revision=$2 AND pending_checksum=$3 AND pending_download_checksum=$4)`, id, r.Revision, pending.Checksum, target.Checksum).Scan(&held)
	return held, err
}
