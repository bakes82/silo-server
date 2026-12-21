package plugins

import (
	"context"
	"crypto/sha256"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// A refused deployment rolls back its entire configuration transaction. Keep
// only permission proposals afterwards, so administrators can review the exact
// candidate while the running package and configuration remain unchanged.
func (w *ProvisionWriter) stagePermissionProposals(ctx context.Context, staged []preparedProvision) error {
	return pgx.BeginFunc(ctx, w.conn, func(tx pgx.Tx) error {
		if err := verifyProvisionAuthority(ctx, tx); err != nil {
			return err
		}
		if err := checkPluginRestoreHold(ctx, tx); err != nil {
			return err
		}
		for _, item := range staged {
			if item.skip || item.pkg == nil || !item.pkg.ReplacesPackage() {
				continue
			}
			current, err := item.pkg.lockCurrent(ctx, w.installations.WithTx(tx), tx)
			if err != nil {
				return err
			}
			r, err := readPermissionRecord(ctx, tx, current.ID)
			if err != nil {
				return err
			}
			d, err := manifestPermissions(item.pkg.create.Archive.ManifestJSON)
			if err != nil {
				return err
			}
			checker := &PermissionService{cipher: w.installations.cipher}
			if len(d.Required) == 0 || (permissionSubset(d.Required, r.ApprovedScopes) && r.keyValid && checker.opens(current.ID, r.keyID, r.ciphertext)) {
				continue
			}
			checksum := fmt.Sprintf("%x", sha256.Sum256(item.pkg.create.Archive.Bytes))
			if err := stagePendingPermissionUpdate(ctx, tx, current.ID, r, item.pkg.Version, checksum, item.pkg.create.Archive.DownloadChecksum, d); err != nil {
				return err
			}
		}
		return verifyProvisionAuthority(ctx, tx)
	})
}
