package plugins

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/Silo-Server/silo-server/internal/auditmutation"
	"github.com/Silo-Server/silo-server/internal/secret"
)

func createPermissionGrant(ctx context.Context, tx pgx.Tx, id int, d HostAPIPermissions) error {
	_, err := tx.Exec(ctx, `INSERT INTO plugin_permission_grants(plugin_installation_id,required_scopes,optional_scopes,revision) VALUES($1,$2,$3,2)`, id, d.Required, d.Optional)
	return err
}

// applyPermissionRelease participates in the package transaction. A held
// candidate writes only its review proposal, never the installation or archive.
func applyPermissionRelease(ctx context.Context, tx pgx.Tx, id int, input UpdateInstallationInput, cipher *secret.Cipher, audit **auditmutation.Entry) (bool, error) {
	r, err := readPermissionRecord(ctx, tx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	checker := &PermissionService{cipher: cipher}
	r.keyValid = r.keyValid && checker.opens(id, r.keyID, r.ciphertext)
	r.pendingKeyValid = r.pendingKeyValid && checker.opens(id, r.pendingKeyID, r.pendingCiphertext)
	if input.Archive == nil {
		if input.Enabled != nil && *input.Enabled && (!permissionSubset(r.RequiredScopes, r.ApprovedScopes) || (len(r.RequiredScopes) > 0 && !r.keyValid)) {
			return false, ErrPermissionsRequired
		}
		return false, nil
	}
	d, err := manifestPermissions(input.Archive.ManifestJSON)
	if err != nil {
		return false, err
	}
	version := ""
	if input.Version != nil {
		version = *input.Version
	}
	candidateChecksum := fmt.Sprintf("%x", sha256.Sum256(input.Archive.Bytes))
	requested := permissionUnion(d.Required, d.Optional)
	activeApproved := permissionIntersection(r.ApprovedScopes, requested)
	if !r.keyValid {
		activeApproved = []string{}
	}
	usePending := r.PendingUpdate != nil && r.PendingUpdate.Checksum == candidateChecksum && r.PendingUpdate.Version == version &&
		permissionSubset(d.Required, r.PendingUpdate.ApprovedScopes) && r.pendingKeyValid
	if usePending {
		activeApproved = permissionIntersection(r.PendingUpdate.ApprovedScopes, requested)
	}
	if !permissionSubset(d.Required, activeApproved) {
		return true, stagePendingPermissionUpdate(ctx, tx, id, r, version, candidateChecksum, input.Archive.DownloadChecksum, d)
	}
	keyID, ciphertext := r.keyID, r.ciphertext
	if usePending {
		keyID, ciphertext = r.pendingKeyID, r.pendingCiphertext
		if _, err = tx.Exec(ctx, `UPDATE plugin_permission_grants SET approved_by_user_id=(SELECT user_id FROM api_keys WHERE id=$2),approved_at=(SELECT created_at FROM api_keys WHERE id=$2) WHERE plugin_installation_id=$1`, id, keyID); err != nil {
			return false, err
		}
	}
	if len(activeApproved) == 0 {
		keyID = nil
		ciphertext = nil
	}
	_, err = tx.Exec(ctx, `UPDATE plugin_permission_grants SET required_scopes=$2,optional_scopes=$3,approved_scopes=$4,api_key_id=$5,api_key_ciphertext=$6,
	 pending_version='',pending_checksum='',pending_download_checksum='',pending_required_scopes='{}',pending_optional_scopes='{}',pending_approved_scopes='{}',pending_api_key_id=NULL,pending_api_key_ciphertext=NULL,revision=revision+1
	 WHERE plugin_installation_id=$1`, id, d.Required, d.Optional, activeApproved, keyID, ciphertext)
	if err != nil {
		return false, err
	}
	if keyID != nil {
		if _, err = tx.Exec(ctx, `UPDATE api_keys SET scopes=$2 WHERE id=$1`, *keyID, activeApproved); err != nil {
			return false, err
		}
	}
	_, err = tx.Exec(ctx, `DELETE FROM api_keys WHERE plugin_installation_id=$1 AND ($2::bigint IS NULL OR id<>$2)`, id, keyID)
	if err != nil {
		return false, err
	}
	*audit, err = auditmutation.RecordMutation(ctx, tx, "plugin.permissions.changed", "plugin_installation", strconv.Itoa(id), 200,
		auditmutation.Changes(map[string]any{permissionScopesField: r.ApprovedScopes, permissionCredentialField: r.keyID}, map[string]any{permissionScopesField: activeApproved, permissionCredentialField: keyID}))
	return false, err
}

// stagePendingPermissionUpdate never changes the running release or its grants.
func stagePendingPermissionUpdate(ctx context.Context, tx pgx.Tx, id int, r *permissionRecord, version, checksum, downloadChecksum string, d HostAPIPermissions) error {
	if r.PendingUpdate != nil && r.PendingUpdate.Checksum == checksum && r.PendingUpdate.Version == version {
		// Backfill the digest after an upgrade without changing approval of
		// the already-reviewed archive.
		_, err := tx.Exec(ctx, `UPDATE plugin_permission_grants SET pending_download_checksum=$2 WHERE plugin_installation_id=$1 AND pending_download_checksum<>$2`, id, downloadChecksum)
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE plugin_permission_grants SET pending_version=$2,pending_checksum=$3,pending_required_scopes=$4,pending_optional_scopes=$5,
	pending_approved_scopes='{}',pending_api_key_id=NULL,pending_api_key_ciphertext=NULL,pending_download_checksum=$6,revision=revision+1 WHERE plugin_installation_id=$1`, id, version, checksum, d.Required, d.Optional, downloadChecksum)
	if err == nil && r.pendingKeyID != nil {
		_, err = tx.Exec(ctx, `DELETE FROM api_keys WHERE id=$1`, *r.pendingKeyID)
	}
	return err
}
