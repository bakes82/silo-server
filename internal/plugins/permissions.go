package plugins

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/Silo-Server/silo-server/internal/auditmutation"
	"github.com/Silo-Server/silo-server/internal/pluginhost"
	"github.com/Silo-Server/silo-server/internal/secret"
)

var ErrPermissionsRequired = errors.New("plugin permissions require administrator approval")
var ErrUnsupportedPermissions = errors.New("plugin requires unsupported host API permissions")
var ErrInvalidPermissionSelection = errors.New("selected permission was not requested by the plugin")
var ErrPermissionTarget = errors.New("permission approval target must be current or update")

const (
	permissionTargetCurrent   = "current"
	permissionTargetUpdate    = "update"
	permissionScopesField     = "approved_scopes"
	permissionCredentialField = "credential_id" //nolint:gosec // Audit field name, not credential material.
)

// HostAPIPermissions is the host API access requested by one release. Scope
// identifiers come from the server catalog; plugins cannot define new scopes.
type HostAPIPermissions struct {
	Required []string `json:"required"`
	Optional []string `json:"optional"`
}

// PendingPermissionUpdate identifies the exact inspected package awaiting consent.
// Its approved credential cannot authenticate until that package activates.
type PendingPermissionUpdate struct {
	Version                   string   `json:"version"`
	Checksum                  string   `json:"checksum"`
	RequiredScopes            []string `json:"required_scopes"`
	OptionalScopes            []string `json:"optional_scopes"`
	ApprovedScopes            []string `json:"approved_scopes"`
	UnsupportedRequiredScopes []string `json:"unsupported_required_scopes"`
	UnsupportedOptionalScopes []string `json:"unsupported_optional_scopes"`
	Approved                  bool     `json:"approved"`
}

// PluginPermissions contains no bearer or encrypted credential.
type PluginPermissions struct {
	InstallationID            int                      `json:"installation_id"`
	RequiredScopes            []string                 `json:"required_scopes"`
	OptionalScopes            []string                 `json:"optional_scopes"`
	ApprovedScopes            []string                 `json:"approved_scopes"`
	UnsupportedRequiredScopes []string                 `json:"unsupported_required_scopes"`
	UnsupportedOptionalScopes []string                 `json:"unsupported_optional_scopes"`
	Pending                   bool                     `json:"pending"`
	Revision                  int64                    `json:"revision"`
	ApprovedByUserID          *int                     `json:"approved_by_user_id"`
	ApprovedAt                *time.Time               `json:"approved_at"`
	CredentialAvailable       bool                     `json:"credential_available"`
	CredentialUsable          bool                     `json:"credential_usable"`
	PendingUpdate             *PendingPermissionUpdate `json:"pending_update,omitempty"`
}

type ApprovalCheck func(*PluginPermissions) error

// HostAPIKeyIssuer keeps key creation inside the permission transaction. The
// callback publishes an audit entry only after that transaction commits.
type HostAPIKeyIssuer interface {
	KnownScopes() []string
	LockActor(context.Context, pgx.Tx, int) error
	IssueTx(context.Context, pgx.Tx, int, int, string, []string) (int64, string, func(), error)
}

type PermissionService struct {
	installations *InstallationStore
	cipher        *secret.Cipher
	keys          HostAPIKeyIssuer
	knownScopes   []string
	onChange      func(context.Context)
}

func NewPermissionService(store *InstallationStore, cipher *secret.Cipher, keys HostAPIKeyIssuer, onChange func(context.Context)) *PermissionService {
	// The scope vocabulary belongs to this server build, not mutable grants.
	p := &PermissionService{installations: store, cipher: cipher, keys: keys, knownScopes: slices.Clone(keys.KnownScopes()), onChange: onChange}
	return p
}

func (p *PermissionService) SetOnChange(onChange func(context.Context)) { p.onChange = onChange }

type permissionRecord struct {
	enabled bool
	PluginPermissions
	keyID             *int64
	ciphertext        *string
	keyValid          bool
	pendingKeyID      *int64
	pendingCiphertext *string
	pendingKeyValid   bool
}

const permissionColumns = `g.plugin_installation_id,i.enabled,g.required_scopes, g.optional_scopes, g.approved_scopes,
	g.revision, g.approved_by_user_id, g.approved_at, g.api_key_id, g.api_key_ciphertext,
	COALESCE(k.id IS NOT NULL AND k.plugin_installation_id=g.plugin_installation_id AND k.scopes=g.approved_scopes AND cardinality(k.scopes)>0 AND u.enabled AND u.role='admin',false),
	g.pending_version,g.pending_checksum,g.pending_required_scopes,g.pending_optional_scopes,g.pending_approved_scopes,
	g.pending_api_key_id,g.pending_api_key_ciphertext,
	COALESCE(pk.id IS NOT NULL AND pk.plugin_installation_id=g.plugin_installation_id AND pk.scopes=g.pending_approved_scopes AND cardinality(pk.scopes)>0 AND pu.enabled AND pu.role='admin',false)`

const permissionSelect = `SELECT ` + permissionColumns + ` FROM plugin_permission_grants g
 JOIN plugin_installations i ON i.id=g.plugin_installation_id
 LEFT JOIN api_keys k ON k.id=g.api_key_id LEFT JOIN users u ON u.id=k.user_id
 LEFT JOIN api_keys pk ON pk.id=g.pending_api_key_id LEFT JOIN users pu ON pu.id=pk.user_id`

func readPermissionRecord(ctx context.Context, q installationDB, id int) (*permissionRecord, error) {
	return scanPermissionRecord(q.QueryRow(ctx, permissionSelect+` WHERE g.plugin_installation_id=$1`, id))
}
func scanPermissionRecord(row interface{ Scan(...any) error }) (*permissionRecord, error) {
	r := &permissionRecord{}
	u := &PendingPermissionUpdate{}
	err := row.Scan(&r.InstallationID, &r.enabled, &r.RequiredScopes, &r.OptionalScopes, &r.ApprovedScopes, &r.Revision, &r.ApprovedByUserID, &r.ApprovedAt,
		&r.keyID, &r.ciphertext, &r.keyValid, &u.Version, &u.Checksum, &u.RequiredScopes, &u.OptionalScopes, &u.ApprovedScopes, &r.pendingKeyID, &r.pendingCiphertext, &r.pendingKeyValid)
	if err != nil {
		return nil, err
	}
	if u.Checksum != "" {
		r.PendingUpdate = u
	}
	return r, nil
}
func (p *PermissionService) InstallationPermissions(ctx context.Context) (map[int]*PluginPermissions, error) {
	rows, err := p.installations.pool.Query(ctx, permissionSelect)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[int]*PluginPermissions{}
	for rows.Next() {
		r, readErr := scanPermissionRecord(rows)
		if readErr != nil {
			return nil, readErr
		}
		v := p.view(r)
		result[v.InstallationID] = v
	}
	return result, rows.Err()
}

func (p *PermissionService) view(r *permissionRecord) *PluginPermissions {
	available := r.keyValid && p.opens(r.InstallationID, r.keyID, r.ciphertext)
	r.CredentialAvailable = available
	r.CredentialUsable = available && r.enabled
	r.UnsupportedRequiredScopes = permissionDifference(r.RequiredScopes, p.knownScopes)
	r.UnsupportedOptionalScopes = permissionDifference(r.OptionalScopes, p.knownScopes)
	r.Pending = len(r.UnsupportedRequiredScopes) > 0 || !permissionSubset(r.RequiredScopes, r.ApprovedScopes) || (len(r.RequiredScopes) > 0 && !available)
	if u := r.PendingUpdate; u != nil {
		u.UnsupportedRequiredScopes = permissionDifference(u.RequiredScopes, p.knownScopes)
		u.UnsupportedOptionalScopes = permissionDifference(u.OptionalScopes, p.knownScopes)
		u.Approved = len(u.UnsupportedRequiredScopes) == 0 && permissionSubset(u.RequiredScopes, u.ApprovedScopes) && (len(u.ApprovedScopes) == 0 || (r.pendingKeyValid && p.opens(r.InstallationID, r.pendingKeyID, r.pendingCiphertext)))
	}
	return &r.PluginPermissions
}

func (p *PermissionService) Permissions(ctx context.Context, id int) (*PluginPermissions, error) {
	installation, err := p.installations.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if installation.IsBuiltin() {
		return nil, ErrBuiltinInstallationImmutable
	}
	r, err := readPermissionRecord(ctx, p.installations.pool, id)
	if err != nil {
		return nil, err
	}
	return p.view(r), nil
}

// Approve grants the required scopes and the explicitly selected optional ones.
// Update approvals remain bound to the inspected package until a separate update
// request installs it; the running release never receives those future scopes.
func (p *PermissionService) Approve(ctx context.Context, actorID, id int, target string, optional []string, check ApprovalCheck) (*PluginPermissions, error) {
	return p.change(ctx, actorID, id, target, optional, false, check)
}

func (p *PermissionService) Revoke(ctx context.Context, actorID, id int, check ApprovalCheck) (*PluginPermissions, error) {
	return p.change(ctx, actorID, id, permissionTargetCurrent, nil, true, check)
}

func (p *PermissionService) change(ctx context.Context, actorID, id int, target string, optional []string, revoke bool, check ApprovalCheck) (*PluginPermissions, error) {
	if target != permissionTargetCurrent && target != permissionTargetUpdate {
		return nil, ErrPermissionTarget
	}
	tx, err := p.installations.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = p.keys.LockActor(ctx, tx, actorID); err != nil {
		return nil, err
	}
	if err = lockPluginInstallation(ctx, tx, id); err != nil {
		return nil, err
	}
	installation, err := p.installations.WithTx(tx).GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if installation.IsBuiltin() {
		return nil, ErrBuiltinInstallationImmutable
	}
	r, err := readPermissionRecord(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if check != nil {
		if err = check(p.view(r)); err != nil {
			return nil, err
		}
	}
	selected, err := p.selectedScopes(r, target, optional, revoke)
	if err != nil {
		return nil, err
	}
	var keyID *int64
	var ciphertext *string
	var committed func()
	if len(selected) > 0 {
		if p.cipher == nil {
			return nil, errors.New("plugin host API credentials require the server data cipher")
		}
		newID, token, after, issueErr := p.keys.IssueTx(ctx, tx, actorID, id, "Plugin: "+installation.PluginID, selected)
		if issueErr != nil {
			return nil, issueErr
		}
		keyID = &newID
		committed = after
		sealed, sealErr := p.cipher.Encrypt(token, hostAPIKeyAAD(id, newID))
		if sealErr != nil {
			return nil, sealErr
		}
		ciphertext = &sealed
	}
	if err = persistPermissionApproval(ctx, tx, id, actorID, target, selected, keyID, ciphertext, r, revoke); err != nil {
		return nil, err
	}
	action := "plugin.permissions.approved"
	beforeScopes := r.ApprovedScopes
	beforeKey := r.keyID
	if target == permissionTargetUpdate {
		beforeScopes = r.PendingUpdate.ApprovedScopes
		beforeKey = r.pendingKeyID
	}
	if revoke {
		action = "plugin.permissions.revoked"
	}
	entry, auditErr := auditmutation.RecordMutation(ctx, tx, action, "plugin_installation", strconv.Itoa(id), 200,
		auditmutation.Changes(map[string]any{permissionScopesField: beforeScopes, permissionCredentialField: beforeKey}, map[string]any{permissionScopesField: selected, permissionCredentialField: keyID, "approval_target": target}))
	if auditErr != nil {
		return nil, auditErr
	}
	updated, err := readPermissionRecord(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	result := p.view(updated)
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	auditmutation.CommitMutation(ctx, entry)
	if committed != nil {
		committed()
	}
	if p.onChange != nil {
		p.onChange(ctx)
	}
	return result, nil
}

func hostAPIKeyAAD(id int, keyID int64) string {
	return secret.RowAAD("plugin_permission_grants", "api_key_ciphertext", strconv.Itoa(id)+":"+strconv.FormatInt(keyID, 10))
}
func (p *PermissionService) opens(id int, keyID *int64, ciphertext *string) bool {
	if p.cipher == nil || keyID == nil || ciphertext == nil {
		return false
	}
	_, err := p.cipher.Decrypt(*ciphertext, hostAPIKeyAAD(id, *keyID))
	return err == nil
}

func (p *PermissionService) HostAPICredential(ctx context.Context, id int, installPath string, generation int64) (pluginhost.HostAPICredential, error) {
	if installPath == "" {
		return pluginhost.HostAPICredential{}, pluginhost.ErrHostAPINotGranted
	}
	tx, err := p.installations.pool.Begin(ctx)
	if err != nil {
		return pluginhost.HostAPICredential{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var currentID int
	err = tx.QueryRow(ctx, `SELECT id FROM plugin_installations WHERE id=$1 AND enabled AND install_path=$2 AND runtime_generation=$3 FOR SHARE`, id, installPath, generation).Scan(&currentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return pluginhost.HostAPICredential{}, pluginhost.ErrHostAPINotGranted
	}
	if err != nil {
		return pluginhost.HostAPICredential{}, err
	}
	r, err := readPermissionRecord(ctx, tx, id)
	if err != nil {
		return pluginhost.HostAPICredential{}, err
	}
	if !r.enabled || !r.keyValid || r.keyID == nil || r.ciphertext == nil || p.cipher == nil {
		return pluginhost.HostAPICredential{}, pluginhost.ErrHostAPINotGranted
	}
	token, err := p.cipher.Decrypt(*r.ciphertext, hostAPIKeyAAD(id, *r.keyID))
	if err != nil {
		return pluginhost.HostAPICredential{}, pluginhost.ErrHostAPINotGranted
	}
	if err = tx.Commit(ctx); err != nil {
		return pluginhost.HostAPICredential{}, err
	}
	return pluginhost.HostAPICredential{Token: token, Scopes: r.ApprovedScopes}, nil
}

// Keep declaration validation consistent with the SDK. Scope names remain an
// open vocabulary here; approval separately checks this host's known scopes.
var permissionScopePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]*(?::[a-z][a-z0-9_-]*)+$`)

func manifestPermissions(data []byte) (HostAPIPermissions, error) {
	var manifest pluginv1.PluginManifest
	if len(data) > 0 {
		// Protobuf decoding rejects repeated fields and both JSON aliases,
		// instead of silently accepting the last declaration.
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(data, &manifest); err != nil {
			return HostAPIPermissions{}, fmt.Errorf("read plugin permission declaration: %w", err)
		}
	}
	d := manifest.GetHostApiPermissions()
	seen := make(map[string]bool)
	for _, scopes := range [][]string{d.GetRequired(), d.GetOptional()} {
		for _, scope := range scopes {
			if len(scope) > 128 || !permissionScopePattern.MatchString(scope) || seen[scope] {
				return HostAPIPermissions{}, fmt.Errorf("invalid or repeated plugin permission %q", scope)
			}
			seen[scope] = true
		}
	}
	return HostAPIPermissions{Required: permissionUnion(d.GetRequired(), nil), Optional: permissionUnion(d.GetOptional(), nil)}, nil
}

func permissionUnion(a, b []string) []string {
	out := append(slices.Clone(a), b...)
	slices.Sort(out)
	out = slices.Compact(out)
	if out == nil {
		return []string{}
	}
	return out
}
func permissionSubset(a, b []string) bool { return len(permissionDifference(a, b)) == 0 }
func permissionDifference(a, b []string) []string {
	out := []string{}
	for _, s := range a {
		if !slices.Contains(b, s) {
			out = append(out, s)
		}
	}
	return out
}
func permissionIntersection(a, b []string) []string {
	return permissionDifference(a, permissionDifference(a, b))
}

func (s *Service) SetPermissionService(p *PermissionService) { s.permissions = p }
func (s *Service) PermissionService() *PermissionService     { return s.permissions }

func (p *PermissionService) selectedScopes(r *permissionRecord, target string, optional []string, revoke bool) ([]string, error) {
	required, allowed := r.RequiredScopes, r.OptionalScopes
	if target == permissionTargetUpdate {
		if r.PendingUpdate == nil {
			return nil, ErrPermissionTarget
		}
		required, allowed = r.PendingUpdate.RequiredScopes, r.PendingUpdate.OptionalScopes
	}
	selected := permissionUnion(required, optional)
	if revoke {
		selected = []string{}
	} else {
		if !permissionSubset(optional, allowed) {
			return nil, ErrInvalidPermissionSelection
		}
		if !permissionSubset(selected, p.knownScopes) {
			return nil, ErrUnsupportedPermissions
		}
		previous := r.ApprovedScopes
		if target == permissionTargetUpdate {
			previous = r.PendingUpdate.ApprovedScopes
		}
		if len(selected) == 0 && len(previous) == 0 {
			return nil, ErrInvalidPermissionSelection
		}
	}
	return selected, nil
}

func persistPermissionApproval(ctx context.Context, tx pgx.Tx, id, actorID int, target string, selected []string, keyID *int64, ciphertext *string, r *permissionRecord, revoke bool) error {
	var err error
	if target == permissionTargetUpdate {
		_, err = tx.Exec(ctx, `UPDATE plugin_permission_grants SET pending_approved_scopes=$2,pending_api_key_id=$3,pending_api_key_ciphertext=$4,
		revision=revision+1 WHERE plugin_installation_id=$1`, id, selected, keyID, ciphertext)
		if err == nil && r.pendingKeyID != nil {
			_, err = tx.Exec(ctx, `DELETE FROM api_keys WHERE id=$1`, *r.pendingKeyID)
		}
	} else {
		_, err = tx.Exec(ctx, `UPDATE plugin_permission_grants SET approved_scopes=$2,api_key_id=$3,api_key_ciphertext=$4,
		approved_by_user_id=$5,approved_at=now(),revision=revision+1 WHERE plugin_installation_id=$1`, id, selected, keyID, ciphertext, actorID)
		if err == nil && r.keyID != nil {
			_, err = tx.Exec(ctx, `DELETE FROM api_keys WHERE id=$1`, *r.keyID)
		}
	}
	if err != nil || !revoke {
		return err
	}
	if _, err = tx.Exec(ctx, `DELETE FROM api_keys WHERE plugin_installation_id=$1`, id); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE plugin_permission_grants SET pending_approved_scopes='{}',pending_api_key_id=NULL,pending_api_key_ciphertext=NULL WHERE plugin_installation_id=$1`, id)
	return err
}
