package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/Silo-Server/silo-server/internal/pluginhost"
	"github.com/Silo-Server/silo-server/internal/plugins"
	"github.com/Silo-Server/silo-server/internal/secret"
)

// A cached bearer must lose authority on every API replica when its installation
// is disabled or replaced; approving a candidate must not authorize old code.
func TestPluginPermissionLifecycleDB(t *testing.T) {
	d := newAuditActionsDB(t)
	ctx := t.Context()
	admin := d.account(t, "admin", false)
	cipher, err := secret.New(bytes.Repeat([]byte("p"), secret.MinMasterKeyLen))
	if err != nil {
		t.Fatal(err)
	}
	store := plugins.NewInstallationStore(d.pool, cipher)
	service := plugins.NewPermissionService(store, cipher, PluginHostAPIKeys{Keys: d.keys}, nil)
	archive := func(checksum string, required, optional []string) plugins.ArchiveInput {
		b, e := json.Marshal(map[string]any{"plugin_id": "permissions-" + d.suffix, "version": "1.0.0", "silo_api_version": "v1", "checksum": checksum, "supported_platforms": []map[string]string{{"os": "linux", "arch": "amd64"}}, "capabilities": []map[string]string{{"type": "http_routes.v1", "id": "ui"}}, "host_api_permissions": plugins.HostAPIPermissions{Required: required, Optional: optional}})
		if e != nil {
			t.Fatal(e)
		}
		return plugins.ArchiveInput{ManifestJSON: b, Checksum: checksum, Bytes: append([]byte("synthetic plugin archive"), b...)}
	}
	first := archive("release-one", []string{ScopeAdminMonitorRead}, []string{ScopeAdminUsers})
	i, err := store.Create(ctx, plugins.CreateInstallationInput{PluginID: "permissions-" + d.suffix, Version: "1", InstallPath: "/synthetic/plugin-one", Enabled: true, Archive: first})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.pool.Exec(context.Background(), `DELETE FROM plugin_installations WHERE id=$1`, i.ID) })
	if i.Enabled {
		t.Fatal("required permissions started an unapproved installation")
	}
	temporary := newTemporaryPluginRuntime(i, service)
	assertTemporaryPluginCredential(t, temporary, "")
	if err = store.Update(ctx, i.ID, plugins.UpdateInstallationInput{Enabled: new(true)}); !errors.Is(err, plugins.ErrPermissionsRequired) {
		t.Fatalf("unapproved enable: %v", err)
	}
	if _, err = service.Approve(ctx, admin, i.ID, "current", []string{ScopeWatchRead}, nil); !errors.Is(err, plugins.ErrInvalidPermissionSelection) {
		t.Fatalf("undeclared permission: %v", err)
	}
	approval, err := service.Approve(ctx, admin, i.ID, "current", nil, nil)
	if err != nil || !approval.CredentialAvailable || approval.CredentialUsable {
		t.Fatalf("disabled installation lost valid approval: %+v, %v", approval, err)
	}
	if err = store.Update(ctx, i.ID, plugins.UpdateInstallationInput{Enabled: new(true)}); err != nil {
		t.Fatal(err)
	}
	i, err = store.GetByID(ctx, i.ID)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := service.HostAPICredential(ctx, i.ID, i.InstallPath, i.RuntimeGeneration)
	if err != nil {
		t.Fatal(err)
	}
	key, err := d.keys.GetByKey(ctx, credential.Token)
	if err != nil {
		t.Fatal(err)
	}
	if key.PluginInstallationID == nil || *key.PluginInstallationID != i.ID || !slices.Equal(key.Scopes, []string{ScopeAdminMonitorRead}) {
		t.Fatal("credential did not carry its installation and approved scope")
	}
	temporary = newTemporaryPluginRuntime(i, service)
	assertTemporaryPluginCredential(t, temporary, credential.Token)
	verifyPluginCredentialAuthority(t, d, store, service, cipher, admin, i, credential)
	if err = store.Update(ctx, i.ID, plugins.UpdateInstallationInput{Enabled: new(false)}); err != nil {
		t.Fatal(err)
	}
	if _, err = d.keys.GetByKey(ctx, credential.Token); !errors.Is(err, ErrAPIKeyNotFound) {
		t.Fatalf("disabled installation token: %v", err)
	}
	assertTemporaryPluginCredential(t, temporary, "")
	if _, err = d.keys.GetMetadataByID(ctx, key.ID); !errors.Is(err, ErrAPIKeyNotFound) {
		t.Fatalf("disabled installation socket authority: %v", err)
	}
	if err = store.Update(ctx, i.ID, plugins.UpdateInstallationInput{Enabled: new(true)}); err != nil {
		t.Fatal(err)
	}
	i, err = store.GetByID(ctx, i.ID)
	if err != nil {
		t.Fatal(err)
	}
	temporary = newTemporaryPluginRuntime(i, service)
	credential = verifyPluginPermissionUpdate(t, d, store, service, cipher, admin, i, credential, archive)
	assertTemporaryPluginCredential(t, temporary, "")
	narrow := archive("release-three", []string{ScopeAdminMonitorRead}, nil)
	if err = store.Update(ctx, i.ID, plugins.UpdateInstallationInput{Version: new("3"), InstallPath: new("/synthetic/plugin-three"), Archive: &narrow}); err != nil {
		t.Fatal(err)
	}
	key, err = d.keys.GetByKey(ctx, credential.Token)
	if err != nil || !slices.Equal(key.Scopes, []string{ScopeAdminMonitorRead}) {
		t.Fatalf("narrowing retained removed permission: %v", err)
	}
	verifySamePathPluginReplacement(t, store, service, i.ID, archive)
	i, err = store.GetByID(ctx, i.ID)
	if err != nil {
		t.Fatal(err)
	}
	temporary = newTemporaryPluginRuntime(i, service)
	if _, err = service.Revoke(ctx, admin, i.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, err = d.keys.GetByKey(ctx, credential.Token); !errors.Is(err, ErrAPIKeyNotFound) {
		t.Fatalf("revoked token: %v", err)
	}
	assertTemporaryPluginCredential(t, temporary, "")
	verifyPluginPermissionUninstall(t, d, store, service, admin, i.ID)
}

func newTemporaryPluginRuntime(installation *plugins.Installation, source pluginhost.HostAPICredentialSource) *pluginhost.RuntimeHostServer {
	return pluginhost.NewRuntimeHostServerWithOptions(pluginhost.RuntimeHostOptions{
		InstallationID: -1, HostAPIInstallationID: installation.ID,
		InstallationPath: installation.InstallPath, RuntimeGeneration: installation.RuntimeGeneration,
		HostAPICredentials: source,
	})
}

// A temporary process may use only its host-bound installation's live grant;
// consent, disable, and replacement checks remain in the shared credential source.
func assertTemporaryPluginCredential(t *testing.T, runtime *pluginhost.RuntimeHostServer, token string) {
	t.Helper()
	got, err := runtime.GetHostAPICredential(t.Context(), nil)
	if token == "" {
		if status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("temporary credential denial: %v", err)
		}
		return
	}
	if err != nil || got.GetToken() != token {
		t.Fatalf("temporary process could not use its approved installation grant: %v", err)
	}
}

func verifyPluginPermissionUpdate(t *testing.T, d *auditActionsDB, store *plugins.InstallationStore, service *plugins.PermissionService, cipher *secret.Cipher, admin int, i *plugins.Installation, credential pluginhost.HostAPICredential, archive func(string, []string, []string) plugins.ArchiveInput) pluginhost.HostAPICredential {
	t.Helper()
	ctx := t.Context()
	var err error
	next := archive("release-two", []string{ScopeAdminMonitorRead, ScopeAdminSessionsControl}, []string{ScopeAdminUsers})
	update := plugins.UpdateInstallationInput{Version: new("2"), InstallPath: new("/synthetic/plugin-two"), Archive: &next, IfInstallPath: &i.InstallPath}
	if err = store.Update(ctx, i.ID, update); !errors.Is(err, plugins.ErrPermissionsRequired) {
		t.Fatalf("expanded update was not held: %v", err)
	}
	still, err := store.GetByID(ctx, i.ID)
	if err != nil || still.Version != "1" || still.InstallPath != i.InstallPath {
		t.Fatalf("held update changed active release: %v", err)
	}
	before, err := service.Permissions(ctx, i.ID)
	if err != nil || before.PendingUpdate == nil {
		t.Fatalf("missing update proposal: %v", err)
	}
	stale := errors.New("stale review")
	if _, err = service.Approve(ctx, admin, i.ID, "update", nil, func(*plugins.PluginPermissions) error { return stale }); !errors.Is(err, stale) {
		t.Fatalf("stale review: %v", err)
	}
	after, err := service.Permissions(ctx, i.ID)
	if err != nil || after.Revision != before.Revision {
		t.Fatalf("failed guard mutated grant: %v", err)
	}
	if _, err = service.Approve(ctx, admin, i.ID, "update", nil, nil); err != nil {
		t.Fatal(err)
	}
	unchanged, err := d.keys.GetByKey(ctx, credential.Token)
	if err != nil || !slices.Equal(unchanged.Scopes, []string{ScopeAdminMonitorRead}) {
		t.Fatalf("candidate approval broadened old binary: %v", err)
	}
	var pendingID int64
	var pendingCipher string
	if err = d.pool.QueryRow(ctx, `SELECT pending_api_key_id,pending_api_key_ciphertext FROM plugin_permission_grants WHERE plugin_installation_id=$1`, i.ID).Scan(&pendingID, &pendingCipher); err != nil {
		t.Fatal(err)
	}
	pendingToken, err := cipher.Decrypt(pendingCipher, secret.RowAAD("plugin_permission_grants", "api_key_ciphertext", strconv.Itoa(i.ID)+":"+strconv.FormatInt(pendingID, 10)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.keys.GetByKey(ctx, pendingToken); !errors.Is(err, ErrAPIKeyNotFound) {
		t.Fatalf("candidate key authenticated before activation: %v", err)
	}
	next = verifyChangedPermissionCandidate(t, store, service, admin, i.ID, update, archive)
	verifyPluginActivationRollback(t, d, store, service, i, update, credential)
	activatePluginPermissionUpdate(t, d, store, service, i, update)
	if _, err = d.keys.GetByKey(ctx, credential.Token); !errors.Is(err, ErrAPIKeyNotFound) {
		t.Fatalf("old token survived replacement: %v", err)
	}
	if _, err = service.HostAPICredential(ctx, i.ID, i.InstallPath, i.RuntimeGeneration); !errors.Is(err, pluginhost.ErrHostAPINotGranted) {
		t.Fatalf("old runtime fetched replacement credential: %v", err)
	}
	i, err = store.GetByID(ctx, i.ID)
	if err != nil {
		t.Fatal(err)
	}
	credential, err = service.HostAPICredential(ctx, i.ID, i.InstallPath, i.RuntimeGeneration)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.keys.GetByKey(ctx, credential.Token); err != nil {
		t.Fatal(err)
	}
	return credential
}

func verifyChangedPermissionCandidate(t *testing.T, store *plugins.InstallationStore, service *plugins.PermissionService, admin, id int, update plugins.UpdateInstallationInput, archive func(string, []string, []string) plugins.ArchiveInput) plugins.ArchiveInput {
	t.Helper()
	ctx := t.Context()
	before, err := service.Permissions(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	// Same executable digest and version, different manifest/package: consent
	// must be tied to the reviewed archive rather than the binary alone.
	changed := archive(update.Archive.Checksum, []string{ScopeAdminMonitorRead, ScopeAdminSessionsControl, ScopeAdminUsers}, nil)
	*update.Archive = changed
	if err = store.Update(ctx, id, update); !errors.Is(err, plugins.ErrPermissionsRequired) {
		t.Fatalf("changed candidate reused old approval: %v", err)
	}
	after, err := service.Permissions(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if after.PendingUpdate == nil || after.PendingUpdate.Approved || after.PendingUpdate.Checksum == before.PendingUpdate.Checksum || !slices.Contains(after.PendingUpdate.RequiredScopes, ScopeAdminUsers) {
		t.Fatal("changed package did not replace the reviewed proposal")
	}
	if _, err = service.Approve(ctx, admin, id, "update", nil, nil); err != nil {
		t.Fatal(err)
	}
	return changed
}

// The old runtime must wait for an in-flight activation and then be refused;
// it must never receive a replacement release's credential.
func activatePluginPermissionUpdate(t *testing.T, d *auditActionsDB, store *plugins.InstallationStore, service *plugins.PermissionService, old *plugins.Installation, update plugins.UpdateInstallationInput) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = store.WithTx(tx).Update(ctx, old.ID, update); err != nil {
		t.Fatal(err)
	}
	var pid int
	if err = tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, e := service.HostAPICredential(ctx, old.ID, old.InstallPath, old.RuntimeGeneration)
		done <- e
	}()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			t.Fatalf("credential read bypassed activation lock: %v", err)
		case <-ctx.Done():
			t.Fatal("credential read did not wait on activation")
		case <-ticker.C:
			var blocked bool
			if err = d.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&blocked); err != nil {
				t.Fatal(err)
			}
			if !blocked {
				continue
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err = <-done; !errors.Is(err, pluginhost.ErrHostAPINotGranted) {
				t.Fatalf("old runtime acquired replacement credential: %v", err)
			}
			return
		}
	}
}

func verifyPluginCredentialAuthority(t *testing.T, d *auditActionsDB, store *plugins.InstallationStore, service *plugins.PermissionService, cipher *secret.Cipher, admin int, i *plugins.Installation, credential pluginhost.HostAPICredential) {
	t.Helper()
	ctx := t.Context()
	for _, request := range []struct {
		id         int
		path       string
		generation int64
	}{{i.ID + 1000000, i.InstallPath, i.RuntimeGeneration}, {i.ID, "/wrong/plugin", i.RuntimeGeneration}, {i.ID, i.InstallPath, i.RuntimeGeneration + 1}} {
		if _, err := service.HostAPICredential(ctx, request.id, request.path, request.generation); !errors.Is(err, pluginhost.ErrHostAPINotGranted) {
			t.Fatalf("wrong runtime identity: %v", err)
		}
	}
	// An override can only bind a temporary process. A normal installation
	// cannot obtain another installation's grant through this field.
	for _, test := range []struct {
		processID int
		boundID   int
		wantToken string
	}{
		{-1, 0, ""},
		{i.ID, i.ID + 1000000, credential.Token},
	} {
		runtime := pluginhost.NewRuntimeHostServerWithOptions(pluginhost.RuntimeHostOptions{
			InstallationID: test.processID, HostAPIInstallationID: test.boundID,
			InstallationPath: i.InstallPath, RuntimeGeneration: i.RuntimeGeneration,
			HostAPICredentials: service,
		})
		assertTemporaryPluginCredential(t, runtime, test.wantToken)
	}
	// A second service reconstructs credentials exclusively from shared durable state.
	replica := plugins.NewPermissionService(store, cipher, PluginHostAPIKeys{Keys: d.keys}, nil)
	if got, err := replica.HostAPICredential(ctx, i.ID, i.InstallPath, i.RuntimeGeneration); err != nil || got.Token != credential.Token {
		t.Fatal("second service could not retrieve durable credential")
	}
	if _, err := d.pool.Exec(ctx, `UPDATE users SET role='user' WHERE id=$1`, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := d.keys.GetByKey(ctx, credential.Token); !errors.Is(err, ErrAPIKeyNotFound) {
		t.Fatalf("demoted approver token: %v", err)
	}
	if _, err := replica.HostAPICredential(ctx, i.ID, i.InstallPath, i.RuntimeGeneration); !errors.Is(err, pluginhost.ErrHostAPINotGranted) {
		t.Fatalf("demoted approver credential: %v", err)
	}
	permission, err := service.Permissions(ctx, i.ID)
	if err != nil || permission.CredentialAvailable || permission.CredentialUsable {
		t.Fatalf("demoted approver still has available consent: %+v, %v", permission, err)
	}
	if _, err := d.pool.Exec(ctx, `UPDATE users SET role='admin' WHERE id=$1`, admin); err != nil {
		t.Fatal(err)
	}
}

func verifyPluginPermissionUninstall(t *testing.T, d *auditActionsDB, store *plugins.InstallationStore, service *plugins.PermissionService, admin, id int) {
	t.Helper()
	ctx := t.Context()
	if _, err := service.Approve(ctx, admin, id, "current", nil, nil); err != nil {
		t.Fatal(err)
	}
	i, err := store.GetByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := service.HostAPICredential(ctx, id, i.InstallPath, i.RuntimeGeneration)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Delete(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err = d.keys.GetByKey(ctx, credential.Token); !errors.Is(err, ErrAPIKeyNotFound) {
		t.Fatalf("uninstalled plugin token: %v", err)
	}
}

func verifyPluginActivationRollback(t *testing.T, d *auditActionsDB, store *plugins.InstallationStore, service *plugins.PermissionService, old *plugins.Installation, update plugins.UpdateInstallationInput, credential pluginhost.HostAPICredential) {
	t.Helper()
	ctx := t.Context()
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = store.WithTx(tx).Update(ctx, old.ID, update); err != nil {
		t.Fatal(err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = d.keys.GetByKey(ctx, credential.Token); err != nil {
		t.Fatalf("aborted activation revoked old credential: %v", err)
	}
	current, err := store.GetByID(ctx, old.ID)
	if err != nil || current.InstallPath != old.InstallPath {
		t.Fatalf("aborted activation changed package: %v", err)
	}
	permissions, err := service.Permissions(ctx, old.ID)
	if err != nil || permissions.PendingUpdate == nil || !permissions.PendingUpdate.Approved {
		t.Fatalf("aborted activation consumed approval: %v", err)
	}
}

func TestPluginPermissionDeclarationDB(t *testing.T) {
	d := newAuditActionsDB(t)
	ctx := t.Context()
	admin := d.account(t, "admin", false)
	cipher, err := secret.New(bytes.Repeat([]byte("d"), secret.MinMasterKeyLen))
	if err != nil {
		t.Fatal(err)
	}
	store := plugins.NewInstallationStore(d.pool, cipher)
	service := plugins.NewPermissionService(store, cipher, PluginHostAPIKeys{Keys: d.keys}, nil)
	for _, tc := range []struct {
		name     string
		required []string
		wantErr  error
	}{{"optional", nil, plugins.ErrInvalidPermissionSelection}, {"unsupported", []string{"admin:future:unknown"}, plugins.ErrUnsupportedPermissions}} {
		t.Run(tc.name, func(t *testing.T) {
			declaration, err := json.Marshal(map[string]any{"plugin_id": "permission-declaration-" + tc.name + d.suffix, "version": "1.0.0", "silo_api_version": "v1", "checksum": "fixture", "supported_platforms": []map[string]string{{"os": "linux", "arch": "amd64"}}, "capabilities": []map[string]string{{"type": "http_routes.v1", "id": "ui"}}, "host_api_permissions": plugins.HostAPIPermissions{Required: tc.required, Optional: []string{ScopeAdminMonitorRead, "admin:future:optional"}}})
			if err != nil {
				t.Fatal(err)
			}
			i, err := store.Create(ctx, plugins.CreateInstallationInput{PluginID: "permission-declaration-" + tc.name + d.suffix, Version: "1", InstallPath: "/synthetic/declaration", Enabled: true, Archive: plugins.ArchiveInput{ManifestJSON: declaration, Bytes: declaration, Checksum: "fixture"}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = d.pool.Exec(context.Background(), `DELETE FROM plugin_installations WHERE id=$1`, i.ID) })
			if _, err = service.Approve(ctx, admin, i.ID, "current", nil, nil); !errors.Is(err, tc.wantErr) {
				t.Fatalf("declaration approval: %v", err)
			}
			var keys int
			if err = d.pool.QueryRow(ctx, `SELECT count(*) FROM api_keys WHERE plugin_installation_id=$1`, i.ID).Scan(&keys); err != nil || keys != 0 {
				t.Fatalf("declaration minted a credential: %v", err)
			}
			if len(tc.required) == 0 {
				return
			}
			// Old-schema restoration has no grant row. Reconstruct declarations,
			// suspend required access and retain no historic consent before startup.
			if _, err = d.pool.Exec(ctx, `DELETE FROM plugin_permission_grants WHERE plugin_installation_id=$1`, i.ID); err != nil {
				t.Fatal(err)
			}
			if _, err = d.pool.Exec(ctx, `UPDATE plugin_installations SET enabled=true WHERE id=$1`, i.ID); err != nil {
				t.Fatal(err)
			}
			if err = store.EnsurePermissionGrants(ctx); err != nil {
				t.Fatal(err)
			}
			i, err = store.GetByID(ctx, i.ID)
			if err != nil || i.Enabled {
				t.Fatalf("restored required declaration was enabled: %v", err)
			}
			state, err := service.Permissions(ctx, i.ID)
			if err != nil || !state.Pending || !slices.Equal(state.RequiredScopes, tc.required) {
				t.Fatalf("restored declaration was not reviewable: %v", err)
			}
		})
	}
}

func verifySamePathPluginReplacement(t *testing.T, store *plugins.InstallationStore, service *plugins.PermissionService, id int, archive func(string, []string, []string) plugins.ArchiveInput) {
	t.Helper()
	ctx := t.Context()
	old, err := store.GetByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	replacement := archive("release-three", []string{ScopeAdminMonitorRead}, []string{ScopeAdminUsers})
	if err = store.Update(ctx, id, plugins.UpdateInstallationInput{Version: &old.Version, InstallPath: &old.InstallPath, Archive: &replacement}); err != nil {
		t.Fatal(err)
	}
	if _, err = service.HostAPICredential(ctx, id, old.InstallPath, old.RuntimeGeneration); !errors.Is(err, pluginhost.ErrHostAPINotGranted) {
		t.Fatalf("same-version repair retained old broker identity: %v", err)
	}
	current, err := store.GetByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.HostAPICredential(ctx, id, current.InstallPath, current.RuntimeGeneration); err != nil {
		t.Fatalf("replacement runtime credential: %v", err)
	}
}
