package plugins

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
)

// Exercise real package inspection and transactions: a permission hold must
// survive updater restart without repeatedly downloading the same binary, while
// a replacement published under the same version must still be inspected.
func TestAutoUpdatePermissionHoldDB(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		name := "binary"
		if legacy {
			name = "legacy archive"
		}
		t.Run(name, func(t *testing.T) {
			pool := builtinGuardTestPool(t)
			ctx := t.Context()
			store := NewInstallationStore(pool, instanceStateTestCipher(t))
			repos := NewRepositoryStore(pool)
			repo, err := repos.Create(ctx, CreateRepositoryInput{URL: "https://example.invalid/permission-hold-" + time.Now().UTC().Format("150405.000000000"), Enabled: new(true)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM plugin_repositories WHERE id=$1`, repo.ID) })
			manifest := testPluginManifest(t, "test.permission-hold-"+time.Now().UTC().Format("150405.000000000"), "1.0.0")
			var payload []byte
			var downloads atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { downloads.Add(1); _, _ = w.Write(payload) }))
			t.Cleanup(server.Close)
			installer := NewInstaller(store, InstallerOptions{BaseDir: t.TempDir(), HTTPClient: server.Client()})
			binary := []byte("#!/bin/sh\nexit 0\n")
			manifest.Checksum = sha256Hex(binary)
			result, err := installer.installBinary(ctx, binary, sha256Hex(binary), manifest, nil, &repo.ID, unsignedSignature, false)
			if err != nil {
				t.Fatal(err)
			}
			id := result.Installation.ID
			t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM plugin_installations WHERE id=$1`, id) })
			if err := store.Update(ctx, id, UpdateInstallationInput{UpdatePolicy: new("auto")}); err != nil {
				t.Fatal(err)
			}
			manifest.Version = "2.0.0"
			manifest.HostApiPermissions = &pluginv1.HostAPIPermissions{Required: []string{"admin:monitor:read"}}
			target := &ResolvedCatalogInstall{RepositoryID: repo.ID, PluginID: manifest.PluginId, Version: manifest.Version, ArchiveURL: server.URL, LegacyArchive: legacy}
			payload, target.Checksum = permissionHoldCandidate(t, manifest, legacy)
			catalog := &fakeAutoUpdateCatalog{entries: []CatalogEntry{{RepositoryID: repo.ID, Manifest: manifest}}, resolved: target}
			changes := 0
			newUpdater := func() *AutoUpdateService {
				return NewAutoUpdateService(repos, store, catalog, installer, nil, func(context.Context) { changes++ })
			}
			check := func(updater *AutoUpdateService) {
				checkHeldUpdate(t, updater, store, result.Installation)
			}
			updater := newUpdater()
			check(updater)
			if changes != 1 {
				t.Errorf("committed proposal did not notify administrators: %d", changes)
			}
			before, err := readPermissionRecord(ctx, pool, id)
			if err != nil || before.PendingUpdate == nil {
				t.Fatalf("missing proposal: %v", err)
			}
			check(updater)
			check(newUpdater())
			wantDownloads := int32(1)
			if legacy {
				wantDownloads = 3
			} // No catalog digest: inspect bytes on each pass.
			if !legacy && changes != 1 {
				t.Errorf("unchanged held binary published redundant notifications: %d", changes)
			}
			if downloads.Load() != wantDownloads {
				t.Errorf("repeated held candidate downloads = %d, want %d", downloads.Load(), wantDownloads)
			}
			if !legacy {
				// Restore may carry the proposal without its installation notice.
				if _, err := pool.Exec(ctx, `UPDATE plugin_installations SET available_version=NULL WHERE id=$1`, id); err != nil {
					t.Fatal(err)
				}
				check(newUpdater())
				if downloads.Load() != wantDownloads {
					t.Error("restoring the update notice downloaded the held package again")
				}
			}
			manifest.HostApiPermissions.Required = []string{"admin:users"}
			payload, target.Checksum = permissionHoldCandidate(t, manifest, legacy)
			check(newUpdater())
			after, err := readPermissionRecord(ctx, pool, id)
			if err != nil || after.PendingUpdate == nil {
				t.Fatalf("missing changed proposal: %v", err)
			}
			if downloads.Load() != wantDownloads+1 || before.PendingUpdate.Checksum == after.PendingUpdate.Checksum || after.PendingUpdate.RequiredScopes[0] != "admin:users" {
				t.Error("changed same-version package was not inspected and staged")
			}
			approveHeldUpdateForTest(t, store, id, manifest.PluginId)
			summary, err := newUpdater().Check(ctx, AutoUpdateOptions{})
			if err != nil || summary.UpdatesApplied != 1 || summary.FailedOperations != 0 || downloads.Load() != wantDownloads+2 {
				t.Fatalf("approved proposal remained held: %+v, %v", summary, err)
			}
			activated, err := store.GetByID(ctx, id)
			if err != nil || activated.Version != "2.0.0" {
				t.Fatalf("approved update did not activate: %+v, %v", activated, err)
			}
		})
	}
}

func TestServicePermissionHoldNotifiesAfterCommitDB(t *testing.T) {
	f := newArchiveLinkFixture(t)
	ctx := t.Context()
	result, err := f.service.InstallRemote(ctx, InstallArchiveRequest{ArchiveURL: f.url("1.0.0")})
	if err != nil {
		t.Fatal(err)
	}
	manifest := testPluginManifest(t, f.pluginID, "2.0.0")
	manifest.HostApiPermissions = &pluginv1.HostAPIPermissions{Required: []string{"admin:monitor:read"}}
	path := filepath.Join(t.TempDir(), "candidate.zip")
	writePluginArchive(t, path, manifest)
	f.archives["2.0.0"], err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	notified := false
	f.service.AddLifecycleHook(func(ctx context.Context) {
		r, err := readPermissionRecord(ctx, f.store.pool, result.Installation.ID)
		if err != nil || r.PendingUpdate == nil {
			t.Errorf("notification preceded proposal commit: %v", err)
			return
		}
		notified = true
	})
	if _, err := f.service.InstallRemote(ctx, InstallArchiveRequest{ArchiveURL: f.url("2.0.0")}); !errors.Is(err, ErrPermissionsRequired) {
		t.Fatalf("expected permission hold: %v", err)
	}
	if !notified {
		t.Error("committed permission proposal did not notify lifecycle subscribers")
	}
}

// The permission service itself is covered through the real issuer in auth;
// seed its committed result here to exercise the updater's resumption path.
func approveHeldUpdateForTest(t *testing.T, store *InstallationStore, id int, pluginID string) {
	t.Helper()
	ctx := t.Context()
	var admin int
	if err := store.pool.QueryRow(ctx, `INSERT INTO users(username,email,password_hash,role,enabled)
	 VALUES($1,$2,'synthetic-unusable-password','admin',true) RETURNING id`, pluginID, pluginID+"@example.invalid").Scan(&admin); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = store.pool.Exec(context.Background(), `DELETE FROM users WHERE id=$1`, admin) })
	var key int64
	if err := store.pool.QueryRow(ctx, `INSERT INTO api_keys(user_id,label,key_hash,key_prefix,scopes,plugin_installation_id)
	 VALUES($1,'permission hold fixture',$2,'sa_aaaaaaaa',ARRAY['admin:users'],$3) RETURNING id`, admin, sha256Hex([]byte(pluginID)), id).Scan(&key); err != nil {
		t.Fatal(err)
	}
	ciphertext, err := store.cipher.Encrypt("synthetic-key", hostAPIKeyAAD(id, key))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.pool.Exec(ctx, `UPDATE plugin_permission_grants SET pending_approved_scopes=ARRAY['admin:users'],pending_api_key_id=$2,pending_api_key_ciphertext=$3,revision=revision+1 WHERE plugin_installation_id=$1`, id, key, ciphertext); err != nil {
		t.Fatal(err)
	}
}

func checkHeldUpdate(t *testing.T, updater *AutoUpdateService, store *InstallationStore, original *Installation) {
	t.Helper()
	summary, err := updater.Check(t.Context(), AutoUpdateOptions{})
	if err != nil || summary.FailedOperations != 0 || summary.UpdatesApplied != 0 {
		t.Errorf("permission hold should be an available update, not failure or applied release: %+v, %v", summary, err)
	}
	current, err := store.GetByID(t.Context(), original.ID)
	if err != nil {
		t.Fatal(err)
	}
	if current.Version != "1.0.0" || current.InstallPath != original.InstallPath || current.UpdateFailure != nil {
		t.Errorf("hold changed running release or recorded failure: %+v", current)
	}
	if current.AvailableVersion == nil || *current.AvailableVersion != "2.0.0" {
		t.Error("held update is not available for activation after approval")
	}
}

func permissionHoldCandidate(t *testing.T, manifest *pluginv1.PluginManifest, legacy bool) ([]byte, string) {
	t.Helper()
	if !legacy {
		payload := manifestScript(t, manifest, "")
		return payload, sha256Hex(payload)
	}
	path := filepath.Join(t.TempDir(), "candidate.zip")
	writePluginArchive(t, path, manifest)
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return payload, ""
}
