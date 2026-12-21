package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Silo-Server/silo-server/internal/auth"
	"github.com/Silo-Server/silo-server/internal/plugins"
	"github.com/Silo-Server/silo-server/internal/secret"
)

// A row admitted before the host refused "." and ".." identities never loads.
// It must not fail either list: the admin list keeps it so it can be
// uninstalled, and the user settings list leaves it out.
func TestPluginListsKeepWorkingWithAnInvalidIdentityRowDB(t *testing.T) {
	pool, h := newPluginHandlerDB(t)

	pluginID := fmt.Sprintf("test.legacy-identity-%d", time.Now().UnixNano())
	installDir := t.TempDir()
	manifest := fmt.Sprintf(`{"pluginId":%q,"version":"..","checksum":"0","siloApiVersion":"v1",`+
		`"supportedPlatforms":[{"os":"linux","arch":"amd64"}]}`, pluginID)
	if err := os.WriteFile(filepath.Join(installDir, "manifest.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	var legacyID int
	err := pool.QueryRow(t.Context(),
		`INSERT INTO plugin_installations (plugin_id, version, install_path, enabled, update_policy)
		 VALUES ($1, '..', $2, true, 'manual')
		 RETURNING id`,
		pluginID, filepath.Join(installDir, "plugin")).Scan(&legacyID)
	if err != nil {
		t.Fatalf("seed legacy installation: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM plugin_installations WHERE id = $1`, legacyID)
	})

	listed, err := h.ListAdminPluginInstallations(t.Context())
	if err != nil {
		t.Fatalf("admin installations list: %v", err)
	}
	found := false
	for _, inst := range listed {
		found = found || inst.ID == legacyID
	}
	if !found {
		t.Errorf("admin installations list left out legacy installation %d", legacyID)
	}

	settings, err := h.ListUserPluginSettings(t.Context())
	if err != nil {
		t.Fatalf("user plugin settings list: %v", err)
	}
	for _, view := range settings {
		if view.PluginID == pluginID {
			t.Errorf("user plugin settings list includes the unloadable installation: %+v", view)
		}
	}
}

func TestPluginSettingsSkipLegacyRouteDB(t *testing.T) {
	pool, h := newPluginHandlerDB(t)
	seed := func(path string) string {
		t.Helper()
		id := fmt.Sprintf("test.route-%d", time.Now().UnixNano())
		dir := t.TempDir()
		manifest := fmt.Sprintf(`{"pluginId":%q,"version":"1.0.0","checksum":"0","siloApiVersion":"v1",
			"supportedPlatforms":[{"os":"linux","arch":"amd64"}],
			"capabilities":[{"type":"metadata_provider.v1","id":"fixture"}],
			"httpRoutes":[{"method":"GET","path":%q,"access":"authenticated","navigable":true,"navigationKind":"user"}]}`, id, path)
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(t.Context(), `INSERT INTO plugin_installations (plugin_id, version, install_path, enabled, update_policy)
			VALUES ($1, '1.0.0', $2, true, 'manual')`, id, filepath.Join(dir, "plugin")); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = pool.Exec(context.Background(), `DELETE FROM plugin_installations WHERE plugin_id = $1`, id)
		})
		return id
	}
	legacy, valid := seed("/lists/"), seed("/lists")
	settings, err := h.ListUserPluginSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, view := range settings {
		if view.PluginID == legacy {
			t.Error("listed a route that cannot be served")
		}
		found = found || view.PluginID == valid
	}
	if !found {
		t.Error("valid plugin missing from settings")
	}
}

// An enabled plugin whose stored archive no longer opens, on a host whose
// plugin cache is empty, never loads. The admin list keeps it, marked failed
// with the reason, the user settings list leaves it out, and turning it off
// answers with its row.
func TestPluginListsKeepWorkingWithAnUnreadableArchiveDB(t *testing.T) {
	pool, h := newPluginHandlerDB(t)

	pluginID := fmt.Sprintf("test.unreadable-archive-%d", time.Now().UnixNano())
	var brokenID int
	err := pool.QueryRow(t.Context(),
		`INSERT INTO plugin_installations (plugin_id, version, install_path, enabled, update_policy)
		 VALUES ($1, '1.0.0', $2, true, 'manual')
		 RETURNING id`,
		pluginID, filepath.Join(t.TempDir(), "plugin")).Scan(&brokenID)
	if err != nil {
		t.Fatalf("seed installation: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM plugin_installations WHERE id = $1`, brokenID)
	})
	if _, err := pool.Exec(t.Context(),
		`INSERT INTO plugin_archives (plugin_installation_id, manifest_json, checksum, archive_bytes)
		 VALUES ($1, '{}', '0', 'not a zip')`, brokenID); err != nil {
		t.Fatalf("seed damaged archive: %v", err)
	}

	listed, err := h.ListAdminPluginInstallations(t.Context())
	if err != nil {
		t.Fatalf("ListAdminPluginInstallations() error = %v", err)
	}
	var broken *PluginInstallationView
	for i := range listed {
		if listed[i].ID == brokenID {
			broken = &listed[i]
		}
	}
	switch {
	case broken == nil:
		t.Errorf("installations list left out installation %d", brokenID)
	case broken.Runtime == nil || broken.Runtime.State != string(plugins.ResidentFailed) || broken.Runtime.LastError == "":
		t.Errorf("installation %d runtime = %+v, want failed with the reason", brokenID, broken.Runtime)
	}

	if _, err := h.ListUserPluginSettings(t.Context()); err != nil {
		t.Fatalf("ListUserPluginSettings() error = %v", err)
	}

	disabled := false
	view, err := h.UpdateAdminPluginInstallation(t.Context(), brokenID, PluginInstallationUpdateInput{Enabled: &disabled})
	if err != nil {
		t.Fatalf("UpdateAdminPluginInstallation(enabled=false) error = %v", err)
	}
	if view.Enabled {
		t.Error("UpdateAdminPluginInstallation(enabled=false) answered with the plugin still enabled")
	}
}

// A replacement at the same version can reach the database before a peer
// invalidates its installation cache, or after its inventory query read the row.
func TestPluginInventoryDuringReplacementDB(t *testing.T) {
	pool, h := newPluginHandlerDB(t)
	ctx := t.Context()
	var id int
	if err := pool.QueryRow(ctx, `INSERT INTO plugin_installations (plugin_id, version, install_path, enabled, update_policy)
		VALUES ($1, '1.0.0', $2, true, 'manual') RETURNING id`,
		fmt.Sprintf("test.inventory-%d", time.Now().UnixNano()), filepath.Join(t.TempDir(), "plugin")).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM plugin_installations WHERE id = $1`, id)
	})
	old, err := h.installations.GetByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.service.IsInstallationEnabled(ctx, id); err != nil {
		t.Fatal(err)
	}
	replacement := filepath.Join(t.TempDir(), "plugin")
	if _, err := pool.Exec(ctx, `UPDATE plugin_installations SET install_path = $2 WHERE id = $1`, id, replacement); err != nil {
		t.Fatal(err)
	}
	check := func(list []PluginInstallationView, err error) {
		t.Helper()
		if err != nil {
			t.Error(err)
			return
		}
		for _, row := range list {
			if row.ID == id && row.InstallPath == replacement {
				return
			}
		}
		t.Error("inventory did not return the replacement")
	}
	check(h.ListAdminPluginInstallations(ctx))
	check(h.buildInstallationResponses(ctx, []*plugins.Installation{old}))
}

func newPluginHandlerDB(t *testing.T) (*pgxpool.Pool, *PluginHandler) {
	t.Helper()
	dsn := os.Getenv("SILO_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("SILO_TEST_DATABASE_URL is not set")
	}
	pool, err := pgxpool.New(t.Context(), dsn)
	if err != nil {
		t.Fatalf("connect test database: %v", err)
	}
	t.Cleanup(pool.Close)

	repositories := plugins.NewRepositoryStore(pool)
	installations := plugins.NewInstallationStore(pool)
	configs := plugins.NewRuntimeConfigStore(pool)
	return pool, &PluginHandler{
		repositories:  repositories,
		installations: installations,
		configs:       configs,
		service:       plugins.NewService(repositories, installations, configs, nil, nil, nil),
	}
}

// Required grant loss must remove links without hiding the admin's management
// row. A held update cannot take away the approved active package's links.
func TestPluginNavigationFollowsRequiredGrantsDB(t *testing.T) {
	pool, h := newPluginHandlerDB(t)
	ctx := t.Context()
	name := fmt.Sprintf("navigation-%d", time.Now().UnixNano())
	var admin int
	if err := pool.QueryRow(ctx, `INSERT INTO users(username,email,password_hash,role,permissions)
		VALUES($1,$2,'x','admin','{}') RETURNING id`, name, name+"@example.test").Scan(&admin); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.WithoutCancel(ctx), `DELETE FROM users WHERE id=$1`, admin) })
	cipher, err := secret.New(bytes.Repeat([]byte("n"), secret.MinMasterKeyLen))
	if err != nil {
		t.Fatal(err)
	}
	h.installations = plugins.NewInstallationStore(pool, cipher)
	h.service = plugins.NewService(h.repositories, h.installations, h.configs, nil, nil, nil)
	permissions := plugins.NewPermissionService(h.installations, cipher, auth.PluginHostAPIKeys{Keys: auth.NewAPIKeyRepository(pool)}, nil)
	h.service.SetPermissionService(permissions)
	installation, archive := createPluginNavigationFixture(t, pool, h, name, true)
	assertPluginNavigation(t, h, installation.ID, false, true)
	approve := func() {
		t.Helper()
		if _, err := permissions.Approve(ctx, admin, installation.ID, "current", nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	approve()
	if err := h.installations.Update(ctx, installation.ID, plugins.UpdateInstallationInput{Enabled: new(true)}); err != nil {
		t.Fatal(err)
	}
	assertPluginNavigation(t, h, installation.ID, true, false)
	if _, err := permissions.Revoke(ctx, admin, installation.ID, nil); err != nil {
		t.Fatal(err)
	}
	assertPluginNavigation(t, h, installation.ID, false, true)
	approve()
	assertPluginNavigation(t, h, installation.ID, true, false)
	update := archive([]string{auth.ScopeAdminUsers, auth.ScopeAdminSessionsControl})
	if err := h.installations.Update(ctx, installation.ID, plugins.UpdateInstallationInput{Version: new("2.0.0"), Archive: &update}); !errors.Is(err, plugins.ErrPermissionsRequired) {
		t.Fatalf("expanded update: %v", err)
	}
	assertPluginNavigation(t, h, installation.ID, true, true)
	if _, err := pool.Exec(ctx, `DELETE FROM plugin_permission_grants WHERE plugin_installation_id=$1`, installation.ID); err != nil {
		t.Fatal(err)
	}
	assertPluginNavigation(t, h, installation.ID, false, true)
	optional, _ := createPluginNavigationFixture(t, pool, h, name, false)
	assertPluginNavigation(t, h, optional.ID, true, false)
}

func createPluginNavigationFixture(t *testing.T, pool *pgxpool.Pool, h *PluginHandler, name string, required bool) (*plugins.Installation, func([]string) plugins.ArchiveInput) {
	t.Helper()
	ctx := t.Context()
	id := fmt.Sprintf("test.%s-%t", name, required)
	dir := t.TempDir()
	binary := []byte("synthetic navigation plugin")
	checksum := fmt.Sprintf("%x", sha256.Sum256(binary))
	archive := func(scopes []string) plugins.ArchiveInput {
		t.Helper()
		manifest, err := json.Marshal(map[string]any{
			"plugin_id": id, "version": "1.0.0", "silo_api_version": "v1", "checksum": checksum,
			"supported_platforms":  []map[string]string{{"os": "linux", "arch": "amd64"}},
			"capabilities":         []map[string]string{{"type": "http_routes.v1", "id": "ui"}},
			"host_api_permissions": plugins.HostAPIPermissions{Required: scopes, Optional: []string{auth.ScopeAdminMonitorRead}},
			"http_routes": []map[string]any{
				{"method": "GET", "path": "/home", "access": "authenticated", "navigable": true, "navigation_kind": "user"},
				{"method": "GET", "path": "/owner", "access": "admin", "navigable": true, "navigation_kind": "admin"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return plugins.ArchiveInput{ManifestJSON: manifest, Checksum: checksum, Bytes: append(binary, manifest...)}
	}
	var requiredScopes []string
	if required {
		requiredScopes = []string{auth.ScopeAdminUsers}
	}
	initial := archive(requiredScopes)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), initial.ManifestJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "plugin")
	if err := os.WriteFile(path, binary, 0o600); err != nil {
		t.Fatal(err)
	}
	installation, err := h.installations.Create(ctx, plugins.CreateInstallationInput{
		PluginID: id, Version: "1.0.0", InstallPath: path, Enabled: true, Archive: initial,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.WithoutCancel(ctx), `DELETE FROM plugin_installations WHERE id=$1`, installation.ID)
	})
	return installation, archive
}

func assertPluginNavigation(t *testing.T, h *PluginHandler, id int, navigable, pending bool) {
	t.Helper()
	ctx := t.Context()
	assertView := func(view PluginInstallationView) {
		t.Helper()
		if view.PermissionsPending != pending || len(view.Routes) != 2 {
			t.Fatalf("management view: pending=%v routes=%d, want pending=%v and two routes", view.PermissionsPending, len(view.Routes), pending)
		}
		for _, route := range view.Routes {
			if route.Navigable != navigable {
				t.Fatalf("route %s navigable=%v, want %v", route.Path, route.Navigable, navigable)
			}
		}
	}
	views, err := h.ListAdminPluginInstallations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, view := range views {
		if view.ID == id {
			found = true
			assertView(view)
		}
	}
	if !found {
		t.Fatal("management row disappeared")
	}
	installation, err := h.installations.GetByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	detail, err := h.buildInstallationResponse(ctx, installation, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertView(detail)
	users, err := h.ListUserPluginSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	listed := false
	for _, view := range users {
		listed = listed || view.ID == id
	}
	if listed != navigable {
		t.Fatalf("user navigation listed=%v, want %v", listed, navigable)
	}
	_, _, err = h.loadUserConfigInstallation(ctx, id)
	if (navigable && err != nil) || (!navigable && !errors.Is(err, plugins.ErrInstallationNotFound)) {
		t.Fatalf("direct user settings: %v", err)
	}
}
