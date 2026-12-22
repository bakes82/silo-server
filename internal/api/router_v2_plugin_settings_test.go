package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Silo-Server/silo-server/internal/access"
	apimw "github.com/Silo-Server/silo-server/internal/api/middleware"
	"github.com/Silo-Server/silo-server/internal/apiv2"
	"github.com/Silo-Server/silo-server/internal/auth"
	"github.com/Silo-Server/silo-server/internal/clientip"
	"github.com/Silo-Server/silo-server/internal/config"
	"github.com/Silo-Server/silo-server/internal/models"
	"github.com/Silo-Server/silo-server/internal/plugins"
	"github.com/Silo-Server/silo-server/internal/secret"
)

type v2WiringIdentity struct {
	role   string
	userID int
}

func (f v2WiringIdentity) ValidateToken(string) (*auth.Claims, error) {
	userID := f.userID
	if userID == 0 {
		userID = 1
	}
	return &auth.Claims{UserID: userID, Role: f.role, SessionID: "s1", TokenType: auth.TokenTypeAccess}, nil
}

func (f v2WiringIdentity) ActiveSession(context.Context, string, int) (auth.SessionAuthority, bool, error) {
	return auth.SessionAuthority{Role: f.role, Purpose: models.SessionPurposeAccount}, true, nil
}

type v2WiringViewer struct{}

func (v2WiringViewer) Resolve(context.Context, access.ResolveInput) (access.Scope, error) {
	return access.Scope{}, nil
}

// TestV2PluginSettingsWiredWhenPluginsConfigured guards the construction
// order in newChiRouter: the user-scoped plugin settings handler used to be
// built inside the /api/v1/settings route group, after the v2 dependency set
// was sealed, so every v2 plugin-settings operation answered 503
// dependency_unavailable on a server that had plugins configured.
func TestV2PluginSettingsWiredWhenPluginsConfigured(t *testing.T) {
	cfg, err := config.LoadFromDB(map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	// A pool whose target never answers: DB-backed handlers register and
	// every query fails, which is enough to tell "not wired" from "wired".
	pool, err := pgxpool.New(context.Background(), "postgres://nobody:nobody@127.0.0.1:1/none?sslmode=disable&connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	cipher, err := secret.New(bytes.Repeat([]byte{0}, secret.MinMasterKeyLen))
	if err != nil {
		t.Fatal(err)
	}
	var sealed *apiv2.Dependencies
	deps := Dependencies{
		Config:           cfg,
		AppContext:       context.Background(),
		DB:               pool,
		SecretCipher:     cipher,
		ClientIPResolver: clientip.NewResolver(nil),
		NodeID:           "v2-plugin-settings",
		PublicURL:        "https://silo.example.test",
		PluginService:    &plugins.Service{},
		PluginHTTPProxy:  &plugins.HTTPProxy{},
		PluginUserConfig: plugins.NewUserConfigStore(nil, nil),
		v2Wiring:         func(d apiv2.Dependencies) { sealed = &d },
	}
	if h := newChiRouter(deps); h == nil {
		t.Fatal("router did not build")
	}
	if sealed == nil {
		t.Fatal("v2 wiring probe never ran")
	}
	if sealed.PluginContent == nil || !sealed.PluginContent.ContentAvailable() {
		t.Fatal("configured plugin content missing from sealed v2 dependency")
	}
	if sealed.PluginSettings == nil {
		t.Fatal("v2 PluginSettings is nil although PluginService and PluginUserConfig are configured")
	}

	// Drive the sealed set through the real v2 handler with the gates faked
	// so the request reaches the operation: the answer must come from the
	// plugin handler (here a failed query on the dead pool), never from the
	// dependency_unavailable fallback.
	v2 := *sealed
	member := v2WiringIdentity{role: models.RoleUser}
	v2.Auth = apimw.NewAuthMiddleware(member, member, nil, nil)
	v2.ViewerAccess = apimw.NewViewerAccessMiddleware(v2WiringViewer{})
	req := httptest.NewRequest(http.MethodGet, "/api/v2/settings/plugins", nil)
	req.Header.Set("Authorization", "Bearer member")
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	apiv2.NewHandler(v2).ServeHTTP(rec, req)
	if rec.Code == http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), "dependency_unavailable") {
		t.Fatalf("listPluginSettings answered as unwired: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Code == http.StatusUnauthorized {
		t.Fatalf("faked auth gate did not admit the request: %s", rec.Body.String())
	}
}

func TestV2PluginProvisionStatusUsesDeclaringReplicaLookup(t *testing.T) {
	cfg, err := config.LoadFromDB(map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(t.Context(), "postgres://nobody:nobody@127.0.0.1:1/none?sslmode=disable&connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	cipher, err := secret.New(bytes.Repeat([]byte{0}, secret.MinMasterKeyLen))
	if err != nil {
		t.Fatal(err)
	}
	conflict := plugins.ProvisionStatus{
		PluginID: "silo.auth.oidc",
		Version:  "0.1.2",
		State:    "refused",
		Detail:   "Another API process is applying a plugin provisioning declaration.",
	}
	var v2 apiv2.Dependencies
	deps := Dependencies{
		Config:           cfg,
		AppContext:       t.Context(),
		DB:               pool,
		SecretCipher:     cipher,
		ClientIPResolver: clientip.NewResolver(nil),
		NodeID:           "v2-plugin-provision-status",
		PluginProvisionStatus: func(context.Context) ([]plugins.ProvisionStatus, error) {
			return []plugins.ProvisionStatus{conflict}, nil
		},
		v2Wiring: func(d apiv2.Dependencies) { v2 = d },
	}
	newChiRouter(deps)
	admin := v2WiringIdentity{role: models.RoleAdmin}
	v2.Auth = apimw.NewAuthMiddleware(admin, admin, nil, nil)
	v2.ViewerAccess = apimw.NewViewerAccessMiddleware(v2WiringViewer{})
	req := httptest.NewRequest(http.MethodGet, "/api/v2/admin/plugins/provisioning-status", nil)
	req.Header.Set("Authorization", "Bearer admin")
	rec := httptest.NewRecorder()
	apiv2.NewHandler(v2).ServeHTTP(rec, req)
	var body apiv2.Collection[apiv2.AdminPluginProvisionStatus]
	if err := json.Unmarshal(rec.Body.Bytes(), &body); rec.Code != http.StatusOK || err != nil {
		t.Fatalf("status = %d, body = %s, error = %v", rec.Code, rec.Body, err)
	}
	if len(body.Items) != 1 || body.Items[0] != apiv2.AdminPluginProvisionStatus(conflict) {
		t.Fatalf("status response = %+v, want the local refusal", body)
	}
}

// TestV2ApprovedPluginCanEnableDB exercises the actual router dependency wiring:
// the lifecycle handler must receive the cipher used to seal approved grants.
// Without it, enabling an approved plugin incorrectly returns approval required.
func TestV2ApprovedPluginCanEnableDB(t *testing.T) {
	dsn := os.Getenv("SILO_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("SILO_TEST_DATABASE_URL is not set")
	}
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	name := "router-grants-" + uuid.NewString()[:8]
	var adminID int
	if err := pool.QueryRow(ctx, `INSERT INTO users (username, email, password_hash, role, permissions)
		VALUES ($1, $2, 'x', 'admin', '{}') RETURNING id`, name, name+"@example.test").Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.WithoutCancel(ctx), `DELETE FROM users WHERE id=$1`, adminID) })
	cipher, err := secret.New(bytes.Repeat([]byte("p"), secret.MinMasterKeyLen))
	if err != nil {
		t.Fatal(err)
	}
	store := plugins.NewInstallationStore(pool, cipher)
	permissions := plugins.NewPermissionService(store, cipher, auth.PluginHostAPIKeys{Keys: auth.NewAPIKeyRepository(pool)}, nil)
	manifest, err := json.Marshal(map[string]any{
		"plugin_id": name, "version": "1.0.0", "silo_api_version": "v1", "checksum": "router-test",
		"supported_platforms":  []map[string]string{{"os": "linux", "arch": "amd64"}},
		"capabilities":         []map[string]string{{"type": "http_routes.v1", "id": "ui"}},
		"host_api_permissions": plugins.HostAPIPermissions{Required: []string{auth.ScopeAdminMonitorRead}},
	})
	if err != nil {
		t.Fatal(err)
	}
	installation, err := store.Create(ctx, plugins.CreateInstallationInput{
		PluginID: name, Version: "1.0.0", InstallPath: "/synthetic/router-grants/plugin", Enabled: false,
		Archive: plugins.ArchiveInput{ManifestJSON: manifest, Checksum: "router-test", Bytes: []byte("synthetic plugin archive")},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.WithoutCancel(ctx), `DELETE FROM plugin_installations WHERE id=$1`, installation.ID)
	})
	cfg, err := config.LoadFromDB(map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	service := plugins.NewService(plugins.NewRepositoryStore(pool), store, plugins.NewRuntimeConfigStore(pool, cipher), nil, nil, nil)
	service.SetPermissionService(permissions)
	var v2 apiv2.Dependencies
	newChiRouter(Dependencies{
		Config: cfg, AppContext: ctx, DB: pool, SecretCipher: cipher,
		ClientIPResolver: clientip.NewResolver(nil), NodeID: "v2-plugin-permission-enable",
		PluginService: service, PluginUserConfig: plugins.NewUserConfigStore(nil, nil),
		v2Wiring: func(d apiv2.Dependencies) { v2 = d },
	})
	admin := v2WiringIdentity{role: models.RoleAdmin, userID: adminID}
	v2.Auth = apimw.NewAuthMiddleware(admin, admin, nil, nil)
	v2.ViewerAccess = apimw.NewViewerAccessMiddleware(v2WiringViewer{})
	handler := apiv2.NewHandler(v2)
	path := "/api/v2/admin/plugins/installations/" + strconv.Itoa(installation.ID)
	request := func(method, path, body, tag string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer admin")
		req.Header.Set("Content-Type", "application/json")
		if tag != "" {
			req.Header.Set("If-Match", tag)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if rec := request(http.MethodPut, path, `{"enabled":true}`, ""); rec.Code != http.StatusConflict {
		t.Fatalf("unapproved enable: status=%d body=%s", rec.Code, rec.Body)
	}
	view := request(http.MethodGet, path+"/permissions", "", "")
	if view.Code != http.StatusOK || view.Header().Get("ETag") == "" {
		t.Fatalf("read permissions: status=%d body=%s", view.Code, view.Body)
	}
	approval := request(http.MethodPut, path+"/permissions/approval", `{"target":"current","optional_scopes":[]}`, view.Header().Get("ETag"))
	if approval.Code != http.StatusOK {
		t.Fatalf("approve permissions: status=%d body=%s", approval.Code, approval.Body)
	}
	if rec := request(http.MethodPut, path, `{"enabled":true}`, ""); rec.Code != http.StatusOK {
		t.Fatalf("approved enable: status=%d body=%s", rec.Code, rec.Body)
	}
	current, err := store.GetByID(ctx, installation.ID)
	if err != nil || !current.Enabled {
		t.Fatalf("enabled installation was not persisted: installation=%+v error=%v", current, err)
	}
}
