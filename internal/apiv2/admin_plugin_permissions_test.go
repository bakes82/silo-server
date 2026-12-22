package apiv2

import (
	"context"
	"net/http"
	"testing"

	"github.com/Silo-Server/silo-server/internal/auth"
	"github.com/Silo-Server/silo-server/internal/plugins"
)

type fakePluginPermissions struct {
	row         plugins.PluginPermissions
	writes      int
	beforeWrite func()
}

func (f *fakePluginPermissions) Permissions(context.Context, int) (*plugins.PluginPermissions, error) {
	return &f.row, nil
}
func (f *fakePluginPermissions) Approve(_ context.Context, _, _ int, target string, optional []string, check plugins.ApprovalCheck) (*plugins.PluginPermissions, error) {
	if f.beforeWrite != nil {
		f.beforeWrite()
	}
	if err := check(&f.row); err != nil {
		return nil, err
	}
	f.writes++
	f.row.Revision++
	if target == "update" {
		f.row.PendingUpdate.Approved = true
		f.row.PendingUpdate.ApprovedScopes = append(f.row.PendingUpdate.RequiredScopes, optional...)
	} else {
		f.row.ApprovedScopes = append(f.row.RequiredScopes, optional...)
		f.row.CredentialUsable = true
		f.row.CredentialAvailable = true
		f.row.Pending = false
	}
	return &f.row, nil
}
func (f *fakePluginPermissions) Revoke(_ context.Context, _, _ int, check plugins.ApprovalCheck) (*plugins.PluginPermissions, error) {
	if err := check(&f.row); err != nil {
		return nil, err
	}
	f.writes++
	f.row.Revision++
	f.row.ApprovedScopes = nil
	f.row.CredentialUsable = false
	f.row.CredentialAvailable = false
	return &f.row, nil
}

func TestAdminPluginPermissionApprovalGuardsReviewedState(t *testing.T) {
	f := &fakePluginPermissions{row: plugins.PluginPermissions{InstallationID: 7, Revision: 1, RequiredScopes: []string{auth.ScopeAdminUsers}, Pending: true}}
	deps := requestDeps(fixtureRequests())
	deps.AdminPluginPermissions = f
	h := NewHandler(deps)
	path := Prefix + "/admin/plugins/installations/7/permissions"
	read := do(t, h, http.MethodGet, path, "", actingRequestAdmin)
	tag := read.Header().Get("ETag")
	if read.Code != http.StatusOK || tag == "" {
		t.Fatal(read.Code, read.Body.String())
	}
	cached := do(t, h, http.MethodGet, path, "", with(actingRequestAdmin, "If-None-Match", tag))
	if cached.Code != http.StatusNotModified || cached.Body.Len() != 0 {
		t.Fatal(cached.Code, cached.Body.String())
	}
	body := `{"target":"current","optional_scopes":[]}`
	requireProblem(t, do(t, h, http.MethodPut, path+"/approval", body, actingRequestAdmin), TypePreconditionRequired)
	if f.writes != 0 {
		t.Fatal("unguarded approval wrote grants")
	}
	// The package changes after the read but before the transaction evaluates consent.
	f.beforeWrite = func() { f.row.RequiredScopes = append(f.row.RequiredScopes, auth.ScopeAdminSessionsControl) }
	requireProblem(t, do(t, h, http.MethodPut, path+"/approval", body, with(actingRequestAdmin, "If-Match", tag)), TypePreconditionFailed)
	if f.writes != 0 {
		t.Fatal("stale approval wrote grants")
	}
	f.beforeWrite = nil
	tag = do(t, h, http.MethodGet, path, "", actingRequestAdmin).Header().Get("ETag")
	approved := do(t, h, http.MethodPut, path+"/approval", body, with(actingRequestAdmin, "If-Match", tag))
	if approved.Code != http.StatusOK || f.writes != 1 || approved.Header().Get("ETag") == tag {
		t.Fatal(approved.Code, approved.Body.String(), f.writes)
	}
	requireProblem(t, do(t, h, http.MethodDelete, path+"/approval", "", with(actingRequestAdmin, "If-Match", tag)), TypePreconditionFailed)
	revoked := do(t, h, http.MethodDelete, path+"/approval", "", with(actingRequestAdmin, "If-Match", approved.Header().Get("ETag")))
	if revoked.Code != http.StatusNoContent || f.row.CredentialUsable || f.writes != 2 {
		t.Fatal(revoked.Code, revoked.Body.String(), f.writes)
	}
}

func TestPluginPermissionValidatorIncludesCandidateAndLiveCredential(t *testing.T) {
	f := &fakePluginPermissions{row: plugins.PluginPermissions{InstallationID: 7, Revision: 1, CredentialUsable: true, PendingUpdate: &plugins.PendingPermissionUpdate{Version: "2.0.0", Checksum: "original", RequiredScopes: []string{auth.ScopeAdminUsers}}}}
	deps := requestDeps(fixtureRequests())
	deps.AdminPluginPermissions = f
	h := NewHandler(deps)
	path := Prefix + "/admin/plugins/installations/7/permissions"
	read := func() string { return do(t, h, "GET", path, "", actingRequestAdmin).Header().Get("ETag") }
	tag := read()
	f.row.CredentialUsable = false // For example, the approving account was disabled.
	if next := read(); next == tag {
		t.Fatal("live authority change did not change validator")
	} else {
		tag = next
	}
	f.beforeWrite = func() { f.row.PendingUpdate.Checksum = "replacement" }
	requireProblem(t, do(t, h, "PUT", path+"/approval", `{"target":"update","optional_scopes":[]}`, with(actingRequestAdmin, "If-Match", tag)), TypePreconditionFailed)
	if f.writes != 0 {
		t.Fatal("approval transferred to a different package")
	}
}

func TestAdminPluginPermissionCapabilityAndAuthority(t *testing.T) {
	deps := requestDeps(fixtureRequests())
	h := NewHandler(deps)
	path := Prefix + "/admin/plugins/permissions/capabilities"
	response := do(t, h, "GET", path, "", actingRequestAdmin)
	if response.Code != http.StatusOK {
		t.Fatal(response.Code, response.Body.String())
	}
	requireProblem(t, do(t, h, "GET", path, "", nil), TypeAuthenticationRequired)
	for _, scope := range pluginPermissionCatalog() {
		if scope.Audience != auth.APIKeyScopeAudienceAdmin {
			t.Fatal("profile scopes cannot be granted to installation authority", scope.Name)
		}
	}
}
