package apiv2

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Silo-Server/silo-server/internal/access"
	apimw "github.com/Silo-Server/silo-server/internal/api/middleware"
	"github.com/Silo-Server/silo-server/internal/auth"
	"github.com/Silo-Server/silo-server/internal/models"
)

func TestAdminAccessGroupHierarchyAndScopedSubgroups(t *testing.T) {
	parentID := int64(5)
	groups := fixtureAdminAccessGroups()
	groups.g.ParentGroupID = &parentID
	groups.g.StreamPriority = 100
	groups.g.GroupEvictionPolicy = access.GroupEvictionLongestRemaining
	groups.g.GroupEvictPausedFirst = true

	deps := requestDeps(fixtureRequests())
	deps.AdminAccessGroups = groups
	deps.Auth = apimw.NewAuthMiddleware(nil, nil,
		fakeAPIKeys{keys: map[string]*models.APIKey{
			"sa_unscoped":  {ID: 1, UserID: 2},
			"sa_subgroups": {ID: 2, UserID: 2, Scopes: []string{auth.ScopeAdminAccessGroupsSubgroups}},
		}},
		fakeUsers{users: map[int]*models.User{
			2: {ID: 2, Role: models.RoleAdmin, Enabled: true},
		}},
	)
	h := NewHandler(deps)
	scopedHeaders := with(bearer("sa_subgroups"), "If-Match", "*")
	adminHeaders := with(bearer("sa_unscoped"), "If-Match", "*")

	// Scoped subgroup key cannot create a top-level group (no parent_group_id).
	res := do(t, h, http.MethodPost, Prefix+"/admin/access-groups", `{"name":"Top Level"}`, scopedHeaders)
	if res.Code != http.StatusForbidden {
		t.Fatalf("scoped create top-level status = %d, want 403 (%s)", res.Code, res.Body.String())
	}

	// Scoped subgroup key CAN create a child group under a parent.
	res = do(t, h, http.MethodPost, Prefix+"/admin/access-groups",
		`{"name":"Sub Pod","parent_group_id":"5","stream_priority":110,"group_eviction_policy":"shortest_remaining","group_evict_paused_first":false}`,
		scopedHeaders)
	if res.Code != http.StatusCreated {
		t.Fatalf("scoped create child status = %d, want 201 (%s)", res.Code, res.Body.String())
	}
	if groups.created.ParentGroupID == nil || *groups.created.ParentGroupID != 5 {
		t.Fatalf("created.ParentGroupID = %v, want 5", groups.created.ParentGroupID)
	}
	if groups.created.StreamPriority != 110 || groups.created.GroupEvictionPolicy != access.GroupEvictionShortestRemaining {
		t.Fatalf("created priority/eviction = (%d, %q), want (110, shortest_remaining)", groups.created.StreamPriority, groups.created.GroupEvictionPolicy)
	}
	if groups.created.GroupEvictPausedFirst == nil || *groups.created.GroupEvictPausedFirst {
		t.Fatalf("created.GroupEvictPausedFirst = %v, want false", groups.created.GroupEvictPausedFirst)
	}

	// Scoped subgroup key CANNOT detach a child group to top-level ("parent_group_id": null).
	res = do(t, h, http.MethodPut, Prefix+"/admin/access-groups/7", `{"parent_group_id":null}`, scopedHeaders)
	if res.Code != http.StatusForbidden {
		t.Fatalf("scoped detach child status = %d, want 403 (%s)", res.Code, res.Body.String())
	}

	// Unscoped admin CAN detach a child group via explicit "parent_group_id": null.
	res = do(t, h, http.MethodPut, Prefix+"/admin/access-groups/7", `{"parent_group_id":null}`, adminHeaders)
	if res.Code != http.StatusOK {
		t.Fatalf("unscoped detach child status = %d, want 200 (%s)", res.Code, res.Body.String())
	}
	if !groups.last.ParentGroupID.Set || groups.last.ParentGroupID.Value != nil {
		t.Fatalf("expected explicit null ParentGroupID update, got %+v", groups.last.ParentGroupID)
	}

	// Scoped subgroup key CANNOT update or delete a top-level group.
	groups.g.ParentGroupID = nil
	res = do(t, h, http.MethodPut, Prefix+"/admin/access-groups/7", `{"name":"Hijacked"}`, scopedHeaders)
	if res.Code != http.StatusForbidden {
		t.Fatalf("scoped update top-level status = %d, want 403 (%s)", res.Code, res.Body.String())
	}
	res = do(t, h, http.MethodDelete, Prefix+"/admin/access-groups/7", "", scopedHeaders)
	if res.Code != http.StatusForbidden {
		t.Fatalf("scoped delete top-level status = %d, want 403 (%s)", res.Code, res.Body.String())
	}
	if !strings.Contains(res.Body.String(), "child access groups") {
		t.Fatalf("unexpected error body: %s", res.Body.String())
	}
}

func TestScopedAPIKeyCannotCreateOrHijackAdminInvitation(t *testing.T) {
	inv := fixtureInvitations()
	deps := requestDeps(fixtureRequests())
	deps.Invitations = inv
	deps.Auth = apimw.NewAuthMiddleware(nil, nil,
		fakeAPIKeys{keys: map[string]*models.APIKey{
			"sa_inv": {ID: 3, UserID: 2, Scopes: []string{auth.ScopeAdminInvitations}},
		}},
		fakeUsers{users: map[int]*models.User{
			2: {ID: 2, Role: models.RoleAdmin, Enabled: true},
		}},
	)
	h := NewHandler(deps)
	scoped := bearer("sa_inv")

	res := do(t, h, http.MethodPost, Prefix+"/admin/invitations", `{"delivery":"link","role":"admin"}`, scoped)
	if res.Code != http.StatusForbidden {
		t.Fatalf("scoped admin invite create status = %d, want 403 (%s)", res.Code, res.Body.String())
	}

	// Resending or revoking an existing admin invitation is also refused to scoped keys.
	inv.row.Role = models.RoleAdmin
	res = do(t, h, http.MethodPost, Prefix+"/admin/invitations/7/resend", `{}`, scoped)
	if res.Code != http.StatusForbidden {
		t.Fatalf("scoped admin invite resend status = %d, want 403 (%s)", res.Code, res.Body.String())
	}
	res = do(t, h, http.MethodDelete, Prefix+"/admin/invitations/7", "", scoped)
	if res.Code != http.StatusForbidden {
		t.Fatalf("scoped admin invite revoke status = %d, want 403 (%s)", res.Code, res.Body.String())
	}

	// Regular user invitation still works.
	inv.row.Role = models.RoleUser
	res = do(t, h, http.MethodPost, Prefix+"/admin/invitations", `{"delivery":"link","role":"user"}`, scoped)
	if res.Code != http.StatusCreated {
		t.Fatalf("scoped user invite create status = %d, want 201 (%s)", res.Code, res.Body.String())
	}
}
