package apiv2

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Silo-Server/silo-server/internal/access"
	"github.com/Silo-Server/silo-server/internal/api/handlers"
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

	// Scoped subgroup key CAN update a child group and propagates RequireChildGroup on If-Match: *.
	res = do(t, h, http.MethodPut, Prefix+"/admin/access-groups/7", `{"name":"Sub Pod Updated"}`, scopedHeaders)
	if res.Code != http.StatusOK {
		t.Fatalf("scoped update child status = %d, want 200 (%s)", res.Code, res.Body.String())
	}
	if !groups.guard.Any || !groups.guard.RequireChildGroup {
		t.Fatalf("scoped update guard = %+v, want {Any:true RequireChildGroup:true}", groups.guard)
	}
	// Scoped subgroup key deleting a child group also propagates RequireChildGroup on If-Match: *.
	res = do(t, h, http.MethodDelete, Prefix+"/admin/access-groups/7", "", scopedHeaders)
	if res.Code != http.StatusNoContent {
		t.Fatalf("scoped delete child status = %d, want 204 (%s)", res.Code, res.Body.String())
	}
	if !groups.guard.Any || !groups.guard.RequireChildGroup {
		t.Fatalf("scoped delete guard = %+v, want {Any:true RequireChildGroup:true}", groups.guard)
	}

	// Unscoped admin CAN detach a child group via explicit "parent_group_id": null, with RequireChildGroup=false.
	res = do(t, h, http.MethodPut, Prefix+"/admin/access-groups/7", `{"parent_group_id":null}`, adminHeaders)
	if res.Code != http.StatusOK {
		t.Fatalf("unscoped detach child status = %d, want 200 (%s)", res.Code, res.Body.String())
	}
	if groups.guard.RequireChildGroup {
		t.Fatalf("unscoped update guard unexpectedly set RequireChildGroup: %+v", groups.guard)
	}
	if !groups.last.ParentGroupID.Set || groups.last.ParentGroupID.Value != nil {
		t.Fatalf("expected explicit null ParentGroupID update, got %+v", groups.last.ParentGroupID)
	}

	// Simulate TOCTOU where store rejects with access.ErrGroupChildRequired under lockGroup.
	groups.g.ParentGroupID = &parentID
	toctou := &childRequiredErrGroups{fakeAdminAccessGroups: groups}
	deps.AdminAccessGroups = toctou
	hTOCTOU := NewHandler(deps)
	requireProblem(t, do(t, hTOCTOU, http.MethodPut, Prefix+"/admin/access-groups/7", `{"name":"Race"}`, scopedHeaders), TypePermissionDenied)
	requireProblem(t, do(t, hTOCTOU, http.MethodDelete, Prefix+"/admin/access-groups/7", "", scopedHeaders), TypePermissionDenied)
	deps.AdminAccessGroups = groups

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

type childRequiredErrGroups struct {
	*fakeAdminAccessGroups
}

func (*childRequiredErrGroups) UpdateAdminAccessGroup(context.Context, int64, access.UpdateGroupInput, access.GroupPrecondition) (*access.Group, error) {
	return nil, access.ErrGroupChildRequired
}

func (*childRequiredErrGroups) DeleteAdminAccessGroup(context.Context, int64, access.GroupPrecondition) error {
	return access.ErrGroupChildRequired
}

func TestScopedAdminUsersKeyCannotRevokeAdminLoginSessionsOrDeleteAdmin(t *testing.T) {
	accounts := fixtureAdminAccounts()
	sessions := &fakeAdminLoginSessions{}
	deps := requestDeps(fixtureRequests())
	deps.AdminAccounts = accounts
	deps.AdminLoginSessions = sessions
	deps.Auth = apimw.NewAuthMiddleware(nil, nil,
		fakeAPIKeys{keys: map[string]*models.APIKey{
			"sa_users":    {ID: 1, UserID: 2, Scopes: []string{auth.ScopeAdminUsers}},
			"sa_unscoped": {ID: 2, UserID: 2},
		}},
		fakeUsers{users: map[int]*models.User{
			2: {ID: 2, Role: models.RoleAdmin, Enabled: true, IsOwner: true},
		}},
	)
	h := NewHandler(deps)
	scoped := with(bearer("sa_users"), "If-Match", "*")
	unscoped := with(bearer("sa_unscoped"), "If-Match", "*")

	// Target is an admin account: scoped admin:users key must be refused with 403 permission_denied.
	accounts.snapshot.User.Role = models.RoleAdmin
	requireProblem(t, do(t, h, http.MethodDelete, Prefix+"/admin/users/7/login-sessions", "", scoped), TypePermissionDenied)
	requireProblem(t, do(t, h, http.MethodDelete, Prefix+"/admin/users/7/login-sessions/00000000-0000-0000-0000-000000000001", "", scoped), TypePermissionDenied)
	requireProblem(t, do(t, h, http.MethodDelete, Prefix+"/admin/users/7", "", scoped), TypePermissionDenied)
	if sessions.writes != 0 || accounts.writes != 0 {
		t.Fatalf("scoped key modified admin target: session writes=%d account writes=%d", sessions.writes, accounts.writes)
	}

	// Unscoped admin key still works on admin target.
	if res := do(t, h, http.MethodDelete, Prefix+"/admin/users/7/login-sessions", "", unscoped); res.Code != http.StatusOK {
		t.Fatalf("unscoped revoke admin sessions = %d %s, want 200", res.Code, res.Body.String())
	}

	// Target is an ordinary user account: scoped admin:users key succeeds.
	accounts.snapshot.User.Role = models.RoleUser
	if res := do(t, h, http.MethodDelete, Prefix+"/admin/users/7/login-sessions", "", scoped); res.Code != http.StatusOK {
		t.Fatalf("scoped revoke user sessions = %d %s, want 200", res.Code, res.Body.String())
	}
	if res := do(t, h, http.MethodDelete, Prefix+"/admin/users/7", "", scoped); res.Code != http.StatusNoContent {
		t.Fatalf("scoped delete user = %d %s, want 204", res.Code, res.Body.String())
	}
}

func TestAdminRequestMediaDetailAndScopedModerationWithholding(t *testing.T) {
	reqs := fixtureAdminRequests()
	reqs.failed = true
	deps := requestDeps(fixtureRequests())
	deps.AdminRequests = reqs
	deps.Auth = apimw.NewAuthMiddleware(nil, nil,
		fakeAPIKeys{keys: map[string]*models.APIKey{
			"sa_mod":      {ID: 1, UserID: 2, Scopes: []string{auth.ScopeAdminRequestsModerate}},
			"sa_unscoped": {ID: 2, UserID: 2},
			"sa_demoted":  {ID: 3, UserID: 1, Scopes: []string{auth.ScopeAdminRequestsModerate}},
		}},
		fakeUsers{users: map[int]*models.User{
			1: {ID: 1, Role: models.RoleUser, Enabled: true},
			2: {ID: 2, Role: models.RoleAdmin, Enabled: true},
		}},
	)
	h := NewHandler(deps)
	scoped := bearer("sa_mod")
	unscoped := bearer("sa_unscoped")

	// Scoped admin:requests:moderate can read dedicated admin media-detail WITHOUT X-Profile-Id.
	res := do(t, h, http.MethodGet, Prefix+"/admin/requests/media-detail/movie/949", "", scoped)
	if res.Code != http.StatusOK {
		t.Fatalf("admin media-detail status = %d, want 200 (%s)", res.Code, res.Body.String())
	}
	if reqs.viewer.ProfileID != "" || !reqs.viewer.IsAdmin {
		t.Fatalf("viewer = %+v, want admin without profile", reqs.viewer)
	}
	var payload map[string]any
	if err := json.Unmarshal(res.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	for _, wantField := range []string{
		"media_type", "tmdb_id", "title", "original_title", "original_language", "origin_countries",
		"tagline", "overview", "release_date", "year", "runtime", "genres", "vote_average", "vote_count",
		"status", "content_rating", "production_companies", "networks", "director", "creators", "cast",
	} {
		if _, ok := payload[wantField]; !ok {
			t.Errorf("admin media-detail missing field %q in %s", wantField, res.Body.String())
		}
	}
	for _, forbidden := range []string{"in_watchlist", "following", "requested_by_viewer", "library_content_id"} {
		if _, ok := payload[forbidden]; ok {
			t.Errorf("admin media-detail unexpectedly contains viewer field %q", forbidden)
		}
	}

	// Removed user-surface routes are denied to admin:requests:moderate.
	requireProblem(t, do(t, h, http.MethodGet, Prefix+"/profiles", "", scoped), TypePermissionDenied)
	requireProblem(t, do(t, h, http.MethodGet, Prefix+"/requests/detail/movie/949", "", scoped), TypePermissionDenied)

	// Demoted user with admin:requests:moderate is denied.
	requireProblem(t, do(t, h, http.MethodGet, Prefix+"/admin/requests/media-detail/movie/949", "", bearer("sa_demoted")), TypePermissionDenied)

	// Moderation POST actions withhold deployment internals for scoped keys,
	// while keeping them for unscoped admins.
	for _, action := range []string{"approve", "decline", "cancel", "retry"} {
		scopedRes := do(t, h, http.MethodPost, Prefix+"/admin/requests/r-1/"+action, `{}`, scoped)
		if scopedRes.Code != http.StatusOK {
			t.Fatalf("scoped %s status = %d %s, want 200", action, scopedRes.Code, scopedRes.Body.String())
		}
		var scopedReq MediaRequest
		if err := json.Unmarshal(scopedRes.Body.Bytes(), &scopedReq); err != nil {
			t.Fatal(err)
		}
		if scopedReq.LastError != "" {
			t.Fatalf("scoped %s leaked request last_error: %q", action, scopedReq.LastError)
		}
		for _, target := range scopedReq.Targets {
			if target.LastError != "" || target.InstanceName != "" || target.RouteName != "" {
				t.Fatalf("scoped %s leaked target deployment internals: %+v", action, target)
			}
		}

		unscopedRes := do(t, h, http.MethodPost, Prefix+"/admin/requests/r-1/"+action, `{}`, unscoped)
		if unscopedRes.Code != http.StatusOK {
			t.Fatalf("unscoped %s status = %d %s, want 200", action, unscopedRes.Code, unscopedRes.Body.String())
		}
		var unscopedReq MediaRequest
		if err := json.Unmarshal(unscopedRes.Body.Bytes(), &unscopedReq); err != nil {
			t.Fatal(err)
		}
		if unscopedReq.LastError == "" {
			t.Fatalf("unscoped %s should preserve request last_error", action)
		}
	}
}

type maturityFakeAdminAccounts struct {
	*fakeAdminAccounts
}

func (*maturityFakeAdminAccounts) ListAdminAccountProfiles(context.Context, int) ([]handlers.AdminProfileView, error) {
	return []handlers.AdminProfileView{
		{ID: "p-parent", Name: "Parent", IsPrimary: true},
		{ID: "p-kid", Name: "Kid", IsChild: true, MaxContentRating: "PG", MaxAdvisoryAge: 10},
	}, nil
}

func TestListAdminAccountProfilesReturnsMaturityCaps(t *testing.T) {
	deps := requestDeps(fixtureRequests())
	deps.AdminAccounts = &maturityFakeAdminAccounts{fakeAdminAccounts: fixtureAdminAccounts()}
	h := NewHandler(deps)

	res := do(t, h, http.MethodGet, Prefix+"/admin/users/7/profiles", "", actingRequestAdmin)
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d %s, want 200", res.Code, res.Body.String())
	}
	var out Collection[AdminAccountProfile]
	if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Items) != 2 {
		t.Fatalf("items = %d, want 2", len(out.Items))
	}
	if out.Items[0].MaxContentRating != "" || out.Items[0].MaxAdvisoryAge != nil {
		t.Fatalf("parent maturity caps = (%q, %v), want (\"\", nil)", out.Items[0].MaxContentRating, out.Items[0].MaxAdvisoryAge)
	}
	if out.Items[1].MaxContentRating != "PG" || out.Items[1].MaxAdvisoryAge == nil || *out.Items[1].MaxAdvisoryAge != 10 {
		t.Fatalf("kid maturity caps = (%q, %v), want (\"PG\", 10)", out.Items[1].MaxContentRating, out.Items[1].MaxAdvisoryAge)
	}
}
