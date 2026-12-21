package apiv2

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Silo-Server/silo-server/internal/access"
	apimw "github.com/Silo-Server/silo-server/internal/api/middleware"
	"github.com/Silo-Server/silo-server/internal/auth"
	"github.com/Silo-Server/silo-server/internal/models"
)

type fakeAdminAccessGroups struct {
	g       access.Group
	writes  int
	race    bool
	last    access.UpdateGroupInput
	created access.CreateGroupInput
	guard   access.GroupPrecondition
}

func fixtureAdminAccessGroups() *fakeAdminAccessGroups {
	return &fakeAdminAccessGroups{g: access.Group{ID: 7, Revision: 11, Name: "Group", MaxPlaybackQuality: "original", MaxProfiles: 5, MemberCount: 3, CreatedAt: fixedTime(), UpdatedAt: fixedTime()}}
}
func (f *fakeAdminAccessGroups) GetAdminAccessGroup(context.Context, int64) (*access.Group, error) {
	g := f.g
	return &g, nil
}
func (f *fakeAdminAccessGroups) ListAdminAccessGroupsPage(_ context.Context, after *access.GroupPageKey, _ int) ([]access.Group, bool, error) {
	g := f.g
	if after != nil {
		g.ID = 8
	}
	return []access.Group{g}, after == nil, nil
}
func (f *fakeAdminAccessGroups) CreateAdminAccessGroup(_ context.Context, in access.CreateGroupInput) (*access.Group, error) {
	if err := access.ValidateGroupStreamPoolLimits(in.MaxStreams, in.MaxTranscodes, in.GroupMaxStreams, in.GroupMaxTranscodes); err != nil {
		return nil, err
	}
	f.created = in
	f.writes++
	g := f.g
	g.MaxStreams = in.MaxStreams
	g.MaxTranscodes = in.MaxTranscodes
	g.GroupMaxStreams = in.GroupMaxStreams
	g.GroupMaxTranscodes = in.GroupMaxTranscodes
	return &g, nil
}
func (f *fakeAdminAccessGroups) UpdateAdminAccessGroup(_ context.Context, _ int64, in access.UpdateGroupInput, guard access.GroupPrecondition) (*access.Group, error) {
	f.guard = guard
	if f.race {
		f.g.Revision++
		return nil, &access.GroupRevisionConflict{Current: &f.g}
	}
	nextMaxStreams, nextMaxTranscodes := f.g.MaxStreams, f.g.MaxTranscodes
	nextGroupStreams, nextGroupTranscodes := f.g.GroupMaxStreams, f.g.GroupMaxTranscodes
	if in.MaxStreams != nil {
		nextMaxStreams = *in.MaxStreams
	}
	if in.MaxTranscodes != nil {
		nextMaxTranscodes = *in.MaxTranscodes
	}
	if in.GroupMaxStreams != nil {
		nextGroupStreams = *in.GroupMaxStreams
	}
	if in.GroupMaxTranscodes != nil {
		nextGroupTranscodes = *in.GroupMaxTranscodes
	}
	if err := access.ValidateGroupStreamPoolLimits(nextMaxStreams, nextMaxTranscodes, nextGroupStreams, nextGroupTranscodes); err != nil {
		return nil, err
	}
	f.writes++
	f.last = in
	f.g.MaxStreams, f.g.MaxTranscodes = nextMaxStreams, nextMaxTranscodes
	f.g.GroupMaxStreams, f.g.GroupMaxTranscodes = nextGroupStreams, nextGroupTranscodes
	f.g.Revision++
	g := f.g
	return &g, nil
}
func (f *fakeAdminAccessGroups) DeleteAdminAccessGroup(_ context.Context, _ int64, guard access.GroupPrecondition) error {
	f.guard = guard
	f.writes++
	return nil
}
func TestAdminAccessGroupAuthenticationPolicy(t *testing.T) {
	credentials := []struct {
		name          string
		user          int
		scopes        []string
		reads, writes bool
	}{
		{"unscoped administrator", 2, nil, true, true},
		{"groups reader", 2, []string{auth.ScopeAdminAccessGroupsRead}, true, false},
		{"users manager", 2, []string{auth.ScopeAdminUsers}, false, false},
		{"ordinary account", 1, nil, false, false},
	}
	f := fixtureAdminAccessGroups()
	deps := requestDeps(fixtureRequests())
	deps.AdminAccessGroups = f
	keys := make(map[string]*models.APIKey, len(credentials))
	for i, credential := range credentials {
		keys["sa_"+strings.ReplaceAll(credential.name, " ", "_")] = &models.APIKey{ID: int64(i + 1), UserID: credential.user, Scopes: credential.scopes}
	}
	deps.Auth = apimw.NewAuthMiddleware(nil, nil, fakeAPIKeys{keys: keys}, fakeUsers{users: map[int]*models.User{1: {ID: 1, Role: "user", Enabled: true}, 2: {ID: 2, Role: "admin", Enabled: true}}})
	h := NewHandler(deps)
	for _, credential := range credentials {
		t.Run(credential.name, func(t *testing.T) {
			*f = *fixtureAdminAccessGroups()
			for _, op := range []struct {
				method, path, body string
				status             int
			}{
				{http.MethodGet, "/admin/access-groups", "", 200}, {http.MethodGet, "/admin/access-groups/7", "", 200},
				{http.MethodPost, "/admin/access-groups", `{"name":"Tool"}`, 201}, {http.MethodPut, "/admin/access-groups/7", `{"name":"New"}`, 200}, {http.MethodDelete, "/admin/access-groups/7", "", 204},
			} {
				got := do(t, h, op.method, Prefix+op.path, op.body, with(bearer("sa_"+strings.ReplaceAll(credential.name, " ", "_")), "If-Match", "*"))
				allowed := credential.writes
				if op.method == http.MethodGet {
					allowed = credential.reads
				}
				expected := http.StatusForbidden
				if allowed {
					expected = op.status
				}
				if got.Code != expected {
					t.Fatalf("%s %s: %d %s", op.method, op.path, got.Code, got.Body.String())
				}
			}
			if !credential.writes && f.writes != 0 {
				t.Fatal("denied writer reached service")
			}
		})
	}
}

func TestAdminAccessGroupStreamPoolRoundTripAndValidation(t *testing.T) {
	f := fixtureAdminAccessGroups()
	deps := requestDeps(fixtureRequests())
	deps.AdminAccessGroups = f
	deps.Auth = apimw.NewAuthMiddleware(nil, nil,
		fakeAPIKeys{keys: map[string]*models.APIKey{"sa_admin": {ID: 1, UserID: 2}}},
		fakeUsers{users: map[int]*models.User{2: {ID: 2, Role: "admin", Enabled: true}}},
	)
	h := NewHandler(deps)
	headers := with(bearer("sa_admin"), "If-Match", "*")

	created := do(t, h, http.MethodPost, Prefix+"/admin/access-groups", `{"name":"Family","max_streams":2,"max_transcodes":1,"group_max_streams":5,"group_max_transcodes":2}`, headers)
	if created.Code != http.StatusCreated {
		t.Fatalf("create = %d %s, want 201", created.Code, created.Body.String())
	}
	if f.created.GroupMaxStreams != 5 || f.created.GroupMaxTranscodes != 2 {
		t.Fatalf("created pools = (%d, %d), want (5, 2)", f.created.GroupMaxStreams, f.created.GroupMaxTranscodes)
	}
	if !strings.Contains(created.Body.String(), `"group_max_streams":5`) || !strings.Contains(created.Body.String(), `"group_max_transcodes":2`) {
		t.Fatalf("create body missing group pool fields: %s", created.Body.String())
	}

	invalidCreate := do(t, h, http.MethodPost, Prefix+"/admin/access-groups", `{"name":"Invalid","max_streams":4,"group_max_streams":2}`, headers)
	if invalidCreate.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid create = %d %s, want 422", invalidCreate.Code, invalidCreate.Body.String())
	}

	updated := do(t, h, http.MethodPut, Prefix+"/admin/access-groups/7", `{"max_streams":2,"group_max_streams":4,"group_max_transcodes":1}`, headers)
	if updated.Code != http.StatusOK {
		t.Fatalf("update = %d %s, want 200", updated.Code, updated.Body.String())
	}

	invalidPartialUpdate := do(t, h, http.MethodPut, Prefix+"/admin/access-groups/7", `{"group_max_streams":1}`, headers)
	if invalidPartialUpdate.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid partial update = %d %s, want 422", invalidPartialUpdate.Code, invalidPartialUpdate.Body.String())
	}
}
