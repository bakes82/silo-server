package auth

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/Silo-Server/silo-server/internal/plugins"
	"github.com/Silo-Server/silo-server/internal/secret"
)

func TestPluginPermissionCommittedResponseDB(t *testing.T) {
	d := newAuditActionsDB(t)
	ctx := t.Context()
	admin := d.account(t, "admin", false)
	cipher, err := secret.New(bytes.Repeat([]byte("r"), secret.MinMasterKeyLen))
	if err != nil {
		t.Fatal(err)
	}
	store := plugins.NewInstallationStore(d.pool, cipher)
	i, err := store.Create(ctx, plugins.CreateInstallationInput{PluginID: "permission-response-" + d.suffix, Version: "1", InstallPath: "/synthetic/response", Enabled: true,
		Archive: plugins.ArchiveInput{Checksum: "synthetic", Bytes: []byte("synthetic archive"), ManifestJSON: []byte(`{"host_api_permissions":{"optional":["admin:monitor:read"]}}`)}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.pool.Exec(context.Background(), `DELETE FROM plugin_installations WHERE id=$1`, i.ID) })
	service := plugins.NewPermissionService(store, cipher, PluginHostAPIKeys{Keys: d.keys}, nil)
	if _, err = service.Approve(ctx, admin, i.ID, "current", nil, nil); !errors.Is(err, plugins.ErrInvalidPermissionSelection) {
		t.Errorf("empty approval must not stamp consent: %v", err)
	}
	// Lifecycle notifications happen after commit and may cause another writer
	// to revoke access before the original request returns.
	service.SetOnChange(func(callbackCtx context.Context) {
		service.SetOnChange(nil)
		if _, err := service.Revoke(callbackCtx, admin, i.ID, nil); err != nil {
			t.Fatal(err)
		}
	})
	approved, err := service.Approve(ctx, admin, i.ID, "current", []string{ScopeAdminMonitorRead}, nil)
	if err != nil || approved == nil || len(approved.ApprovedScopes) != 1 {
		t.Fatalf("approval returned a later writer's state: %+v, %v", approved, err)
	}
	live, err := service.Permissions(ctx, i.ID)
	if err != nil || len(live.ApprovedScopes) != 0 || live.Revision <= approved.Revision {
		t.Fatalf("postcommit revocation was not independently retained: %+v, %v", live, err)
	}
	if _, err = service.Approve(ctx, admin, i.ID, "current", []string{ScopeAdminMonitorRead}, nil); err != nil {
		t.Fatal(err)
	}
	cleared, err := service.Approve(ctx, admin, i.ID, "current", nil, nil)
	if err != nil || len(cleared.ApprovedScopes) != 0 {
		t.Fatalf("deselecting all optional access must remain allowed: %+v, %v", cleared, err)
	}
}
