package plugins

import (
	"context"
	"errors"
	"testing"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestProvisionPermissionProposalSurvivesRollbackDB(t *testing.T) {
	writer, installed := newConfigProvisionWriter(t, ProvisionPlugin{})
	ctx := t.Context()
	if acquired, err := writer.tryWriter(ctx); err != nil || !acquired {
		t.Fatalf("claim provisioning authority: %v", err)
	}
	pkg := &PreparedProvisionPackage{RepositoryID: *installed.RepositoryID, root: t.TempDir()}
	manifest, err := pkg.checkInstalled(ctx, writer.installations, ProvisionPackageRequest{PluginID: installed.PluginID, Existing: installed}, tmdbRepoURL)
	if err != nil {
		t.Fatal(err)
	}
	manifest.Version = "2.0.0"
	manifest.HostApiPermissions = &pluginv1.HostAPIPermissions{Required: []string{"admin:monitor:read"}}
	binary := []byte("permission proposal package fixture")
	manifest.Checksum = sha256Hex(binary)
	manifestJSON, err := protojson.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err = pkg.stageBinary(ctx, &downloadedBinary{data: binary, checksum: manifest.Checksum, manifest: manifest, manifestJSON: manifestJSON, signature: installed.Signature}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := pkg.Abort(); err != nil {
			t.Error(err)
		}
	})
	notified := false
	writer.service = &Service{}
	writer.service.AddLifecycleHook(func(ctx context.Context) {
		r, readErr := readPermissionRecord(ctx, writer.installations.pool, installed.ID)
		if readErr != nil || r.PendingUpdate == nil {
			t.Errorf("notification preceded proposal commit: %v", readErr)
			return
		}
		notified = true
	})
	_, err = writer.commit(ctx, []preparedProvision{{pluginID: installed.PluginID, installed: installed, pkg: pkg}})
	if !errors.Is(err, ErrPermissionsRequired) {
		t.Fatalf("required expansion was not held: %v", err)
	}
	if !notified {
		t.Error("committed provisioning proposal did not notify lifecycle subscribers")
	}
	current, err := writer.installations.GetByID(ctx, installed.ID)
	if err != nil || current.Version != installed.Version || current.InstallPath != installed.InstallPath {
		t.Fatalf("held provisioning replaced the running release: %v", err)
	}
	r, err := readPermissionRecord(ctx, writer.installations.pool, installed.ID)
	if err != nil || r.PendingUpdate == nil || r.PendingUpdate.Version != manifest.Version {
		t.Fatalf("outer transaction lost the review proposal: %v", err)
	}
	if len(r.ApprovedScopes) != 0 || r.keyID != nil || r.pendingKeyID != nil {
		t.Fatal("proposal granted permission without approval")
	}
}
