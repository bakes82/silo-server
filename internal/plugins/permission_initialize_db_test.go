package plugins

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestPermissionlessGrantInitializationDB(t *testing.T) {
	pool := restoreTestPool(t)
	ctx := t.Context()
	store := NewInstallationStore(pool)
	i, err := store.Create(ctx, CreateInstallationInput{PluginID: fmt.Sprintf("permissionless-%d", time.Now().UnixNano()), Version: "1", InstallPath: "/synthetic/permissionless", Enabled: true, Archive: ArchiveInput{ManifestJSON: []byte(`{}`), Checksum: "synthetic", Bytes: []byte("synthetic archive")}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM plugin_installations WHERE id=$1`, i.ID) })
	// Model the empty placeholder inserted by the feature migration.
	if _, err = pool.Exec(ctx, `UPDATE plugin_permission_grants SET revision=1 WHERE plugin_installation_id=$1`, i.ID); err != nil {
		t.Fatal(err)
	}
	if err = store.EnsurePermissionGrants(ctx); err != nil {
		t.Fatal(err)
	}
	// A later startup must not need the installation's write lock anymore.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = lockPluginInstallation(ctx, tx, i.ID); err != nil {
		t.Fatal(err)
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err = conn.Exec(ctx, `SET lock_timeout='100ms'`); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = conn.Exec(context.Background(), `RESET lock_timeout`) }()
	if err = (&InstallationStore{pool: conn}).EnsurePermissionGrants(ctx); err != nil {
		t.Fatalf("startup attempted to lock an already initialized installation: %v", err)
	}
}
