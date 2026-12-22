package auth

import (
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Silo-Server/silo-server/internal/auditmutation"
	"github.com/Silo-Server/silo-server/internal/models"
)

type managedKeyFixture struct {
	db                  *auditActionsDB
	admin, installation int
	active, pending     int64
	token               string
}

func newManagedKeyFixture(t *testing.T) managedKeyFixture {
	t.Helper()
	d := newAuditActionsDB(t)
	f := managedKeyFixture{db: d, admin: d.account(t, "admin", false)}
	ctx := d.ctx(t, "PUT", "/api/v2/admin/plugins/installations/{id}/permissions/approval", "/api/v2/admin/plugins/installations/1/permissions/approval", f.admin, true)
	if err := d.pool.QueryRow(ctx, `INSERT INTO plugin_installations(plugin_id,version,install_path,enabled) VALUES($1,'1','/synthetic/managed',true) RETURNING id`, "managed-"+d.suffix).Scan(&f.installation); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.pool.Exec(context.Background(), `DELETE FROM plugin_installations WHERE id=$1`, f.installation)
	})
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	issuer := PluginHostAPIKeys{Keys: d.keys}
	var commit func()
	f.active, f.token, commit, err = issuer.IssueTx(ctx, tx, f.admin, f.installation, "Managed active", []string{ScopeAdminUsers})
	if err != nil {
		t.Fatal(err)
	}
	f.pending, _, _, err = issuer.IssueTx(ctx, tx, f.admin, f.installation, "Managed pending", []string{ScopeAdminUsers})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO plugin_permission_grants(plugin_installation_id,required_scopes,approved_scopes,api_key_id,pending_api_key_id) VALUES($1,ARRAY['admin:users'],ARRAY['admin:users'],$2,$3)`, f.installation, f.active, f.pending); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if commit != nil {
		commit()
	}
	return f
}

// Managed active and candidate keys belong to plugin permissions, never personal
// or admin API-key management. Authentication still recognizes the active key.
func TestPluginAPIKeyManagementIsolationDB(t *testing.T) {
	f := newManagedKeyFixture(t)
	ctx, repo := t.Context(), f.db.keys
	personal, err := repo.Create(ctx, f.admin, "Personal", []string{ScopeAdminUsers})
	if err != nil {
		t.Fatal(err)
	}
	assertManagedKeysAbsent(t, f, personal.ID)
	for _, id := range []int64{f.active, f.pending} {
		for name, mutate := range map[string]func() error{
			"delete":             func() error { return repo.Delete(ctx, id, f.admin) },
			"profile delete":     func() error { return repo.DeleteForProfile(ctx, id, f.admin, "") },
			"actor delete":       func() error { return repo.DeleteAsActor(ctx, f.admin, id) },
			"admin delete":       func() error { return repo.DeleteByAdmin(ctx, id) },
			"conditional delete": func() error { return repo.DeleteByAdminConditional(ctx, id, APIKeyPrecondition{Any: true}) },
			"tier":               func() error { return repo.UpdateTier(ctx, id, apiKeyRateTierStandard) },
			"conditional tier": func() error {
				_, err := repo.UpdateTierConditional(ctx, id, apiKeyRateTierStandard, APIKeyPrecondition{Any: true})
				return err
			},
		} {
			t.Run(name, func(t *testing.T) {
				if err := mutate(); !errors.Is(err, ErrAPIKeyNotFound) {
					t.Fatalf("managed key mutation: %v", err)
				}
			})
		}
		if _, err := repo.GetManagementMetadataByID(ctx, id); !errors.Is(err, ErrAPIKeyNotFound) {
			t.Fatalf("managed key detail: %v", err)
		}
		noRows(t, f.db.pool, auditmutation.ActionAPIKeyCreated, auditmutation.TargetAPIKey, strconv.FormatInt(id, 10))
	}
	if _, err := repo.GetByKey(ctx, f.token); err != nil {
		t.Fatalf("active plugin authentication: %v", err)
	}
	if _, err := repo.GetMetadataByID(ctx, f.active); err != nil {
		t.Fatalf("active plugin socket authority: %v", err)
	}
	if _, err := repo.GetMetadataByID(ctx, f.pending); !errors.Is(err, ErrAPIKeyNotFound) {
		t.Fatalf("candidate socket authority: %v", err)
	}
	if err := repo.Delete(ctx, personal.ID, f.admin); err != nil {
		t.Fatalf("personal key deletion: %v", err)
	}
}

func assertManagedKeysAbsent(t *testing.T, f managedKeyFixture, personal int64) {
	t.Helper()
	repo, ctx := f.db.keys, t.Context()
	check := func(id int64) {
		t.Helper()
		if id == f.active || id == f.pending {
			t.Error("managed credential appeared in account API-key inventory")
		}
	}
	for _, list := range []func(context.Context, int) ([]*models.APIKeyMetadataWithUsage, error){repo.ListByUser, repo.ListByUserAdmin} {
		rows, err := list(ctx, f.admin)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0].ID != personal {
			t.Error("account list must contain only its personal key")
		}
		for _, row := range rows {
			check(row.ID)
		}
	}
	for _, list := range []func() ([]*models.APIKeyMetadataWithUser, error){
		func() ([]*models.APIKeyMetadataWithUser, error) { return repo.ListAll(ctx) },
		func() ([]*models.APIKeyMetadataWithUser, error) {
			r, _, e := repo.ListAllPage(ctx, nil, 200)
			return r, e
		},
		func() ([]*models.APIKeyMetadataWithUser, error) {
			r, _, e := repo.ListByUserAdminPage(ctx, f.admin, nil, 200)
			return r, e
		},
		func() ([]*models.APIKeyMetadataWithUser, error) {
			r, _, e := repo.ListByUserProfilePage(ctx, f.admin, "", nil, 200)
			return r, e
		},
	} {
		rows, err := list()
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			check(row.ID)
		}
	}
}

// A managed key cannot lose or change its installation, an ordinary key cannot
// acquire one in place, and no key can combine profile and plugin authority.
func TestPluginAPIKeyBindingDB(t *testing.T) {
	f := newManagedKeyFixture(t)
	ctx := t.Context()
	personal, err := f.db.keys.Create(ctx, f.admin, "Personal binding", []string{ScopeAdminUsers})
	if err != nil {
		t.Fatal(err)
	}
	profile := "managed-profile-" + f.db.suffix
	if _, err := f.db.pool.Exec(ctx, `INSERT INTO user_profiles(id,user_id,name) VALUES($1,$2,'Managed test')`, profile, f.admin); err != nil {
		t.Fatal(err)
	}
	for name, query := range map[string]string{
		"unbind":          `UPDATE api_keys SET plugin_installation_id=NULL WHERE id=$1`,
		"rebind":          `UPDATE api_keys SET plugin_installation_id=$2+1000000 WHERE id=$1`,
		"bind personal":   `UPDATE api_keys SET plugin_installation_id=$2 WHERE id=$3`,
		"combine profile": `INSERT INTO api_keys(user_id,label,key_hash,key_prefix,scopes,plugin_installation_id,profile_id) VALUES($4,'Invalid combination',repeat('f',64),'sa_aaaaaaaa',ARRAY['admin:users'],$2,$5)`,
	} {
		t.Run(name, func(t *testing.T) {
			tx, err := f.db.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(context.Background()) }()
			// A common CTE gives all cases the same typed arguments without unused parameters.
			_, err = tx.Exec(ctx, `WITH args AS (SELECT $1::bigint,$2::bigint,$3::bigint,$4::int,$5::text) `+query, f.active, f.installation, personal.ID, f.admin, profile)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
				t.Fatalf("invalid credential binding accepted or failed for the wrong reason: %v", err)
			}
			if name == "combine profile" && pgErr.ConstraintName != "plugin_api_keys_not_profile_bound" {
				t.Fatalf("mixed binding rejected by unrelated constraint: %s", pgErr.ConstraintName)
			}
		})
	}
}
