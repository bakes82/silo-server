package access

import (
	"context"
	"errors"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Silo-Server/silo-server/internal/models"
)

func testAccessDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("SILO_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("SILO_TEST_DATABASE_URL is not set")
	}
	pool, err := pgxpool.New(t.Context(), dsn)
	if err != nil {
		t.Fatalf("connecting to test database: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestGroupDeleteDisablesReferencingInviteCodesDB(t *testing.T) {
	pool := testAccessDB(t)
	ctx := t.Context()
	store := NewGroupStore(pool)
	suffix := strconv.FormatInt(time.Now().UnixNano(), 10)

	var creatorID int
	if err := pool.QueryRow(ctx, `INSERT INTO users (username, email, password_hash, role, enabled)
		VALUES ($1, $2, 'hash', 'admin', true) RETURNING id`,
		"ic-del-admin-"+suffix, "ic-del-admin-"+suffix+"@example.test").Scan(&creatorID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM users WHERE id = $1`, creatorID)
	})

	for _, tc := range []struct {
		name string
		del  func(id int64) error
	}{
		{"DeleteConditional", func(id int64) error { return store.DeleteConditional(ctx, id, GroupPrecondition{Any: true}) }},
		{"DeleteMovingMembers", func(id int64) error { return store.DeleteMovingMembers(ctx, id, GroupPrecondition{Any: true}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			group, err := store.Create(ctx, CreateGroupInput{
				Name:        "restricted-" + tc.name + "-" + suffix,
				MaxStreams:  1,
				MaxProfiles: 1,
			})
			if err != nil {
				t.Fatal(err)
			}
			var codeID int
			if err := pool.QueryRow(ctx, `INSERT INTO invite_codes (code, label, access_group_id, max_uses, created_by, enabled)
				VALUES ($1, 'scoped', $2, 5, $3, true) RETURNING id`,
				"DEL-"+tc.name+"-"+suffix, group.ID, creatorID).Scan(&codeID); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_, _ = pool.Exec(context.Background(), `DELETE FROM invite_codes WHERE id = $1`, codeID)
			})

			if err := tc.del(group.ID); err != nil {
				t.Fatalf("%s failed: %v", tc.name, err)
			}

			var enabled bool
			var groupID *int64
			if err := pool.QueryRow(ctx, `SELECT enabled, access_group_id FROM invite_codes WHERE id = $1`, codeID).Scan(&enabled, &groupID); err != nil {
				t.Fatal(err)
			}
			if enabled || groupID != nil {
				t.Fatalf("after %s: invite_code enabled=%v access_group_id=%v, want false and nil", tc.name, enabled, groupID)
			}
		})
	}
}

func TestGroupStoreRequireChildGroupEnforcedUnderLockDB(t *testing.T) {
	pool := testAccessDB(t)
	ctx := t.Context()
	store := NewGroupStore(pool)
	suffix := strconv.FormatInt(time.Now().UnixNano(), 10)

	parent, err := store.Create(ctx, CreateGroupInput{Name: "parent-guard-" + suffix, MaxStreams: 4, MaxProfiles: 5})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Delete(context.Background(), parent.ID) })

	child, err := store.Create(ctx, CreateGroupInput{
		ParentGroupID: &parent.ID,
		Name:          "child-guard-" + suffix,
		MaxStreams:    2,
		MaxProfiles:   2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Delete(context.Background(), child.ID) })

	childGuard := GroupPrecondition{Any: true, RequireChildGroup: true}

	// Updating or deleting a top-level group with RequireChildGroup must fail under lockGroup.
	newName := "hijacked-" + suffix
	if _, err := store.UpdateConditional(ctx, parent.ID, UpdateGroupInput{Name: &newName}, childGuard); !errors.Is(err, ErrGroupChildRequired) {
		t.Fatalf("UpdateConditional top-level err = %v, want ErrGroupChildRequired", err)
	}
	if err := store.DeleteConditional(ctx, parent.ID, childGuard); !errors.Is(err, ErrGroupChildRequired) {
		t.Fatalf("DeleteConditional top-level err = %v, want ErrGroupChildRequired", err)
	}
	if err := store.DeleteMovingMembers(ctx, parent.ID, childGuard); !errors.Is(err, ErrGroupChildRequired) {
		t.Fatalf("DeleteMovingMembers top-level err = %v, want ErrGroupChildRequired", err)
	}

	// Detaching a child group with RequireChildGroup must also fail.
	if _, err := store.UpdateConditional(ctx, child.ID, UpdateGroupInput{ParentGroupID: models.Optional[int64]{Set: true, Value: nil}}, childGuard); !errors.Is(err, ErrGroupChildRequired) {
		t.Fatalf("UpdateConditional detach err = %v, want ErrGroupChildRequired", err)
	}

	// Updating and deleting the child group with RequireChildGroup succeeds.
	updatedName := "child-updated-" + suffix
	if _, err := store.UpdateConditional(ctx, child.ID, UpdateGroupInput{Name: &updatedName}, childGuard); err != nil {
		t.Fatalf("UpdateConditional child err = %v", err)
	}
	if err := store.DeleteMovingMembers(ctx, child.ID, childGuard); err != nil {
		t.Fatalf("DeleteMovingMembers child err = %v", err)
	}
}
