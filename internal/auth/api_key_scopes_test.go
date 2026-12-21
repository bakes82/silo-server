package auth

import (
	"slices"
	"testing"
)

func TestNormalizeAPIKeyScopes(t *testing.T) {
	t.Run("nil means unscoped", func(t *testing.T) {
		got, err := NormalizeAPIKeyScopes(nil)
		if err != nil || len(got) != 0 {
			t.Fatalf("got %v, %v", got, err)
		}
	})

	t.Run("dedupes and sorts", func(t *testing.T) {
		got, err := NormalizeAPIKeyScopes([]string{
			ScopeAdminUsers, ScopeAdminAccessGroupsRead, ScopeAdminUsers,
		})
		if err != nil {
			t.Fatal(err)
		}
		want := []string{ScopeAdminAccessGroupsRead, ScopeAdminUsers}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})

	t.Run("rejects unknown scope", func(t *testing.T) {
		if _, err := NormalizeAPIKeyScopes([]string{"admin:everything"}); err == nil {
			t.Fatal("expected error for unknown scope")
		}
	})

	t.Run("rejects empty string scope", func(t *testing.T) {
		if _, err := NormalizeAPIKeyScopes([]string{""}); err == nil {
			t.Fatal("expected error for empty scope")
		}
	})
}

func TestHasAdminAPIKeyScope(t *testing.T) {
	if HasAdminAPIKeyScope(nil) || HasAdminAPIKeyScope([]string{}) {
		t.Fatal("empty/unscoped should not report admin scope")
	}
	if HasAdminAPIKeyScope([]string{ScopeCatalogRead, ScopeWatchRead, ScopeLibrariesRead}) {
		t.Fatal("user-only scopes should not report admin scope")
	}
	if !HasAdminAPIKeyScope([]string{ScopeAdminUsers}) {
		t.Fatal("expected admin:users to report admin scope")
	}
	if !HasAdminAPIKeyScope([]string{ScopeCatalogRead, ScopeAdminRequestsModerate}) {
		t.Fatal("expected mixed user+admin scopes to report admin scope")
	}
}
