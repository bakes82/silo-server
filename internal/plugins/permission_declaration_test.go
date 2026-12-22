package plugins

import (
	"slices"
	"testing"
)

func TestManifestPermissionsRejectsAmbiguousDeclarations(t *testing.T) {
	for name, data := range map[string]string{
		"aliases":            `{"host_api_permissions":{"required":["admin:users"]},"hostApiPermissions":{}}`,
		"repeated field":     `{"host_api_permissions":{"required":["admin:users"]},"host_api_permissions":{}}`,
		"repeated scopes":    `{"host_api_permissions":{"required":["admin:users","admin:users"]}}`,
		"overlapping scopes": `{"host_api_permissions":{"required":["admin:users"],"optional":["admin:users"]}}`,
		"whitespace":         `{"host_api_permissions":{"required":[" admin:users "]}}`,
		"empty scope":        `{"host_api_permissions":{"required":[""]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := manifestPermissions([]byte(data)); err == nil {
				t.Fatal("ambiguous permission declaration was accepted")
			}
		})
	}
	declaration, err := manifestPermissions([]byte(`{"hostApiPermissions":{"required":["admin:future:read"],"optional":["admin:users"]}}`))
	if err != nil || !slices.Equal(declaration.Required, []string{"admin:future:read"}) || !slices.Equal(declaration.Optional, []string{"admin:users"}) {
		t.Fatalf("valid camel-case declaration with an unknown scope: %+v, %v", declaration, err)
	}
}
