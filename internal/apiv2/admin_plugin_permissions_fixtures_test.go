package apiv2

func adminPluginPermissionFixtureCases() []fixtureCase {
	return []fixtureCase{
		{name: "admin_plugin_permission_capabilities", operationID: "getAdminPluginPermissionCapabilities", scenario: "An administrator discovers installation permission approval, held updates and supported host scopes.", method: "GET", path: "/api/v2/admin/plugins/permissions/capabilities", headers: actingRequestAdmin, status: 200, assertHeaders: []string{"Content-Type", "Cache-Control"}, schema: "#/components/schemas/AdminPluginPermissionCapabilitiesOutputBody"},
		{name: "admin_plugin_permissions", operationID: "getAdminPluginPermissions", scenario: "Requested and approved permissions contain no credential and have a review validator.", method: "GET", path: "/api/v2/admin/plugins/installations/7/permissions", headers: actingRequestAdmin, status: 200, assertHeaders: []string{"Content-Type", "ETag"}, schema: "#/components/schemas/AdminPluginPermissions"},
		{name: "admin_plugin_permission_approval_guard", operationID: "approveAdminPluginPermissions", scenario: "Grant approval requires an explicit precondition.", method: "PUT", path: "/api/v2/admin/plugins/installations/7/permissions/approval", body: `{"target":"current","optional_scopes":[]}`, headers: actingRequestAdmin, status: 428, assertHeaders: []string{"Content-Type"}, schema: "#/components/schemas/Problem"},
		{name: "admin_plugin_permission_revoke", operationID: "revokeAdminPluginPermissions", scenario: "An administrator can explicitly revoke grants using the wildcard overwrite precondition.", method: "DELETE", path: "/api/v2/admin/plugins/installations/7/permissions/approval", headers: with(actingRequestAdmin, "If-Match", "*"), status: 204, assertHeaders: []string{"Cache-Control"}},
	}
}
