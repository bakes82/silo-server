import type { ProfileRequestContextSnapshot } from "@/api/client";
import { captureAdminAuthority, requireAdminAuthority } from "./adminAuthority";
import { v2, V2ProblemError, V2TransportError, type V2Body, type V2Result } from "./request";
import { t } from "@/i18n";

export type PluginPermissions =
  V2Result<"GET /api/v2/admin/plugins/installations/{id}/permissions">;
export type PluginPermissionApproval =
  V2Body<"PUT /api/v2/admin/plugins/installations/{id}/permissions/approval">;
export type PluginPermissionsEditor = {
  body: PluginPermissions;
  etag: string;
  profileContext: ProfileRequestContextSnapshot;
};

function strongETag(etag: string | null): string {
  if (!etag || !/^"[\x21\x23-\x7e\x80-\xff]*"$/.test(etag)) {
    throw new Error(t("web.admin.plugins.permissions.reloadRequired"));
  }
  return etag;
}

export async function pluginPermissionsAvailable(profileContext = captureAdminAuthority()) {
  requireAdminAuthority(profileContext);
  try {
    const body = await v2("GET /api/v2/admin/plugins/permissions/capabilities", { profileContext });
    requireAdminAuthority(profileContext);
    return body.available && body.guarded_configuration;
  } catch (error) {
    requireAdminAuthority(profileContext);
    if (
      (error instanceof V2ProblemError || error instanceof V2TransportError) &&
      error.status === 404
    )
      return false;
    throw error;
  }
}

export async function getPluginPermissions(
  id: string,
  profileContext = captureAdminAuthority(),
): Promise<PluginPermissionsEditor> {
  requireAdminAuthority(profileContext);
  let etag: string | null = null;
  const body = await v2("GET /api/v2/admin/plugins/installations/{id}/permissions", {
    path: { id },
    profileContext,
    onResponse: (response) => {
      etag = response.headers.get("ETag");
    },
  });
  requireAdminAuthority(profileContext);
  return { body, etag: strongETag(etag), profileContext };
}

export async function approvePluginPermissions(
  editor: PluginPermissionsEditor,
  body: PluginPermissionApproval,
) {
  requireAdminAuthority(editor.profileContext);
  await v2("PUT /api/v2/admin/plugins/installations/{id}/permissions/approval", {
    path: { id: editor.body.installation_id },
    body,
    headers: { "If-Match": strongETag(editor.etag) },
    profileContext: editor.profileContext,
    retryAuthentication: false,
  });
  requireAdminAuthority(editor.profileContext);
}

export async function revokePluginPermissions(editor: PluginPermissionsEditor) {
  requireAdminAuthority(editor.profileContext);
  await v2("DELETE /api/v2/admin/plugins/installations/{id}/permissions/approval", {
    path: { id: editor.body.installation_id },
    headers: { "If-Match": strongETag(editor.etag) },
    profileContext: editor.profileContext,
    retryAuthentication: false,
  });
  requireAdminAuthority(editor.profileContext);
}
