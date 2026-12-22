import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { captureProfileRequestContext, StaleApiRequestContextError } from "@/api/client";
import { adminAuthorityScope } from "@/api/v2/adminAuthority";
import {
  approvePluginPermissions,
  getPluginPermissions,
  pluginPermissionsAvailable,
  revokePluginPermissions,
  type PluginPermissionApproval,
  type PluginPermissionsEditor,
} from "@/api/v2/adminPluginPermissions";
import { adminKeys, settingsKeys } from "../keys";

const permissionsKey = (id: string, scope: string) => [
  ...adminKeys.pluginInstallations(),
  "permissions",
  id,
  scope,
];

export function useAdminPluginPermissions(installationId: number) {
  const queryClient = useQueryClient();
  const context = captureProfileRequestContext();
  const scope = adminAuthorityScope(context);
  return useQuery({
    queryKey: permissionsKey(String(installationId), scope),
    queryFn: async () => {
      if (!context) throw new StaleApiRequestContextError();
      const available = await queryClient.fetchQuery({
        queryKey: ["admin", "plugin-permission-capabilities", scope],
        queryFn: () => pluginPermissionsAvailable(context),
        staleTime: 5 * 60_000,
        retry: false,
      });
      if (!available) return null;
      return getPluginPermissions(String(installationId), context);
    },
    enabled: context !== null,
    staleTime: 30_000,
    retry: false,
    // Keep the administrator's reviewed snapshot stable while choosing grants.
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });
}

export function useSavePluginPermissions() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({
      editor,
      approval,
    }: {
      editor: PluginPermissionsEditor;
      approval?: PluginPermissionApproval;
    }) => (approval ? approvePluginPermissions(editor, approval) : revokePluginPermissions(editor)),
    retry: false,
    gcTime: 0,
    onSuccess: async (_result, { editor }) => {
      await Promise.all([
        queryClient.invalidateQueries({
          queryKey: permissionsKey(
            editor.body.installation_id,
            adminAuthorityScope(editor.profileContext),
          ),
          exact: true,
        }),
        queryClient.invalidateQueries({ queryKey: adminKeys.pluginInstallations() }),
        queryClient.invalidateQueries({ queryKey: settingsKeys.plugins() }),
      ]);
    },
  });
}
