import { useId, useState } from "react";
import type {
  PluginPermissionApproval,
  PluginPermissionsEditor,
} from "@/api/v2/adminPluginPermissions";
import { V2ProblemError, v2ErrorText } from "@/api/v2/request";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import {
  useAdminPluginPermissions,
  useSavePluginPermissions,
} from "@/hooks/queries/admin/pluginPermissions";
import { useT } from "@/i18n";
import { DetailPanel } from "./PluginDetailSections";

export function PluginPermissionsPanel({ installationId }: { installationId: number }) {
  const t = useT();
  const query = useAdminPluginPermissions(installationId);
  if (query.isError)
    return (
      <DetailPanel title={t("web.admin.plugins.permissions.title")}>
        <p role="alert" className="text-sm">
          {t("web.admin.plugins.permissions.loadError")}
        </p>
        <Button
          className="mt-3"
          variant="outline"
          size="sm"
          disabled={query.isFetching}
          onClick={() => void query.refetch()}
        >
          {t("web.admin.plugins.permissions.reload")}
        </Button>
      </DetailPanel>
    );
  const editor = query.data;
  if (!editor) return null;
  if (
    !editor.body.required_scopes.length &&
    !editor.body.optional_scopes.length &&
    !editor.body.approved_scopes.length &&
    !editor.body.pending_update
  )
    return null;
  return (
    <PermissionsEditor
      key={editor.etag}
      editor={editor}
      refreshing={query.isFetching}
      onReload={() => void query.refetch()}
    />
  );
}

function PermissionsEditor({
  editor,
  refreshing,
  onReload,
}: {
  editor: PluginPermissionsEditor;
  refreshing: boolean;
  onReload: () => void;
}) {
  const t = useT();
  const mutation = useSavePluginPermissions();
  const [confirmRevoke, setConfirmRevoke] = useState(false);
  const p = editor.body;
  const credentialAvailable = p.credential_available ?? p.credential_usable;
  const stale = mutation.error instanceof V2ProblemError && mutation.error.status === 412;
  const busy = mutation.isPending || refreshing || stale;
  const save = (approval: PluginPermissionApproval) => mutation.mutate({ editor, approval });
  return (
    <DetailPanel
      id="plugin-permissions"
      title={t("web.admin.plugins.permissions.title")}
      description={
        <p className="[overflow-wrap:anywhere]">{t("web.admin.plugins.permissions.description")}</p>
      }
      badge={
        p.pending ? (
          <Badge variant="outline">{t("web.admin.plugins.permissions.needsApproval")}</Badge>
        ) : undefined
      }
    >
      <div className="space-y-5 [overflow-wrap:anywhere]">
        {p.pending ? (
          <p className="text-muted-foreground text-sm">
            {t("web.admin.plugins.permissions.enableAfterApproval")}
          </p>
        ) : null}
        {mutation.error ? (
          <div role="alert" className="space-y-2 text-sm">
            <p>
              {stale
                ? t("web.admin.plugins.permissions.changed")
                : v2ErrorText(mutation.error, t("web.admin.plugins.permissions.saveError"))}
            </p>
            {stale ? (
              <Button variant="outline" size="sm" disabled={refreshing} onClick={onReload}>
                {t("web.admin.plugins.permissions.reload")}
              </Button>
            ) : null}
          </div>
        ) : null}
        {p.required_scopes.length || p.optional_scopes.length || p.approved_scopes.length ? (
          <PermissionChoices editor={editor} target="current" disabled={busy} onApprove={save} />
        ) : null}
        {p.approved_scopes.length > 0 && !credentialAvailable ? (
          <p className="text-warning text-sm">{t("web.admin.plugins.permissions.unavailable")}</p>
        ) : null}
        {p.pending_update ? (
          <div className="space-y-3 border-t pt-4">
            <h3 className="text-sm font-semibold">
              {t("web.admin.plugins.permissions.updateTitle", {
                version: p.pending_update.version,
              })}
            </h3>
            {p.pending_update.approved ? (
              <Badge variant="outline">{t("web.admin.plugins.permissions.approved")}</Badge>
            ) : null}
            <p className="text-muted-foreground text-sm">
              {t("web.admin.plugins.permissions.updateDescription")}
            </p>
            <PermissionChoices editor={editor} target="update" disabled={busy} onApprove={save} />
          </div>
        ) : null}
        {p.approved_scopes.length > 0 || (p.pending_update?.approved_scopes.length ?? 0) > 0 ? (
          <div className="border-t pt-4">
            <Button
              variant="outline"
              size="sm"
              disabled={busy}
              onClick={() => setConfirmRevoke(true)}
            >
              {t("web.admin.plugins.permissions.revoke")}
            </Button>
          </div>
        ) : null}
      </div>
      <AlertDialog open={confirmRevoke} onOpenChange={setConfirmRevoke}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("web.admin.plugins.permissions.revokeTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("web.admin.plugins.permissions.revokeDescription")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction disabled={busy} onClick={() => mutation.mutate({ editor })}>
              {t("web.admin.plugins.permissions.revoke")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </DetailPanel>
  );
}

function PermissionChoices({
  editor,
  target,
  disabled,
  onApprove,
}: {
  editor: PluginPermissionsEditor;
  target: "current" | "update";
  disabled: boolean;
  onApprove: (approval: PluginPermissionApproval) => void;
}) {
  const t = useT();
  const id = useId();
  const p = editor.body;
  const credentialAvailable = p.credential_available ?? p.credential_usable;
  const declaration = target === "update" ? p.pending_update! : p;
  const approved = declaration.approved_scopes;
  const catalog = new Map(p.scope_catalog.map((scope) => [scope.name, scope]));
  const [optional, setOptional] = useState(() =>
    declaration.optional_scopes.filter((scope) => approved.includes(scope) && catalog.has(scope)),
  );
  const unknownRequired = declaration.required_scopes.some((scope) => !catalog.has(scope));
  const selected = [...declaration.required_scopes, ...optional];
  const unchanged =
    selected.length === approved.length && selected.every((scope) => approved.includes(scope));
  const ready =
    target === "update"
      ? p.pending_update!.approved
      : !p.pending && (credentialAvailable || approved.length === 0);
  const scopes = [...declaration.required_scopes, ...declaration.optional_scopes];
  const groups = new Map<string, string[]>();
  for (const scope of scopes) {
    const namespace = scope.split(":").slice(0, 2).join(":");
    groups.set(namespace, [...(groups.get(namespace) ?? []), scope]);
  }
  return (
    <div className="space-y-3">
      {scopes.length ? (
        <div className="space-y-3">
          {[...groups].map(([namespace, groupScopes]) => (
            <section key={namespace} aria-label={namespace} className="rounded-xl border">
              <h4 className="bg-muted/40 rounded-t-xl border-b px-3.5 py-2 text-xs font-semibold">
                <code>{namespace}</code>
              </h4>
              <ul className="ms-3 divide-y border-s">
                {groupScopes.map((scope) => {
                  const definition = catalog.get(scope);
                  const required = declaration.required_scopes.includes(scope);
                  const inputId = `${id}-${scope}`;
                  return (
                    <li key={scope} className="flex items-start gap-3 p-3.5">
                      {!required ? (
                        <Checkbox
                          id={inputId}
                          className="mt-0.5"
                          checked={optional.includes(scope)}
                          disabled={disabled || !definition}
                          onCheckedChange={(checked) =>
                            setOptional((current) =>
                              checked === true
                                ? [...new Set([...current, scope])]
                                : current.filter((value) => value !== scope),
                            )
                          }
                        />
                      ) : null}
                      <div className="min-w-0 flex-1 space-y-1">
                        {required ? (
                          <p className="text-sm font-medium">{definition?.description ?? scope}</p>
                        ) : (
                          <label htmlFor={inputId} className="block text-sm font-medium">
                            {definition?.description ?? scope}
                          </label>
                        )}
                        <code className="text-muted-foreground block text-xs [overflow-wrap:anywhere]">
                          {scope}
                        </code>
                        <div className="text-muted-foreground flex flex-wrap gap-x-3 gap-y-1 text-xs">
                          <span>
                            {required
                              ? t("web.admin.plugins.permissions.required")
                              : t("web.admin.plugins.permissions.optional")}
                          </span>
                          <span>
                            {!definition
                              ? t("web.admin.plugins.permissions.unsupported")
                              : approved.includes(scope)
                                ? t("web.admin.plugins.permissions.approved")
                                : t("web.admin.plugins.permissions.notApproved")}
                          </span>
                        </div>
                      </div>
                    </li>
                  );
                })}
              </ul>
            </section>
          ))}
        </div>
      ) : null}
      {unknownRequired ? (
        <p role="alert" className="text-warning text-sm">
          {t("web.admin.plugins.permissions.unsupportedRequired")}
        </p>
      ) : null}
      <Button
        size="sm"
        className="h-auto min-h-8 text-start whitespace-normal"
        disabled={
          disabled ||
          unknownRequired ||
          (unchanged && ready) ||
          (target === "current" && selected.length === 0 && approved.length === 0)
        }
        onClick={() => onApprove({ target, optional_scopes: optional })}
      >
        {target === "update"
          ? t("web.admin.plugins.permissions.approveUpdate")
          : t("web.admin.plugins.permissions.approve")}
      </Button>
    </div>
  );
}
