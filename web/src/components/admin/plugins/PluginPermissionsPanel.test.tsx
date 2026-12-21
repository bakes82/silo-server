import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { V2ProblemError } from "@/api/v2/request";
import { PluginPermissionsPanel } from "./PluginPermissionsPanel";

const mutate = vi.fn();
const refetch = vi.fn();
let mutationError: unknown;
let editor: ReturnType<typeof makeEditor>;
vi.mock("@/hooks/queries/admin/pluginPermissions", () => ({
  useAdminPluginPermissions: () => ({ data: editor, isError: false, isFetching: false, refetch }),
  useSavePluginPermissions: () => ({ mutate, isPending: false, error: mutationError }),
}));
function makeEditor() {
  return {
    etag: '"reviewed"',
    profileContext: {},
    body: {
      installation_id: "7",
      required_scopes: ["admin:users:profiles"],
      optional_scopes: ["admin:invitations", "future:optional"],
      approved_scopes: [] as string[],
      unsupported_required_scopes: [],
      unsupported_optional_scopes: ["future:optional"],
      pending: true,
      revision: 1,
      credential_usable: false,
      credential_available: false,
      scope_catalog: [
        {
          name: "admin:users:profiles",
          description: "Manage household profiles",
          audience: "admin",
        },
        { name: "admin:invitations", description: "Manage invitations", audience: "admin" },
        {
          name: "admin:sessions:control",
          description: "Control playback sessions",
          audience: "admin",
        },
      ],
      pending_update: {
        version: "0.2.0",
        checksum: "candidate",
        required_scopes: ["admin:users:profiles", "admin:sessions:control"],
        optional_scopes: ["admin:invitations"],
        approved_scopes: [] as string[],
        approved: false,
      },
    },
  };
}
beforeEach(() => {
  editor = makeEditor();
  mutationError = undefined;
  mutate.mockReset();
  refetch.mockReset();
});
describe("plugin permission review", () => {
  it("leaves new optional grants unchecked and approves the chosen version only", () => {
    render(<PluginPermissionsPanel installationId={7} />);
    const invitations = screen.getAllByRole("checkbox", { name: "Manage invitations" });
    expect(invitations[0]).not.toBeChecked();
    expect(invitations[1]).not.toBeChecked();
    expect(screen.getByRole("checkbox", { name: "future:optional" })).toBeDisabled();
    fireEvent.click(invitations[1]!);
    fireEvent.click(screen.getByRole("button", { name: "Approve update permissions" }));
    expect(mutate).toHaveBeenCalledExactlyOnceWith({
      editor,
      approval: { target: "update", optional_scopes: ["admin:invitations"] },
    });
    mutate.mockReset();
    fireEvent.click(screen.getByRole("button", { name: "Approve permissions" }));
    expect(mutate).toHaveBeenCalledExactlyOnceWith({
      editor,
      approval: { target: "current", optional_scopes: [] },
    });
  });
  it("does not resubmit an optional grant this server no longer supports", () => {
    editor.body.approved_scopes = ["future:optional"];
    render(<PluginPermissionsPanel installationId={7} />);
    expect(screen.getByRole("checkbox", { name: "future:optional" })).not.toBeChecked();
    fireEvent.click(screen.getByRole("button", { name: "Approve permissions" }));
    expect(mutate).toHaveBeenCalledExactlyOnceWith({
      editor,
      approval: { target: "current", optional_scopes: [] },
    });
  });

  it("can remove every optional current grant without revoking the pending update approval", () => {
    editor.body.required_scopes = [];
    editor.body.approved_scopes = ["admin:invitations"];
    editor.body.pending = false;
    editor.body.credential_usable = true;
    editor.body.credential_available = true;
    editor.body.pending_update.approved = true;
    render(<PluginPermissionsPanel installationId={7} />);
    fireEvent.click(screen.getAllByRole("checkbox", { name: "Manage invitations" })[0]!);
    expect(screen.getByRole("button", { name: "Approve permissions" })).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "Approve permissions" }));
    expect(mutate).toHaveBeenCalledExactlyOnceWith({
      editor,
      approval: { target: "current", optional_scopes: [] },
    });
  });

  it("requires a new review after a conflict and never resubmits approval on reload", () => {
    mutationError = new V2ProblemError("approveAdminPluginPermissions", {
      type: "https://silo.example/problems/precondition_failed",
      title: "Changed",
      status: 412,
      instance: "/api/v2/admin/plugins/installations/7/permissions/approval",
      detail: "Review again",
    });
    render(<PluginPermissionsPanel installationId={7} />);
    expect(screen.getByRole("button", { name: "Approve permissions" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Approve update permissions" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Reload and review" }));
    expect(refetch).toHaveBeenCalledOnce();
    expect(mutate).not.toHaveBeenCalled();
  });
  it("blocks only the candidate with an unknown required permission", () => {
    editor.body.pending_update.required_scopes.push("future:required");
    render(<PluginPermissionsPanel installationId={7} />);
    expect(screen.getByRole("button", { name: "Approve update permissions" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Approve permissions" })).toBeEnabled();
  });
  it("requires confirmation before revoking current and pending grants", () => {
    editor.body.approved_scopes = ["admin:users:profiles"];
    render(<PluginPermissionsPanel installationId={7} />);
    fireEvent.click(screen.getByRole("button", { name: "Revoke access" }));
    expect(mutate).not.toHaveBeenCalled();
    fireEvent.click(
      within(screen.getByRole("alertdialog")).getByRole("button", { name: "Revoke access" }),
    );
    expect(mutate).toHaveBeenCalledExactlyOnceWith({ editor });
  });
  it("treats approval on a disabled plugin as complete", () => {
    editor.body.credential_available = true;
    editor.body.approved_scopes = ["admin:users:profiles"];
    editor.body.pending = false;
    render(<PluginPermissionsPanel installationId={7} />);
    expect(screen.getByRole("button", { name: "Approve permissions" })).toBeDisabled();
    expect(screen.queryByText(/approved access is unavailable/i)).not.toBeInTheDocument();
  });
  it("shows only the update action when the active package requests no permissions", () => {
    editor.body.required_scopes = [];
    editor.body.optional_scopes = [];
    editor.body.pending = false;
    render(<PluginPermissionsPanel installationId={7} />);
    expect(screen.queryByRole("button", { name: "Approve permissions" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Approve update permissions" })).toBeEnabled();
  });
  it("allows revoking candidate consent after its approving administrator becomes invalid", () => {
    editor.body.pending_update.approved_scopes = ["admin:users:profiles", "admin:sessions:control"];
    editor.body.pending_update.approved = false;
    render(<PluginPermissionsPanel installationId={7} />);
    fireEvent.click(screen.getByRole("button", { name: "Revoke access" }));
    fireEvent.click(
      within(screen.getByRole("alertdialog")).getByRole("button", { name: "Revoke access" }),
    );
    expect(mutate).toHaveBeenCalledExactlyOnceWith({ editor });
  });

  it("allows repairing invalid optional-only consent even while disabled", () => {
    editor.body.required_scopes = [];
    editor.body.approved_scopes = ["admin:invitations"];
    editor.body.pending = false;
    render(<PluginPermissionsPanel installationId={7} />);
    expect(screen.getByRole("button", { name: "Approve permissions" })).toBeEnabled();
    expect(screen.getByText(/approved access is unavailable/i)).toBeInTheDocument();
  });
});
