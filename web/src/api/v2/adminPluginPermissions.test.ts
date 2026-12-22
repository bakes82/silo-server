import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setAccessToken, setProfileId, setProfileToken, setRefreshToken } from "@/api/client";
import {
  approvePluginPermissions,
  getPluginPermissions,
  revokePluginPermissions,
} from "./adminPluginPermissions";

const permissions = {
  installation_id: "7",
  required_scopes: ["admin:users:profiles"],
  optional_scopes: ["admin:invitations"],
  approved_scopes: [],
  unsupported_required_scopes: [],
  unsupported_optional_scopes: [],
  pending: true,
  revision: 1,
  credential_usable: false,
  scope_catalog: [],
};
function json(body: unknown, status = 200, etag = '"observed"') {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": status >= 400 ? "application/problem+json" : "application/json",
      ETag: etag,
    },
  });
}
beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  setAccessToken("owner");
  setRefreshToken("refresh");
  setProfileId("owner");
  setProfileToken(null);
});
afterEach(() => vi.unstubAllGlobals());
describe("plugin permission approval boundary", () => {
  it("approves the reviewed target with its observed ETag and never rereads on save", async () => {
    const fetch = vi
      .fn<typeof globalThis.fetch>()
      .mockResolvedValueOnce(json(permissions))
      .mockResolvedValueOnce(json(permissions, 200, '"approved"'))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", fetch);
    const editor = await getPluginPermissions("7");
    await approvePluginPermissions(editor, {
      target: "update",
      optional_scopes: ["admin:invitations"],
    });
    await revokePluginPermissions(editor);
    expect(fetch).toHaveBeenCalledTimes(3);
    expect(new Headers(fetch.mock.calls[1]![1]?.headers).get("If-Match")).toBe('"observed"');
    expect(JSON.parse(String(fetch.mock.calls[1]![1]?.body))).toEqual({
      target: "update",
      optional_scopes: ["admin:invitations"],
    });
    expect(new Headers(fetch.mock.calls[2]![1]?.headers).get("If-Match")).toBe('"observed"');
  });
  it("never retries a stale approval or silently adopts the server's newer tag", async () => {
    const fetch = vi
      .fn<typeof globalThis.fetch>()
      .mockResolvedValueOnce(json(permissions))
      .mockResolvedValueOnce(
        json(
          {
            type: "https://silo.example/problems/precondition_failed",
            title: "Changed",
            status: 412,
            detail: "Review again",
          },
          412,
          '"newer"',
        ),
      );
    vi.stubGlobal("fetch", fetch);
    const editor = await getPluginPermissions("7");
    await expect(
      approvePluginPermissions(editor, { target: "current", optional_scopes: [] }),
    ).rejects.toMatchObject({ status: 412 });
    expect(editor.etag).toBe('"observed"');
    expect(fetch).toHaveBeenCalledTimes(2);
  });
  it("rejects a weak tag and a switched administrator before granting access", async () => {
    const fetch = vi
      .fn<typeof globalThis.fetch>()
      .mockResolvedValueOnce(json(permissions, 200, 'W/"weak"'))
      .mockResolvedValueOnce(json(permissions));
    vi.stubGlobal("fetch", fetch);
    await expect(getPluginPermissions("7")).rejects.toThrow();
    const editor = await getPluginPermissions("7");
    setProfileId("other");
    await expect(
      approvePluginPermissions(editor, { target: "current", optional_scopes: [] }),
    ).rejects.toThrow();
    await expect(revokePluginPermissions(editor)).rejects.toThrow();
    expect(fetch).toHaveBeenCalledTimes(2);
  });
});
