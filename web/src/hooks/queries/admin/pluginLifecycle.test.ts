import { createElement, type ReactNode } from "react";
import { QueryClient, QueryClientProvider, onlineManager } from "@tanstack/react-query";
import { act, cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { setAccessToken, setRefreshToken, setProfileId, setProfileToken } from "@/api/client";
import {
  useApplyPluginUpdate,
  useInstallPlugin,
  useUpdatePluginInstallation,
  useAdminPlugins,
} from "./plugins";
import { useAdminPluginPermissions, useSavePluginPermissions } from "./pluginPermissions";
import { usePluginSettingsList } from "../pluginSettings";
import { getPluginPermissions } from "@/api/v2/adminPluginPermissions";
import { adminKeys } from "../keys";

const toastError = vi.hoisted(() => vi.fn());
vi.mock("sonner", () => ({ toast: { error: toastError, success: vi.fn() } }));

const problem = (type: string, status: number, detail = "synthetic") =>
  new Response(
    JSON.stringify({
      type: `https://silo.dev/problems/${type}`,
      title: type,
      status,
      detail,
      instance: "synthetic",
    }),
    { status, headers: { "Content-Type": "application/problem+json" } },
  );
function fixture() {
  const client = new QueryClient({
    defaultOptions: { mutations: { retry: 3, retryDelay: 0 }, queries: { retry: false } },
  });
  return {
    client,
    wrapper: ({ children }: { children: ReactNode }) =>
      createElement(QueryClientProvider, { client }, children),
  };
}
beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  setAccessToken("synthetic-admin");
  setRefreshToken("synthetic-refresh");
  setProfileId("profile-a");
  setProfileToken("pin-a");
  onlineManager.setOnline(true);
});
afterEach(() => {
  cleanup();
  onlineManager.setOnline(true);
  vi.unstubAllGlobals();
});

it.each(["401", "network"])(
  "never replays an uncertain %s apply-update under global retry3",
  async (failure) => {
    const fetchMock =
      failure === "network"
        ? vi.fn().mockRejectedValue(new Error("connection lost"))
        : vi.fn().mockResolvedValue(problem("authentication_required", 401));
    vi.stubGlobal("fetch", fetchMock);
    const { result } = renderHook(useApplyPluginUpdate, fixture());
    act(() => result.current.mutate(7));
    await waitFor(() => expect(result.current.isError).toBe(true));
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(String(fetchMock.mock.calls[0]?.[0])).toBe(
      "/api/v2/admin/plugins/installations/7/update",
    );
    expect(fetchMock.mock.calls[0]?.[1].method).toBe("POST");
  },
);

it.each([
  [
    422,
    "validation_failed",
    "The downloaded plugin doesn't match the SHA-256 checksum its catalog lists.",
  ],
] as const)(
  "shows the server's reason when an install fails with %i",
  async (status, type, detail) => {
    toastError.mockReset();
    const fetchMock = vi.fn().mockResolvedValue(problem(type, status, detail));
    vi.stubGlobal("fetch", fetchMock);
    const { result } = renderHook(useInstallPlugin, fixture());
    act(() =>
      result.current.mutate({ repository_id: 4, plugin_id: "org.example.a", version: "1.0.0" }),
    );
    await waitFor(() => expect(result.current.isError).toBe(true));
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(toastError).toHaveBeenCalledWith(detail);
  },
);

it("refreshes the installation list when another install replaced the plugin first", async () => {
  const fetchMock = vi
    .fn()
    .mockResolvedValue(
      problem(
        "conflict",
        409,
        "Another install or update replaced this plugin while its package downloaded, so Silo didn't install it. Check the installed version and try again.",
      ),
    );
  vi.stubGlobal("fetch", fetchMock);
  const context = fixture();
  const invalidate = vi.spyOn(context.client, "invalidateQueries");
  const { result } = renderHook(useApplyPluginUpdate, context);
  act(() => result.current.mutate(7));
  await waitFor(() => expect(result.current.isError).toBe(true));
  expect(invalidate).toHaveBeenCalledWith({ queryKey: adminKeys.pluginInstallations() });
});

it.each(["approve", "revoke", "disable"] as const)(
  "refreshes cached user navigation after plugin %s",
  async (operation) => {
    let visible = operation !== "approve";
    const plugin = {
      id: "7",
      plugin_id: "synthetic",
      source_kind: "external",
      routes: [],
      capabilities: [],
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input);
        if (path === "/api/v2/settings/plugins") {
          return new Response(JSON.stringify({ items: visible ? [plugin] : [] }), {
            headers: { "Content-Type": "application/json" },
          });
        }
        if (path.endsWith("/permissions")) {
          return new Response(JSON.stringify({ installation_id: "7" }), {
            headers: { ETag: '"reviewed"', "Content-Type": "application/json" },
          });
        }
        if (init?.method === "PUT" || init?.method === "DELETE") {
          visible = operation === "approve";
          return new Response(JSON.stringify(plugin), {
            headers: { "Content-Type": "application/json" },
          });
        }
        throw new Error(`Unexpected request: ${path}`);
      }),
    );
    const editor = await getPluginPermissions("7");
    const { result } = renderHook(
      () => ({
        settings: usePluginSettingsList(),
        permissions: useSavePluginPermissions(),
        lifecycle: useUpdatePluginInstallation(),
      }),
      fixture(),
    );
    await waitFor(() => expect(result.current.settings.isSuccess).toBe(true));
    expect(result.current.settings.data?.installations).toHaveLength(visible ? 1 : 0);
    act(() => {
      if (operation === "disable")
        result.current.lifecycle.mutate({ id: 7, body: { enabled: false } });
      else
        result.current.permissions.mutate({
          editor,
          ...(operation === "approve"
            ? { approval: { target: "current", optional_scopes: [] } }
            : {}),
        });
    });
    await waitFor(() =>
      expect(
        operation === "disable"
          ? result.current.lifecycle.isSuccess
          : result.current.permissions.isSuccess,
      ).toBe(true),
    );
    await waitFor(() =>
      expect(result.current.settings.data?.installations).toHaveLength(
        operation === "approve" ? 1 : 0,
      ),
    );
  },
);

it("reuses permission capabilities across plugin details within one authority", async () => {
  const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
    const path = String(input);
    return new Response(
      JSON.stringify(
        path.endsWith("/capabilities")
          ? { available: true, guarded_configuration: true }
          : { installation_id: path.includes("/7/") ? "7" : "8" },
      ),
      {
        headers: { "Content-Type": "application/json", ETag: '"reviewed"' },
      },
    );
  });
  vi.stubGlobal("fetch", fetchMock);
  const { result, rerender } = renderHook(({ id }) => useAdminPluginPermissions(id), {
    ...fixture(),
    initialProps: { id: 7 },
  });
  await waitFor(() => expect(result.current.isSuccess).toBe(true));
  rerender({ id: 8 });
  await waitFor(() => expect(result.current.data?.body.installation_id).toBe("8"));
  expect(
    fetchMock.mock.calls.filter(([path]) => String(path).endsWith("/capabilities")),
  ).toHaveLength(1);
  setProfileId("profile-b");
  rerender({ id: 8 });
  await waitFor(() => expect(result.current.isSuccess).toBe(true));
  expect(
    fetchMock.mock.calls.filter(([path]) => String(path).endsWith("/capabilities")),
  ).toHaveLength(2);
});

it("shows installed plugins while the remote catalog is still loading", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL) => {
      const path = String(input);
      if (path.startsWith("/api/v2/admin/plugins/catalog?")) return new Promise<Response>(() => {});
      return new Response(JSON.stringify({ items: [], page: { has_more: false } }), {
        headers: { "Content-Type": "application/json", ETag: '"settings"' },
      });
    }),
  );
  const { result } = renderHook(useAdminPlugins, fixture());
  await waitFor(() => expect(result.current.isLoading).toBe(false));
  expect(result.current.isCatalogLoading).toBe(true);
});
