// @vitest-environment node

import { describe, expect, it } from "vitest";

import { NO_GROUP_POLICY, groupPolicyChanges } from "./accessGroupPolicyChanges";

describe("groupPolicyChanges", () => {
  it("reports shared group stream and transcode pool differences", () => {
    const changes = groupPolicyChanges(
      { ...NO_GROUP_POLICY, group_max_streams: 0, group_max_transcodes: 0 },
      { ...NO_GROUP_POLICY, group_max_streams: 4, group_max_transcodes: 2 },
    );

    expect(changes).toEqual([
      { label: "Group stream pool", from: "Unlimited", to: "4" },
      { label: "Group transcode pool", from: "Unlimited", to: "2" },
    ]);
  });
});
