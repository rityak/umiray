import { beforeEach, describe, expect, it, vi } from "vitest";

const invoked = vi.hoisted(() => ({
  calls: [] as { cmd: string; args: unknown }[],
  answer: undefined as unknown,
}));

vi.mock("@tauri-apps/api/core", () => ({
  invoke: async (cmd: string, args: unknown) => {
    invoked.calls.push({ cmd, args });
    return invoked.answer;
  },
}));

const qd = await import("./api");

describe("qd/api routing schema (QD v0.4.5-alpha contract)", () => {
  beforeEach(() => {
    invoked.calls = [];
    invoked.answer = undefined;
  });

  it("preserves default and unknown roles without rewriting them to tunnel", () => {
    const parsed = qd.Routing.parse({
      defaultRole: "direct",
      allowExit: true,
      byDomain: true,
      rules: [
        { id: 1, process: "chrome.exe", role: "default" },
        { id: 2, process: "Telegram.exe", role: "egress" },
        { id: 3, process: "future.exe", role: "block" },
      ],
      bundles: [
        { id: "ai", name: "AI", role: "default", services: [] },
        { id: "games", name: "Games", role: "", services: null },
        { id: "social", name: "Social", role: "futureBundle", services: [] },
      ],
      domains: [
        { id: 1, domain: "example.com", role: "default" },
        { id: 2, domain: "corp.example", role: "futureDomain" },
      ],
    });

    expect(parsed.defaultRole).toBe("direct");
    expect(parsed.byDomain).toBe(true);
    expect(parsed.rules.map((r) => [r.process, r.role])).toEqual([
      ["chrome.exe", "default"],
      ["Telegram.exe", "egress"],
      ["future.exe", "block"],
    ]);
    expect(parsed.bundles.map((b) => [b.id, b.role])).toEqual([
      ["ai", "default"],
      ["games", "default"],
      ["social", "futureBundle"],
    ]);
    expect(parsed.domains.map((d) => [d.domain, d.role])).toEqual([
      ["example.com", "default"],
      ["corp.example", "futureDomain"],
    ]);
  });

  it("preserves unknown defaultRole and rejects empty roles at the boundary", () => {
    const parsed = qd.Routing.parse({
      defaultRole: "customDefault",
      allowExit: false,
      rules: [],
    });
    expect(parsed.defaultRole).toBe("customDefault");
    expect(parsed.domains).toEqual([]);
    expect(parsed.bundles).toEqual([]);

    expect(
      qd.Routing.safeParse({
        defaultRole: "",
        allowExit: false,
        rules: [],
      }).success,
    ).toBe(false);

    expect(
      qd.Routing.safeParse({
        defaultRole: "direct",
        allowExit: false,
        rules: [{ id: 1, process: "a.exe", role: "" }],
      }).success,
    ).toBe(false);
  });

  it("saveRouting forwards default and unknown roles intact", async () => {
    invoked.answer = {
      defaultRole: "direct",
      allowExit: true,
      rules: [
        { id: 1, process: "chrome.exe", role: "default" },
        { id: 2, process: "Telegram.exe", role: "tunnel" },
        { id: 3, process: "other.exe", role: "block" },
      ],
      bundles: [],
      domains: [],
    };

    await qd.saveRouting("direct", [
      { id: 1, process: "chrome.exe", role: "default" },
      { id: 2, process: "Telegram.exe", role: "tunnel" },
      { id: 3, process: "other.exe", role: "block" },
    ]);

    expect(invoked.calls).toEqual([
      {
        cmd: "qd_call",
        args: {
          method: "POST",
          path: "/client/api/routing",
          body: {
            defaultRole: "direct",
            rules: [
              { process: "chrome.exe", path: undefined, role: "default" },
              { process: "Telegram.exe", path: undefined, role: "tunnel" },
              { process: "other.exe", path: undefined, role: "block" },
            ],
          },
        },
      },
    ]);
  });

  it("saveBundles sends the full provided snapshot to /client/api/routing", async () => {
    invoked.answer = {
      defaultRole: "direct",
      allowExit: true,
      rules: [],
      bundles: [
        { id: "ai", name: "AI", role: "default", services: [] },
        { id: "games", name: "Games", role: "tunnel", services: [] },
      ],
      domains: [],
    };

    await qd.saveBundles([
      { id: "ai", role: "default" },
      { id: "games", role: "tunnel" },
    ]);

    expect(invoked.calls[0]).toEqual({
      cmd: "qd_call",
      args: {
        method: "POST",
        path: "/client/api/routing",
        body: {
          bundles: [
            { id: "ai", role: "default" },
            { id: "games", role: "tunnel" },
          ],
        },
      },
    });
  });

  it("saveSettings sends refreshMinutes without fixedRate", async () => {
    invoked.answer = { refreshMinutes: 180, refreshPinned: true, fixedRate: 100, ratePinned: true };
    const saved = await qd.saveSettings({ refreshMinutes: 180 });
    expect(saved.refreshMinutes).toBe(180);
    expect(saved.refreshPinned).toBe(true);
    expect(invoked.calls[0]).toEqual({
      cmd: "qd_call",
      args: {
        method: "POST",
        path: "/client/api/settings",
        body: { refreshMinutes: 180 },
      },
    });
  });
});
