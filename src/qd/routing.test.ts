import { describe, expect, it, vi } from "vitest";
import type * as qd from "./api";
import {
  applyRoutingOp,
  bundleSnapshot,
  createRoutingQueue,
  defaultRoleOptions,
  domainSnapshot,
  inheritableRoleOptions,
  normalizeDomain,
  ruleTargetKey,
} from "./routing";

const makeRouting = (over: Partial<qd.Routing> = {}): qd.Routing => ({
  defaultRole: "direct",
  allowExit: true,
  byDomain: true,
  rules: [
    { id: 1, process: "chrome.exe", role: "default" },
    { id: 2, process: "Telegram.exe", role: "egress" },
    { id: 3, process: "custom.exe", role: "futureRole" },
  ],
  bundles: [
    { id: "ai", name: "AI", role: "tunnel", services: [] },
    { id: "games", name: "Games", role: "direct", services: [] },
    { id: "work", name: "Work", role: "default", services: [] },
  ],
  domains: [{ id: 1, domain: "example.com", role: "default" }],
  ...over,
});

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe("qd/routing role options", () => {
  const label = (role: string) => `L:${role}`;

  it("defaultRoleOptions offers tunnel and direct and preserves unknown MATCH role", () => {
    expect(defaultRoleOptions("direct", label).map((o) => o.value)).toEqual(["tunnel", "direct"]);
    expect(defaultRoleOptions("futureMatch", label).map((o) => o.value)).toEqual([
      "tunnel",
      "direct",
      "futureMatch",
    ]);
  });

  it("inheritableRoleOptions includes default, gates exit roles by allowExit, and preserves unknown role", () => {
    expect(inheritableRoleOptions("default", true, label).map((o) => o.value)).toEqual([
      "default",
      "direct",
      "tunnel",
      "egress",
      "noEgress",
    ]);
    expect(inheritableRoleOptions("default", false, label).map((o) => o.value)).toEqual([
      "default",
      "direct",
      "tunnel",
    ]);
    // Keeps an already-set exit role visible even if allowExit is false.
    expect(inheritableRoleOptions("egress", false, label).map((o) => o.value)).toEqual([
      "default",
      "direct",
      "tunnel",
      "egress",
    ]);
    expect(inheritableRoleOptions("customRole", false, label).map((o) => o.value)).toEqual([
      "default",
      "direct",
      "tunnel",
      "customRole",
    ]);
  });
});

describe("qd/routing queue", () => {
  it("keeps Games intact when changing AI and when resetting AI back to default", async () => {
    const sent: { id: string; role: qd.BundleRole }[][] = [];
    let latest = makeRouting();
    const queue = createRoutingQueue({
      initial: latest,
      saveRouting: vi.fn(),
      saveBundles: async (bundles) => {
        sent.push(bundles);
        const byId = new Map(bundles.map((b) => [b.id, b.role]));
        return {
          ...latest,
          bundles: latest.bundles.map((b) => ({ ...b, role: byId.get(b.id) ?? "default" })),
        };
      },
      onState: (next) => {
        latest = next;
      },
      onError: vi.fn(),
    });

    await queue.enqueue({ kind: "bundle", id: "ai", role: "egress" });
    expect(sent[0]).toEqual([
      { id: "ai", role: "egress" },
      { id: "games", role: "direct" },
      { id: "work", role: "default" },
    ]);

    await queue.enqueue({ kind: "bundle", id: "ai", role: "default" });
    expect(sent[1]).toEqual([
      { id: "ai", role: "default" },
      { id: "games", role: "direct" },
      { id: "work", role: "default" },
    ]);
    expect(bundleSnapshot(latest.bundles)).toEqual([
      { id: "ai", role: "default" },
      { id: "games", role: "direct" },
      { id: "work", role: "default" },
    ]);
  });

  it("serializes rapid bundle changes and ignores stale poll sync while busy", async () => {
    const first = deferred<qd.Routing>();
    const second = deferred<qd.Routing>();
    const sent: { id: string; role: qd.BundleRole }[][] = [];
    const seen: qd.Routing[] = [];
    const initial = makeRouting({
      bundles: [
        { id: "ai", name: "AI", role: "default", services: [] },
        { id: "games", name: "Games", role: "default", services: [] },
      ],
    });

    const queue = createRoutingQueue({
      initial,
      saveRouting: vi.fn(),
      saveBundles: (bundles) => {
        sent.push(bundles);
        return sent.length === 1 ? first.promise : second.promise;
      },
      onState: (next) => seen.push(next),
      onError: vi.fn(),
    });

    const p1 = queue.enqueue({ kind: "bundle", id: "ai", role: "tunnel" });
    const p2 = queue.enqueue({ kind: "bundle", id: "games", role: "direct" });

    // Second request must not start before first finishes.
    expect(sent).toHaveLength(1);
    expect(sent[0]).toEqual([
      { id: "ai", role: "tunnel" },
      { id: "games", role: "default" },
    ]);
    // Optimistic state already shows both edits.
    expect(bundleSnapshot(seen.at(-1)?.bundles ?? [])).toEqual([
      { id: "ai", role: "tunnel" },
      { id: "games", role: "direct" },
    ]);

    // Stale poll arriving mid-flight must be ignored.
    queue.sync(initial);
    expect(bundleSnapshot(seen.at(-1)?.bundles ?? [])).toEqual([
      { id: "ai", role: "tunnel" },
      { id: "games", role: "direct" },
    ]);

    first.resolve({
      ...initial,
      bundles: [
        { id: "ai", name: "AI", role: "tunnel", services: [] },
        { id: "games", name: "Games", role: "default", services: [] },
      ],
    });
    await Promise.resolve();
    await Promise.resolve();

    // Now the second request runs with AI=tunnel already confirmed.
    expect(sent).toHaveLength(2);
    expect(sent[1]).toEqual([
      { id: "ai", role: "tunnel" },
      { id: "games", role: "direct" },
    ]);

    second.resolve({
      ...initial,
      bundles: [
        { id: "ai", name: "AI", role: "tunnel", services: [] },
        { id: "games", name: "Games", role: "direct", services: [] },
      ],
    });
    await Promise.all([p1, p2]);
    expect(queue.isBusy()).toBe(false);
    expect(bundleSnapshot(seen.at(-1)?.bundles ?? [])).toEqual([
      { id: "ai", role: "tunnel" },
      { id: "games", role: "direct" },
    ]);
  });

  it("editing Telegram leaves Chrome (default) and custom (unknown) roles untouched", async () => {
    const initial = makeRouting();
    const saveRouting = vi.fn(async (defaultRole: qd.SavedDefaultRole, rules: qd.Rule[]) => ({
      ...initial,
      defaultRole,
      rules,
    }));
    const queue = createRoutingQueue({
      initial,
      saveRouting,
      saveBundles: vi.fn(),
      onState: vi.fn(),
      onError: vi.fn(),
    });

    await queue.enqueue({
      kind: "ruleRole",
      id: 2,
      key: ruleTargetKey({ process: "Telegram.exe" }),
      role: "tunnel",
    });

    expect(saveRouting).toHaveBeenCalledTimes(1);
    const [defaultRole, rules] = saveRouting.mock.calls[0];
    expect(defaultRole).toBe("direct");
    expect(rules.map((r) => [r.process, r.role])).toEqual([
      ["chrome.exe", "default"],
      ["Telegram.exe", "tunnel"],
      ["custom.exe", "futureRole"],
    ]);
  });

  it("drops a failed op without leaking it into the next queued op and triggers reload", async () => {
    const initial = makeRouting({
      bundles: [
        { id: "ai", name: "AI", role: "default", services: [] },
        { id: "games", name: "Games", role: "default", services: [] },
      ],
    });
    const sent: { id: string; role: qd.BundleRole }[][] = [];
    const onError = vi.fn();
    const onReload = vi.fn();

    const queue = createRoutingQueue({
      initial,
      saveRouting: vi.fn(),
      saveBundles: async (bundles) => {
        sent.push(bundles);
        if (sent.length === 1) throw new Error("boom");
        return {
          ...initial,
          bundles: initial.bundles.map((b) => ({
            ...b,
            role: bundles.find((item) => item.id === b.id)?.role ?? "default",
          })),
        };
      },
      onState: vi.fn(),
      onError,
      onReload,
    });

    const p1 = queue.enqueue({ kind: "bundle", id: "ai", role: "tunnel" });
    const p2 = queue.enqueue({ kind: "bundle", id: "games", role: "direct" });
    await Promise.all([p1, p2]);

    expect(onError).toHaveBeenCalledTimes(1);
    // Second op runs against confirmed state where AI failed, so AI stays default.
    expect(sent[1]).toEqual([
      { id: "ai", role: "default" },
      { id: "games", role: "direct" },
    ]);
    expect(onReload).toHaveBeenCalledTimes(1);
  });
});

it("removing a renumbered process leaves the new holder of its old id alone", () => {
  const view = applyRoutingOp(makeRouting(), {
    kind: "removeRule",
    id: 1,
    key: ruleTargetKey({ process: "Telegram.exe" }),
  });
  expect(view.rules.map((r) => r.process)).toEqual(["chrome.exe", "custom.exe"]);
});

describe("qd/routing domain rules", () => {
  it("normalizes valid domains (including IDN punycode) and rejects IPv4, IPv6, CIDR, bad ports and empty labels", () => {
    expect(normalizeDomain("  HTTPS://Sub.Example.COM:443/path?x=1  ")).toBe("sub.example.com");
    expect(normalizeDomain("*.youtube.com.")).toBe("youtube.com");
    expect(normalizeDomain("пример.рф")).toBe("xn--e1afmkfd.xn--p1ai");
    expect(normalizeDomain("https://пример.рф:8443/page")).toBe("xn--e1afmkfd.xn--p1ai");

    for (const bad of [
      "",
      "localhost",
      "bad domain.com",
      "-bad.example.com",
      "192.0.2.1",
      "192.0.2.0/24",
      "https://192.0.2.1/foo",
      "127.1",
      "0x7f000001",
      "::1",
      "[::1]",
      "http://[::1]:443/test",
      "2001:db8::/32",
      "example.com/24",
      "example.com:0",
      "example.com:70000",
      "example.com:abc",
      "a..b.com",
      ".example.com",
      "example.com..",
      "**.example.com",
      "user@example.com",
    ]) {
      expect(normalizeDomain(bad), `should reject ${bad}`).toBeNull();
    }
  });

  it("adds process and domain rules with role=default for both MATCH=direct and MATCH=tunnel (P1 #2)", async () => {
    for (const defaultRole of ["direct", "tunnel"] as const) {
      const sentRules: { process: string; role: qd.SavedRole }[][] = [];
      const sentDomains: { domain: string; role: qd.SavedRole }[][] = [];
      let latest = makeRouting({ defaultRole, rules: [], domains: [] });
      const queue = createRoutingQueue({
        initial: latest,
        saveRouting: async (nextDefault, rules) => {
          sentRules.push(rules.map((r) => ({ process: r.process, role: r.role })));
          return { ...latest, defaultRole: nextDefault, rules };
        },
        saveBundles: vi.fn(),
        saveDomains: async (domains) => {
          sentDomains.push(domains);
          return {
            ...latest,
            domains: domains.map((d, idx) => ({ id: idx + 1, ...d })),
          };
        },
        onState: (next) => {
          latest = next;
        },
        onError: vi.fn(),
      });

      await queue.enqueue({ kind: "addRule", process: "firefox" });
      await queue.enqueue({ kind: "addDomain", domain: "https://GitHub.com/repo" });
      await queue.enqueue({ kind: "addDomain", domain: "explicit.example", role: "egress" });
      await queue.enqueue({
        kind: "defaultRole",
        role: defaultRole === "direct" ? "tunnel" : "direct",
      });

      expect(sentRules[0]).toEqual([{ process: "firefox", role: "default" }]);
      expect(sentDomains[0]).toEqual([{ domain: "github.com", role: "default" }]);
      expect(sentDomains[1]).toEqual([
        { domain: "github.com", role: "default" },
        { domain: "explicit.example", role: "egress" },
      ]);
      // Inheriting rules stay "default" after MATCH switches.
      expect(latest.rules[0]?.role).toBe("default");
      expect(latest.domains[0]?.role).toBe("default");
    }
  });

  it("updates and removes domain rules through saveDomains", async () => {
    const sent: { domain: string; role: qd.SavedRole }[][] = [];
    let latest = makeRouting();
    const queue = createRoutingQueue({
      initial: latest,
      saveRouting: vi.fn(),
      saveBundles: vi.fn(),
      saveDomains: async (domains) => {
        sent.push(domains);
        return {
          ...latest,
          domains: domains.map((d, idx) => ({ id: idx + 1, ...d })),
        };
      },
      onState: (next) => {
        latest = next;
      },
      onError: vi.fn(),
    });

    await queue.enqueue({ kind: "addDomain", domain: "https://GitHub.com/repo" });
    await queue.enqueue({ kind: "domainRole", domain: "github.com", role: "egress" });
    await queue.enqueue({ kind: "removeDomain", domain: "example.com" });

    expect(sent).toEqual([
      [
        { domain: "example.com", role: "default" },
        { domain: "github.com", role: "default" },
      ],
      [
        { domain: "example.com", role: "default" },
        { domain: "github.com", role: "egress" },
      ],
      [{ domain: "github.com", role: "egress" }],
    ]);
    expect(domainSnapshot(latest.domains)).toEqual([{ domain: "github.com", role: "egress" }]);
  });
});
