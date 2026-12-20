import { expect, test } from "vitest";
import type * as api from "./api";
import { headline } from "./engines";
import type * as qd from "./qd/api";

const status: api.Status = {
  active: null,
  running: false,
  mode: null,
  desiredMode: "local",
  restartReason: null,
  trouble: null,
  port: null,
  corePresent: false,
  coreBuild: "mihomo",
  coreInUse: "mihomo",
  qdPresent: true,
  qdLabel: null,
  elevated: true,
  alwaysAdmin: false,
  systemProxy: false,
  foreignProxy: null,
  autostart: false,
  killSwitch: false,
  protection: {
    enabled: false,
    state: "disabled",
    engine: null,
    verified: false,
    rebootPersistent: false,
    needsPersistentAck: false,
    generation: 0,
    reason: null,
    allowLan: true,
    allowQdNodes: true,
    allowServiceTraffic: false,
  },
  nativeQdPaused: false,
  started: null,
};

const qdConnected: qd.Status = {
  present: true,
  elevated: true,
  running: true,
  problem: null,
  state: {
    imported: true,
    connected: true,
    node: {
      id: 1,
      name: "192.0.2.42:443",
      role: "ingress",
      reachable: true,
      selected: true,
      latencyMs: 28,
    },
    nodes: { total: 1, reachable: 1 },
    egress: false,
    adblock: false,
    allowExit: false,
    subscription: { lastRefresh: 0, intervalMinutes: 60, expiresAt: 0 },
  },
};

test("the header names the client's state and the engine carrying traffic", () => {
  const off = headline({ status, qd: null, powering: false });
  expect([off.tone, off.label]).toEqual(["off", "Disconnected"]);

  const connectedQd = headline({
    status: { ...status, active: "qd" },
    qd: qdConnected,
    powering: false,
  });
  expect([connectedQd.tone, connectedQd.label, connectedQd.detail]).toEqual([
    "on",
    "Connected · qd",
    "192.0.2.42:443",
  ]);

  const mihomo = { ...status, active: "mihomo" as const, running: true, mode: "tun" as const };
  const on = headline({ status: mihomo, qd: null, powering: false });
  expect([on.tone, on.label]).toEqual(["on", "Connected · mihomo"]);

  // Шапка называет сборку, которая работает, а не ядро на переключателе (D-194).
  const miray = headline({
    status: { ...mihomo, coreInUse: "miray" },
    qd: null,
    powering: false,
  });
  expect(miray.label).toBe("Connected · miray");

  expect(headline({ status: mihomo, qd: null, powering: true }).tone).toBe("connecting");
});

test("unconfirmed or failing qd status shows checking state instead of connected", () => {
  const waiting = headline({ status: { ...status, active: "qd" }, qd: null, powering: false });
  expect([waiting.tone, waiting.label]).toEqual(["connecting", "Checking connection · qd"]);

  const timeout = headline({
    status: { ...status, active: "qd" },
    qd: { ...qdConnected, state: null, problem: "API timeout" },
    powering: false,
  });
  expect([timeout.tone, timeout.label, timeout.detail]).toEqual([
    "error",
    "Checking connection · qd",
    "API timeout",
  ]);

  const parseFail = headline({
    status: { ...status, active: "qd" },
    qd: qdConnected,
    qdError: "Unexpected response",
    powering: false,
  });
  expect([parseFail.tone, parseFail.label, parseFail.detail]).toEqual([
    "error",
    "Checking connection · qd",
    "Unexpected response",
  ]);
});

test("private mode masks qd node addresses in the header detail", () => {
  const masked = headline({
    status: { ...status, active: "qd" },
    qd: qdConnected,
    powering: false,
    hidden: true,
  });
  expect(masked.tone).toBe("on");
  expect(String(masked.detail)).not.toContain("192.0.2.42");
  expect(String(masked.detail)).toMatch(/^•+$/);
});
