// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import * as qdApi from "./api";
import { type Qd, qdHealth, useQd } from "./useQd";

const CONNECTED: qdApi.Status = {
  present: true,
  elevated: true,
  running: true,
  problem: null,
  state: {
    imported: true,
    connected: true,
    node: { id: 1, name: "192.0.2.42:443", role: "ingress", reachable: true, selected: true },
    nodes: { total: 1, reachable: 1 },
    egress: false,
    adblock: false,
    allowExit: false,
    subscription: { lastRefresh: 0, intervalMinutes: 60, expiresAt: 0 },
  },
};

let host: HTMLDivElement;
let root: Root;

beforeEach(() => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
  vi.restoreAllMocks();
});

test("qdHealth never claims connected when state is missing or poll failed", () => {
  expect(qdHealth(true, { status: CONNECTED, error: null, lastReplyAt: 1000 }).kind).toBe(
    "connected",
  );
  expect(
    qdHealth(true, {
      status: { ...CONNECTED, state: null, problem: "API timeout" },
      error: null,
      lastReplyAt: 1000,
    }),
  ).toEqual({ kind: "checking", problem: "API timeout", lastReplyAt: 1000 });
  expect(
    qdHealth(true, { status: CONNECTED, error: "Schema mismatch", lastReplyAt: 1000 }),
  ).toEqual({
    kind: "checking",
    problem: "Schema mismatch",
    lastReplyAt: 1000,
  });
  expect(qdHealth(false, { status: null, error: "IPC error", lastReplyAt: null })).toEqual({
    kind: "disconnected",
    state: null,
    problem: "IPC error",
  });
});

test("useQd surfaces poll/parse errors and clears stale connected state instead of swallowing them", async () => {
  const spy = vi
    .spyOn(qdApi, "status")
    .mockResolvedValueOnce(CONNECTED)
    .mockRejectedValueOnce({ kind: "unexpected", message: "Invalid QD response", details: [] })
    .mockResolvedValueOnce(CONNECTED);

  let latest!: Qd;
  function Probe() {
    latest = useQd(true);
    return null;
  }

  await act(async () => {
    root.render(<Probe />);
  });
  expect(latest.status?.state?.connected).toBe(true);
  expect(latest.error).toBeNull();
  expect(latest.lastReplyAt).not.toBeNull();
  const firstReply = latest.lastReplyAt;

  await act(async () => {
    await latest.reload();
  });
  expect(spy).toHaveBeenCalledTimes(2);
  expect(latest.error).toBe("Invalid QD response");
  expect(latest.status?.state).toBeNull();
  expect(latest.lastReplyAt).toBe(firstReply);

  await act(async () => {
    await latest.reload();
  });
  expect(latest.error).toBeNull();
  expect(latest.status?.state?.connected).toBe(true);
});
