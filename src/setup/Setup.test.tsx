// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { ConfirmHost, RootikProvider } from "rootik";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as api from "../api";
import { setLang } from "../i18n";
import type * as qdApi from "../qd/api";
import Setup from "./Setup";

const BASE_STATUS: api.Status = {
  active: null,
  running: false,
  mode: null,
  desiredMode: "local",
  restartReason: null,
  trouble: null,
  port: null,
  corePresent: true,
  coreBuild: "miray",
  coreInUse: "miray",
  qdPresent: true,
  qdLabel: "ExistingA",
  qdPending: true,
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

describe("Setup QD resume after UAC (P2 #7 & P1 #5)", () => {
  let host: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
    setLang("en");
    vi.spyOn(api, "connectionSnapshot").mockResolvedValue({
      nodes: [],
      route: [],
      direction: "direct",
      node: null,
      fallback: null,
      groups: [],
      exclude: { sources: [], nodes: [] },
      ping: "tcp",
    });
    host = document.createElement("div");
    document.body.append(host);
    root = createRoot(host);
  });

  afterEach(async () => {
    await act(async () => root.unmount());
    host.remove();
    vi.restoreAllMocks();
  });

  it("resumes on Subscription step with qd selected and blocks connect on pendingConflict", async () => {
    const onReloadQd = vi.fn();
    const onResolvePending = vi.fn(async () => {});
    const onConnect = vi.fn(async () => {});
    const onDone = vi.fn(async () => {});
    const conflictStatus: qdApi.Status = {
      present: true,
      elevated: true,
      running: true,
      state: {
        imported: true,
        connected: false,
        node: null,
        nodes: { total: 1, reachable: 1 },
        egress: false,
        adblock: false,
        allowExit: true,
        subscription: { lastRefresh: 1000, intervalMinutes: 60, expiresAt: 0 },
      },
      problem: null,
      conflict: false,
      pending: true,
      pendingConflict: {
        reason: "alreadySubscribed",
        existingLabel: "ExistingA",
        pendingLabel: "NewB",
        replaceable: true,
      },
      hasRulesBackup: false,
    };

    await act(async () => {
      root.render(
        <RootikProvider>
          <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
            <Setup
              again={false}
              status={BASE_STATUS}
              sources={[]}
              qdStatus={conflictStatus}
              onReloadQd={onReloadQd}
              onResolvePending={onResolvePending}
              mode="local"
              onLink={vi.fn()}
              onFile={vi.fn()}
              onElevate={vi.fn()}
              onMode={vi.fn()}
              onStatus={vi.fn()}
              onDone={onDone}
              onConnect={onConnect}
              onClose={vi.fn()}
            />
          </ConfirmHost>
        </RootikProvider>,
      );
    });

    expect(onReloadQd).toHaveBeenCalled();
    expect(document.body.textContent).toContain("ExistingA");
    expect(document.body.textContent).toContain("NewB");
    expect(document.body.textContent).toContain("Use current subscription");
    expect(document.body.textContent).toContain("Replace subscription");

    // Toggling privacy mode hides both labels inside Setup's conflict callout immediately (P2 #6).
    await act(async () => {
      root.render(
        <RootikProvider>
          <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
            <Setup
              again={false}
              status={BASE_STATUS}
              sources={[]}
              qdStatus={conflictStatus}
              hidden
              onReloadQd={onReloadQd}
              onResolvePending={onResolvePending}
              mode="local"
              onLink={vi.fn()}
              onFile={vi.fn()}
              onElevate={vi.fn()}
              onMode={vi.fn()}
              onStatus={vi.fn()}
              onDone={onDone}
              onConnect={onConnect}
              onClose={vi.fn()}
            />
          </ConfirmHost>
        </RootikProvider>,
      );
    });
    expect(document.body.innerHTML).not.toContain("ExistingA");
    expect(document.body.innerHTML).not.toContain("NewB");
    // Final primary button ("Done") must be disabled while pendingConflict is unresolved.
    const doneBtn = [...document.body.querySelectorAll<HTMLButtonElement>("button")].find(
      (b) => b.textContent?.trim() === "Done" || b.textContent?.trim() === "Connect",
    );
    expect(doneBtn?.disabled).toBe(true);
    expect(onConnect).not.toHaveBeenCalled();

    const keepBtn = [...document.body.querySelectorAll("button")].find((b) =>
      b.textContent?.includes("Use current subscription"),
    );
    await act(async () => keepBtn?.click());
    expect(onResolvePending).toHaveBeenCalledWith("keep");
  });
});
