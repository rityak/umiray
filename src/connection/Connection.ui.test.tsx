// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { RootikProvider } from "rootik";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import * as api from "../api";
import { setLang } from "../i18n";
import * as qdApi from "../qd/api";
import QdTrafficView from "../qd/QdTrafficView";
import Connection from "./Connection";
import DirectoryRow from "./DirectoryRow";
import GroupsView from "./GroupsView";
import NodesView from "./NodesView";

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
  qdLabel: "SecretProvider",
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
  started: 1_700_000_000,
};

const QD_NODE: qdApi.Node = {
  id: 1,
  name: "192.0.2.42:443",
  role: "ingress",
  reachable: true,
  selected: true,
  latencyMs: 32,
};

const QD_STATE: qdApi.State = {
  imported: true,
  connected: true,
  node: QD_NODE,
  nodes: { total: 1, reachable: 1 },
  egress: false,
  adblock: false,
  allowExit: false,
  subscription: { lastRefresh: 0, intervalMinutes: 60, expiresAt: 0 },
};

let host: HTMLDivElement;
let root: Root;

beforeEach(() => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  setLang("en");
  localStorage.clear();
  vi.spyOn(api, "connectionSnapshot").mockResolvedValue({
    nodes: [],
    route: [],
    groups: [],
    exclude: { sources: [], nodes: [] },
    direction: "direct",
    node: null,
    fallback: null,
    ping: "tcp",
  });
  vi.spyOn(api, "configRead").mockResolvedValue("");
  vi.spyOn(api, "groupsParse").mockResolvedValue([]);
  vi.spyOn(qdApi, "nodes").mockResolvedValue([QD_NODE]);
  vi.spyOn(qdApi, "history").mockResolvedValue({ window: 1, points: [] });
  vi.spyOn(qdApi, "about").mockResolvedValue({
    tag: "SecretProvider",
    up: 100,
    down: 200,
    expiresAt: 0,
  });
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
  vi.restoreAllMocks();
});

test("Connection shows checking state with retry and working stop when qd poll fails (#13)", async () => {
  const onReloadQd = vi.fn();
  const onStop = vi.fn();
  const onPower = vi.fn();

  await act(async () => {
    root.render(
      <RootikProvider>
        <Connection
          os="linux"
          engine="qd"
          status={{ ...BASE_STATUS, active: "qd" }}
          qdStatus={{
            present: true,
            elevated: true,
            running: true,
            state: null,
            problem: "API timeout",
          }}
          qdLastReplyAt={Date.now() - 12_000}
          mode="local"
          busy={false}
          powering={false}
          sources={[]}
          hidden={false}
          schedule={{ onStart: false, everyMinutes: 0 }}
          drafts={{}}
          icons={{}}
          onSelectQd={() => {}}
          onSelectMihomo={async () => false}
          onReloadQd={onReloadQd}
          onStop={onStop}
          onElevate={() => {}}
          groupEditor={false}
          onEditGroup={() => {}}
          onCreateGroup={() => {}}
          onCloseGroupEditor={() => {}}
          groupEditorContent={null}
          onMode={() => {}}
          onPower={onPower}
          onHidden={() => {}}
          onStatus={() => {}}
          onAdd={() => {}}
          onMessage={() => {}}
          onDraft={() => {}}
          onDisk={() => {}}
          onSourcesChanged={async () => {}}
          onIcons={() => {}}
        />
      </RootikProvider>,
    );
  });

  expect(host.textContent).toContain("Checking connection");
  expect(host.textContent).not.toContain("Connected");
  expect(host.textContent).toContain("API timeout");
  expect(host.textContent).toContain("Last reply");

  const retry = [...host.querySelectorAll("button")].find((b) =>
    b.textContent?.includes("Try again"),
  );
  const disconnect = [...host.querySelectorAll("button")].find(
    (b) => b.textContent?.trim() === "Disconnect",
  );
  expect(retry).toBeDefined();
  expect(disconnect).toBeDefined();
  expect(disconnect?.disabled).toBe(false);

  act(() => retry?.click());
  expect(onReloadQd).toHaveBeenCalledTimes(1);

  act(() => disconnect?.click());
  expect(onStop).toHaveBeenCalledTimes(1);
});

test("Linux without pkexec still renders available qd API state without Restart as admin (#19)", async () => {
  await act(async () => {
    root.render(
      <RootikProvider>
        <Connection
          os="linux"
          engine="qd"
          status={BASE_STATUS}
          qdStatus={{
            present: true,
            elevated: false,
            running: true,
            state: { ...QD_STATE, connected: false },
            problem: null,
          }}
          mode="local"
          busy={false}
          powering={false}
          sources={[]}
          hidden={false}
          schedule={{ onStart: false, everyMinutes: 0 }}
          drafts={{}}
          icons={{}}
          onSelectQd={() => {}}
          onSelectMihomo={async () => false}
          onReloadQd={() => {}}
          onElevate={() => {}}
          groupEditor={false}
          onEditGroup={() => {}}
          onCreateGroup={() => {}}
          onCloseGroupEditor={() => {}}
          groupEditorContent={null}
          onMode={() => {}}
          onPower={() => {}}
          onHidden={() => {}}
          onStatus={() => {}}
          onAdd={() => {}}
          onMessage={() => {}}
          onDraft={() => {}}
          onDisk={() => {}}
          onSourcesChanged={async () => {}}
          onIcons={() => {}}
        />
      </RootikProvider>,
    );
  });

  expect(host.textContent).toContain("192.0.2.42:443");
  expect(host.textContent).toContain("polkit (pkexec)");
  expect(host.textContent).not.toContain("Restart as administrator");
  const power = host.querySelector<HTMLButtonElement>('button[aria-label="Connect"]');
  expect(power?.disabled).toBe(true);
});

test("private mode masks qd subscription label and node address in NodesView, GroupsView, and QdTrafficView (#11)", async () => {
  await act(async () => {
    root.render(
      <RootikProvider>
        <NodesView
          nodes={[]}
          sources={[]}
          built={[]}
          user={[]}
          icons={{}}
          query=""
          onQueryChange={() => {}}
          hidden
          rates={{}}
          selected={null}
          qdPresent
          qdSelected
          qdLabel="SecretProvider"
          qdNodesCount={1}
          onSelectQd={() => {}}
          onChoose={() => {}}
          onEdit={() => {}}
          onRename={() => {}}
        />
        <GroupsView
          nodes={[]}
          sources={[]}
          built={[]}
          user={[]}
          hidden
          rates={{}}
          selected={null}
          icons={{}}
          onIcons={() => {}}
          onChoose={() => {}}
          onEdit={() => {}}
          onEditGroup={() => {}}
          onCreate={() => {}}
          onAuto={() => {}}
          onStatus={() => {}}
          onChanged={() => {}}
          onMessage={() => {}}
          qdPresent
          qdSelected
          qdConnected
          qdLabel="SecretProvider"
          qdState={QD_STATE}
          qdNodes={[QD_NODE]}
          onSelectQd={() => {}}
        />
        <QdTrafficView
          status={{
            present: true,
            elevated: true,
            running: true,
            state: QD_STATE,
            problem: null,
          }}
          running
          hidden
        />
      </RootikProvider>,
    );
  });

  expect(host.innerHTML).not.toContain("SecretProvider");
  expect(host.innerHTML).not.toContain("192.0.2.42:443");
});

test("unsupported DirectoryRow renders non-fixed status slot and hides address tooltip in private mode (#11, #15)", () => {
  const unsupported: api.Node = {
    name: "Old SSR",
    kind: "SSR",
    source: "sub",
    supported: false,
    delay: null,
    method: null,
    fallback: false,
    address: "198.51.100.9:8388",
    country: "DE",
    edited: false,
  };

  act(() => {
    root.render(
      <RootikProvider>
        <DirectoryRow
          id="sub:Old SSR"
          n={unsupported}
          starred={false}
          active={false}
          connections={0}
          hidden
          toggle={() => {}}
          onChoose={() => {}}
          onEdit={() => {}}
        />
      </RootikProvider>,
    );
  });

  const meta = host.querySelector(".um-node-meta");
  expect(meta?.getAttribute("data-supported")).toBe("false");
  expect(host.querySelector(".um-node-status")?.textContent).toContain("not supported");
  expect(host.querySelector(".um-node-ping")).toBeNull();
  expect(host.innerHTML).not.toContain("198.51.100.9");
});

test("Connection shows Turn off Kill Switch action when Kill Switch holds internet blocked without an active engine", async () => {
  const onStop = vi.fn();
  const onDisableKillSwitch = vi.fn();

  await act(async () => {
    root.render(
      <RootikProvider>
        <Connection
          os="linux"
          engine="mihomo"
          status={{
            ...BASE_STATUS,
            active: null,
            killSwitch: true,
            protection: {
              ...BASE_STATUS.protection,
              enabled: true,
              state: "blocked",
              verified: true,
            },
          }}
          qdStatus={null}
          mode="tun"
          busy={false}
          powering={false}
          sources={[]}
          hidden={false}
          schedule={{ onStart: false, everyMinutes: 0 }}
          drafts={{}}
          icons={{}}
          onSelectQd={() => {}}
          onSelectMihomo={async () => false}
          onReloadQd={() => {}}
          onStop={onStop}
          onDisableKillSwitch={onDisableKillSwitch}
          onElevate={() => {}}
          groupEditor={false}
          onEditGroup={() => {}}
          onCreateGroup={() => {}}
          onCloseGroupEditor={() => {}}
          groupEditorContent={null}
          onMode={() => {}}
          onPower={() => {}}
          onHidden={() => {}}
          onStatus={() => {}}
          onAdd={() => {}}
          onMessage={() => {}}
          onDraft={() => {}}
          onDisk={() => {}}
          onSourcesChanged={async () => {}}
          onIcons={() => {}}
        />
      </RootikProvider>,
    );
  });

  expect(host.textContent).not.toContain("Kill Switch is blocking internet");
  const unlock = [...host.querySelectorAll("button")].find(
    (b) => b.textContent?.trim() === "Turn off Kill Switch",
  );
  expect(unlock).toBeDefined();
  act(() => unlock?.click());
  expect(onDisableKillSwitch).toHaveBeenCalledTimes(1);
  expect(onStop).not.toHaveBeenCalled();
});
