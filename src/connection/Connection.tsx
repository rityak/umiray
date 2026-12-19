// D-141. Показываем известный выход и состояние соединения над списком узлов.
import { ArrowLeft, Eye, EyeOff, Gauge, RefreshCw, Server, Zap } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Badge,
  Button,
  CopyButton,
  EmptyState,
  HeroBand,
  IconButton,
  MotionLayer,
  PowerButton,
  type PowerState,
  SegmentedControl,
  SlashFilter,
  Sparkline,
  Tab,
  TabList,
  Tabs,
  Text,
} from "rootik";
import * as api from "../api";
import type { Drafts } from "../config/draft";
import { available } from "../features";
import { useCached } from "../hooks/useCached";
import { useNow } from "../hooks/useNow";
import { unchanged, usePoll } from "../hooks/usePoll";
import { type Speed as Rate, useLive, ZERO } from "../hooks/useTraffic";
import { t, tk } from "../i18n";
import * as qd from "../qd/api";
import { deriveStanding } from "../qd/standing";
import { qdHealth } from "../qd/useQd";
import { failure, type Message, notice } from "../shell/Banner";
import Flag from "../shell/Flag";
import { hide } from "../shell/secret";
import Uptime from "../shell/Uptime";
import AddMenu, { type AddKind } from "../sources/AddMenu";
import SourceDialog from "../sources/SourceDialog";
import SourceList from "../sources/SourceList";
import AutoEditor from "./AutoEditor";
import { MODES } from "./ConnectionPath";
import { choice, chosen } from "./exits";
import GroupsView from "./GroupsView";
import { groupName, plainName } from "./groups";
import NodeDelay, { delayTone } from "./NodeDelay";
import NodeEditor from "./NodeEditor";
import NodesView from "./NodesView";
import { smooth } from "./rate";

type SubTab = "nodes" | "groups" | "sources";
type QdWish = { egress?: boolean; adblock?: boolean };

type Props = {
  os?: "windows" | "linux" | "macos";
  engine: api.Engine;
  qdStatus: qd.Status | null;
  qdError?: string | null;
  qdLastReplyAt?: number | null;
  qdChecking?: boolean;
  onSelectQd: () => void;
  onSelectMihomo: (
    beforeSwitch?: () => Promise<boolean>,
  ) => Promise<boolean> | Promise<void> | void;
  onReloadQd: () => Promise<void> | void;
  onResolvePending?: (action: "keep" | "replace" | "retry") => Promise<void>;
  onSubtabChange?: (subtab: SubTab) => void;
  onStop?: () => void;
  onDisableKillSwitch?: () => void;
  onElevate: () => void;
  savedGroups?: string;
  groupEditor: boolean;
  onEditGroup: (name?: string) => void;
  onCreateGroup: () => void;
  onCloseGroupEditor: () => void;
  groupEditorContent: React.ReactNode;
  status: api.Status;
  mode: api.Choice;
  busy: boolean;
  powering: boolean;
  onMode: (mode: api.Choice) => void;
  onPower: () => void;
  sources: api.Source[];
  hidden: boolean;
  onHidden: () => void;
  onStatus: (status: api.Status) => void;
  onAdd: (kind: AddKind) => void;
  onMessage: (message: Message) => void;
  schedule: api.Refresh;
  drafts: Drafts;
  onDraft: (id: string, text: string) => void;
  onDisk: (id: string, text: string) => void;
  onSourcesChanged: () => Promise<void>;
  icons: Record<string, string>;
  onIcons: (icons: Record<string, string>) => void;
};

const WAITING: Record<api.Direction, string> = {
  direct: tk("Direct, without proxy"),
  auto: tk("spread across working nodes"),
  manual: tk("select a node from the list"),
};

const perSecond = (value: number) => t("{rate}/s", { rate: api.formatBytes(value) });

function heroHeadline(status: api.Status, powering: boolean, stopping: boolean): string {
  if (powering) return stopping ? t("Disconnecting…") : t("Connecting…");
  if (!status.corePresent) return t("Core missing");
  return status.running ? t("Connected") : t("Disconnected");
}

/**
 * Primary minimalist «Сеть» screen (Variant A): seamless HeroBand on top,
 * inline Tabs (Узлы / Группы / Источники) + quiet search & actions directly beneath.
 */
export default function Connection({
  os,
  engine,
  qdStatus,
  qdError = null,
  qdLastReplyAt = null,
  qdChecking = false,
  onSelectQd,
  onSelectMihomo,
  onReloadQd,
  onResolvePending,
  onSubtabChange,
  onStop,
  onDisableKillSwitch,
  onElevate,
  savedGroups,
  groupEditor,
  onEditGroup,
  onCreateGroup,
  onCloseGroupEditor,
  groupEditorContent,
  status,
  mode,
  busy: appBusy,
  powering,
  onMode,
  onPower,
  sources,
  hidden,
  onHidden,
  onStatus,
  onAdd,
  onMessage,
  schedule,
  drafts,
  onDraft,
  onDisk,
  onSourcesChanged,
  icons,
  onIcons,
}: Props) {
  const [subtab, setSubtab] = useCached<SubTab>("network.subtab", "nodes");
  const [query, filter] = useCached("directory.query", "");
  const [nodes, setNodes] = useCached<api.Node[]>("connection.nodes", []);
  const [route, setRoute] = useCached<string[]>("connection.route", []);
  const [direction, setDirection] = useCached<api.Direction>("connection.direction", "direct");
  const [node, setNode] = useCached<string | null>("connection.node", null);
  const [fallback, setFallback] = useCached<string | null>("connection.fallback", null);
  const [built, setBuilt] = useCached<api.BuiltGroup[]>("connection.built", []);
  const [exclude, setExclude] = useCached<api.Exclude>("connection.exclude", {
    sources: [],
    nodes: [],
  });
  const [user, setUser] = useCached<api.Group[]>("connection.groups", []);
  const [ping, setPing] = useCached<api.PingMethod>("connection.ping", "tcp");
  const [measuring, setMeasuring] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [renaming, setRenaming] = useState<api.Source | null>(null);
  const [autoDraft, setAutoDraft] = useCached<api.Exclude | null>("connection.auto.draft", null);
  const [qdNodes, setQdNodes] = useCached<qd.Node[]>("qd.nodes", []);
  const [qdNodesError, setQdNodesError] = useState<string | null>(null);
  const [qdNodesLoading, setQdNodesLoading] = useState(false);
  const [qdAbout, setQdAbout] = useState<qd.About | null>(null);
  const [qdNotifications, setQdNotifications] = useState<qd.NotificationItem[]>([]);
  const [qdHistory, setQdHistory] = useCached<Rate[]>("qd.history", []);
  const [qdBusy, setQdBusy] = useState(false);
  const qdNodesGen = useRef(0);
  const qdSubGen = useRef(0);
  const live = useLive();

  useEffect(() => {
    onSubtabChange?.(subtab);
  }, [subtab, onSubtabChange]);

  const isLinux = os === "linux";
  const qdMode = status.qdPresent && engine === "qd";
  const health = qdHealth(status.active === "qd", {
    status: qdStatus,
    error: qdError,
    lastReplyAt: qdLastReplyAt,
  });
  const qdState = qdError ? null : (qdStatus?.state ?? null);
  const qdConnected = health.kind === "connected";
  const qdCheckingState = health.kind === "checking";
  const now = useNow(1000, qdMode && qdCheckingState && health.lastReplyAt !== null);

  // Clear stale nodes/about/notifications when subscription is removed or replaced (P2 #5, #11, #12).
  useEffect(() => {
    void status.qdLabel;
    qdNodesGen.current++;
    qdSubGen.current++;
    if (!qdState?.imported) {
      setQdNodes([]);
      setQdNodesError(null);
      setQdAbout(null);
      setQdNotifications([]);
    } else {
      setQdNodes([]);
    }
  }, [qdState?.imported, status.qdLabel]);

  const reloadQdNodes = useCallback((force = false) => {
    if (force) qdNodesGen.current++;
    const asked = qdNodesGen.current;
    if (force) setQdNodesLoading(true);
    qd.nodes()
      .then(
        (list) => {
          if (asked !== qdNodesGen.current) return;
          unchanged(setQdNodes)(list);
          setQdNodesError(null);
        },
        (error) => {
          if (asked !== qdNodesGen.current) return;
          setQdNodesError(api.asAppError(error).message);
        },
      )
      .finally(() => {
        if (asked === qdNodesGen.current) setQdNodesLoading(false);
      });
  }, []);
  usePoll(() => reloadQdNodes(false), Boolean(qdState?.imported));
  usePoll(() => {
    const asked = qdSubGen.current;
    qd.about().then(
      (got) => {
        if (asked !== qdSubGen.current) return;
        unchanged(setQdAbout)(got);
      },
      () => {},
    );
  }, qdMode && Boolean(qdState?.imported));
  usePoll(() => {
    const asked = qdSubGen.current;
    qd.notifications().then(
      (got) => {
        if (asked !== qdSubGen.current) return;
        unchanged(setQdNotifications)(got.items);
      },
      () => {},
    );
  }, qdMode && Boolean(qdState?.imported));
  usePoll(() => {
    qd.history(1).then(
      (got) => setQdHistory(got.points.map((point) => ({ down: point.down, up: point.up }))),
      () => {},
    );
  }, qdMode && qdConnected);

  const flipQd = useCallback(
    async (patch: QdWish) => {
      setQdBusy(true);
      try {
        await qd.toggle(patch);
        await onReloadQd();
      } catch (e) {
        onMessage(failure(e));
        await onReloadQd();
      } finally {
        setQdBusy(false);
      }
    },
    [onReloadQd, onMessage],
  );

  const generation = useRef(0);
  const poll = useCallback(() => {
    const asked = generation.current;
    api.connectionSnapshot().then(
      (snapshot) => {
        if (asked !== generation.current) return;
        unchanged(setNodes)(snapshot.nodes);
        unchanged(setRoute)(snapshot.route);
        unchanged(setBuilt)(snapshot.groups);
        unchanged(setExclude)(snapshot.exclude);
        setDirection(snapshot.direction);
        setNode(snapshot.node);
        setFallback(snapshot.fallback);
        setPing(snapshot.ping);
      },
      () => {},
    );
  }, []);

  usePoll(poll);

  const readGroups = useCallback(async () => {
    try {
      unchanged(setUser)(await api.groupsParse(await api.configRead("groups")));
    } catch (e) {
      onMessage(failure(e));
    }
  }, [onMessage]);
  useEffect(() => {
    void savedGroups;
    readGroups();
  }, [readGroups, savedGroups]);

  const choose = useCallback(
    async (next: api.Direction, picked?: string, takeMatch = false) => {
      generation.current++;
      setDirection(next);
      if (picked) {
        setNode(picked);
        setRoute([picked]);
      }
      if (takeMatch) setFallback(null);
      try {
        onStatus(
          await (takeMatch ? api.directionTakeMatch(next, picked) : api.directionSet(next, picked)),
        );
        return true;
      } catch (e) {
        onMessage(failure(e));
        return false;
      } finally {
        generation.current++;
        poll();
      }
    },
    [onMessage, onStatus, poll],
  );

  const pick = useCallback(
    async (name: string): Promise<boolean> => {
      const next = choice(name);
      if (status.active === "qd") {
        return Boolean(
          await onSelectMihomo(() => choose(next.direction, next.node, fallback !== null)),
        );
      }
      const ok = await choose(next.direction, next.node, fallback !== null);
      if (ok && qdMode) {
        await onSelectMihomo();
      }
      return ok;
    },
    [choose, fallback, qdMode, status.active, onSelectMihomo],
  );

  const measure = useCallback(
    async (report: boolean) => {
      setMeasuring(true);
      try {
        await api.nodesPing();
        poll();
      } catch (e) {
        if (report) onMessage(failure(e));
      } finally {
        setMeasuring(false);
      }
    },
    [onMessage, poll],
  );

  const refresh = async () => {
    setRefreshing(true);
    try {
      const failures = await api.sourcesRefreshAll();
      if (failures.length > 0) {
        onMessage(notice(t("Some subscriptions didn't refresh."), failures));
      }
      await onSourcesChanged();
      poll();
    } catch (e) {
      onMessage(failure(e));
    } finally {
      setRefreshing(false);
    }
    await measure(false);
  };

  const measured = useRef(false);
  useEffect(() => {
    if (measured.current || nodes.length === 0) return;
    measured.current = true;
    if (!nodes.some((item) => item.delay !== null)) measure(false);
  }, [nodes, measure]);

  const exclusions = async (next: api.Exclude) => {
    try {
      onStatus(await api.groupsAutoExclude(next));
      poll();
    } catch (e) {
      onMessage(failure(e));
      throw e;
    }
  };

  const carrying = useMemo(
    () =>
      Object.entries(live.rates)
        .filter(([, rate]) => rate.connections > 0)
        .sort(([, a], [, b]) => b.down + b.up - (a.down + a.up))
        .map(([name]) => name),
    [live.rates],
  );
  const lead = carrying[0] ?? null;
  const spread =
    direction === "auto" && lead !== null && !nodes.some((item) => item.name === route.at(-1));
  const path = useMemo(() => (spread && lead ? [...route, lead] : route), [spread, lead, route]);
  const exit = path.at(-1) ?? null;
  const exitNode = useMemo(() => nodes.find((item) => item.name === exit) ?? null, [nodes, exit]);
  const selected = fallback ?? chosen(direction, node);
  const groupsCount = built.length + user.length + (status.qdPresent ? 1 : 0);
  const sourcesCount =
    sources.length + (status.qdPresent && (qdState?.imported || status.qdLabel) ? 1 : 0);

  const qdEgress = qdState?.egress ?? false;
  const qdAdblock = qdState?.adblock ?? false;
  const qdStanding = useMemo(
    () =>
      deriveStanding(qdState, qdNotifications, {
        subscriptionCreatedAt: qdAbout?.createdAt,
      }),
    [qdState, qdNotifications, qdAbout?.createdAt],
  );
  const qdFace =
    (qdConnected ? (qdState?.node ?? null) : null) ??
    qdNodes.find((item) => item.selected) ??
    (qdNodes.length === 1 ? qdNodes[0] : null);
  const qdCurrent = qdHistory.at(-1) ?? ZERO;
  const qdSpark = useMemo(
    () => (qdConnected && qdHistory.length > 1 ? smooth(qdHistory.map((p) => p.down)) : []),
    [qdConnected, qdHistory],
  );

  const otherEngine =
    status.active !== null && status.active !== engine
      ? status.active === "mihomo"
        ? status.coreInUse
        : "qd"
      : null;
  const canStopQd = status.active === "qd" || qdConnected;
  const isThisRunning = qdMode ? qdConnected : status.running;
  const canStopThis = qdMode ? canStopQd : status.running;
  const wasOn = useRef(canStopThis);
  if (!powering) wasOn.current = canStopThis;
  const stopping = powering && wasOn.current;
  const view = api.statusView(status, powering);
  const powerState: PowerState = powering
    ? "pending"
    : qdMode && qdCheckingState
      ? health.problem
        ? "error"
        : "pending"
      : isThisRunning
        ? "on"
        : qdMode
          ? qdState?.failed || (health.kind === "disconnected" && health.problem)
            ? "error"
            : "off"
          : view.tone === "error"
            ? "error"
            : "off";
  const qdBlockedConnect = qdMode && !canStopQd && Boolean(qdStatus && !qdStatus.elevated);
  const powerDisabled = (appBusy && !powering) || qdBlockedConnect;

  const runningMode = api.runningMode(status);
  const address = !qdMode && mode !== "tun" ? api.proxyAddress(status) : null;
  const isLiveRoute =
    path.length > 0 &&
    (fallback !== null || (direction !== "direct" && (status.running || direction === "manual")));
  const more = spread ? carrying.length - 1 : 0;

  const sparkData = useMemo(() => {
    if (!status.running || live.history.length < 2) return [];
    return smooth(live.history.map((point) => point.down));
  }, [status.running, live.history]);

  const shownQdLabel = hide(status.qdLabel, hidden);
  const qdTitle = shownQdLabel ? `${shownQdLabel} · QD` : "QD";
  const qdProblem = health.kind === "connected" ? null : health.problem;
  const lastReplyAge =
    qdCheckingState && health.lastReplyAt !== null
      ? api.formatUptime(Math.floor(health.lastReplyAt / 1000), now)
      : null;

  const heroTitle = qdMode
    ? powering
      ? stopping
        ? t("Disconnecting…")
        : t("Connecting…")
      : qdCheckingState
        ? t("Checking connection")
        : qdConnected
          ? t("Connected")
          : t("Disconnected")
    : heroHeadline(status, powering, stopping);

  const heroDescription = (() => {
    const killSwitchAction =
      onDisableKillSwitch &&
      status.active === null &&
      (status.killSwitch ||
        status.protection.state === "blocked" ||
        status.protection.state === "applying") ? (
        <Button size="xs" variant="soft" disabled={appBusy} onClick={onDisableKillSwitch}>
          {t("Turn off Kill Switch")}
        </Button>
      ) : null;
    if (qdMode) {
      if (qdCheckingState) {
        return (
          <span className="inline-flex min-w-0 flex-wrap items-center gap-2">
            {qdProblem && <span className="truncate text-(--rk-danger)">{qdProblem}</span>}
            <span className="text-(--rk-fg-muted)">
              {lastReplyAge ? t("Last reply {age} ago", { age: lastReplyAge }) : t("No reply yet")}
            </span>
            <Button size="xs" variant="soft" loading={qdChecking} onClick={() => void onReloadQd()}>
              {t("Try again")}
            </Button>
            {canStopQd && (
              <Button size="xs" variant="ghost" disabled={appBusy} onClick={onStop ?? onPower}>
                {t("Disconnect")}
              </Button>
            )}
          </span>
        );
      }
      const needsRights = Boolean(qdStatus && !qdStatus.elevated);
      const rightsNote = needsRights ? (
        isLinux ? (
          <span className="text-(--rk-fg-muted)">
            {t("Connecting qd requires polkit (pkexec) for this session.")}
          </span>
        ) : (
          <span className="inline-flex flex-wrap items-center gap-2">
            <span>{t("qd needs administrator rights")}</span>
            <Button size="xs" variant="soft" onClick={onElevate}>
              {t("Restart as administrator")}
            </Button>
          </span>
        )
      ) : null;
      const otherNote = otherEngine ? (
        <span className="inline-flex flex-wrap items-center gap-2">
          <span>
            {t("Disconnect {engine} before switching to {next}.", {
              engine: otherEngine,
              next: "qd",
            })}
          </span>
          <Button size="xs" variant="soft" disabled={appBusy} onClick={onPower}>
            {t("Switch")}
          </Button>
          <Button size="xs" variant="ghost" disabled={appBusy} onClick={onStop ?? onPower}>
            {t("Disconnect")}
          </Button>
        </span>
      ) : null;
      const problemNote = qdProblem ? (
        <span className="inline-flex flex-wrap items-center gap-2">
          <span className="truncate text-(--rk-danger)">{qdProblem}</span>
          <Button size="xs" variant="soft" loading={qdChecking} onClick={() => void onReloadQd()}>
            {t("Try again")}
          </Button>
        </span>
      ) : null;
      const standingNote =
        qdStanding?.kind === "rejected" ? (
          <span className="inline-flex flex-wrap items-center gap-2">
            <span className="truncate text-(--rk-danger)">
              {qdStanding.reason || t("Provider rejected subscription")}
            </span>
            <Button
              size="xs"
              variant="soft"
              onClick={() => {
                void qd.refresh().then(
                  () => void onReloadQd(),
                  (e) => onMessage(failure(e)),
                );
              }}
            >
              {t("Refresh")}
            </Button>
          </span>
        ) : qdStanding?.kind === "uncertain" ? (
          <span className="inline-flex flex-wrap items-center gap-2">
            <span className="truncate text-(--rk-warning)">
              {qdStanding.reason || t("Subscription status could not be confirmed")}
            </span>
            <Button
              size="xs"
              variant="soft"
              onClick={() => {
                void qd.refresh().then(
                  () => void onReloadQd(),
                  (e) => onMessage(failure(e)),
                );
              }}
            >
              {t("Check again")}
            </Button>
          </span>
        ) : qdStanding?.kind === "tunnelFailed" ? (
          <span className="text-(--rk-warning)">{t("Tunnel error")}</span>
        ) : qdStanding?.kind === "checking" ? (
          <span className="text-(--rk-fg-muted)">{t("Verifying subscription…")}</span>
        ) : qdStanding?.kind === "unreachable" ? (
          <span className="inline-flex flex-wrap items-center gap-2">
            <span className="text-(--rk-warning)">
              {qdStanding.reason || t("Entry nodes unreachable")}
            </span>
            <Button
              size="xs"
              variant="soft"
              onClick={() => {
                void qd.refresh().then(
                  () => void onReloadQd(),
                  (e) => onMessage(failure(e)),
                );
              }}
            >
              {t("Check again")}
            </Button>
          </span>
        ) : null;
      const nodesErrorNote = qdNodesError ? (
        <span className="inline-flex flex-wrap items-center gap-2">
          <span className="truncate text-(--rk-warning)">
            {t("Failed to load qd nodes")}: {qdNodesError}
          </span>
          <Button
            size="xs"
            variant="soft"
            loading={qdNodesLoading}
            onClick={() => reloadQdNodes(true)}
          >
            {t("Try again")}
          </Button>
        </span>
      ) : null;
      const summary = qdFace ? (
        <span className="inline-flex min-w-0 items-center gap-1.5">
          <Zap className="size-3.5 shrink-0 text-(--rk-primary)" />
          <span className="shrink-0 font-medium text-(--rk-fg-secondary)">{qdTitle}</span>
          <span className="text-(--rk-fg-muted)">→</span>
          <Badge size="sm" variant="soft" className="shrink-0">
            {qdFace.role || "ingress"}
          </Badge>
          <span className="truncate font-medium text-(--rk-fg-primary)">
            {hide(qdFace.name, hidden)}
          </span>
          {qdState?.allowExit && qdEgress && (
            <>
              <span className="text-(--rk-fg-muted)">→</span>
              <Badge size="sm" variant="soft" tone="accent" className="shrink-0">
                egress
              </Badge>
            </>
          )}
          {qdFace.latencyMs !== undefined && <NodeDelay node={qd.asNode(qdFace)} />}
        </span>
      ) : (
        <span className="inline-flex min-w-0 items-center gap-1.5">
          <Zap className="size-3.5 shrink-0 text-(--rk-primary)" />
          <span className="truncate font-medium text-(--rk-fg-primary)">{qdTitle}</span>
          {qdState && !qdState.imported && (
            <span className="text-(--rk-fg-muted)">· {t("No sources")}</span>
          )}
        </span>
      );
      if (
        otherNote ||
        problemNote ||
        standingNote ||
        nodesErrorNote ||
        rightsNote ||
        killSwitchAction
      ) {
        return (
          <span className="inline-flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1">
            {(qdState !== null || !needsRights) && summary}
            {otherNote}
            {problemNote}
            {standingNote}
            {nodesErrorNote}
            {rightsNote}
            {killSwitchAction}
          </span>
        );
      }
      return summary;
    }
    if (otherEngine) {
      return (
        <span className="inline-flex flex-wrap items-center gap-2">
          <span>
            {t("Disconnect {engine} before switching to {next}.", {
              engine: otherEngine,
              next: status.coreInUse,
            })}
          </span>
          <Button size="xs" variant="soft" disabled={appBusy} onClick={onPower}>
            {t("Switch")}
          </Button>
          <Button size="xs" variant="ghost" disabled={appBusy} onClick={onStop ?? onPower}>
            {t("Disconnect")}
          </Button>
        </span>
      );
    }
    const baseDescription = !status.corePresent ? (
      <span>{t("core missing — download it in Settings")}</span>
    ) : isLiveRoute ? (
      (() => {
        const hasChain = path.length > 1;
        return (
          <span className="inline-flex min-w-0 items-center gap-1.5">
            {hasChain && (
              <>
                <span className="shrink-0 font-medium text-(--rk-fg-secondary)">
                  {groupName(path[0])}
                </span>
                <span className="text-(--rk-fg-muted)">→</span>
              </>
            )}
            {exitNode && <Flag country={exitNode.country} />}
            <span className="truncate font-medium text-(--rk-fg-primary)">
              {exitNode ? plainName(exitNode.name) : groupName(path[0])}
              {more > 0 ? ` +${more}` : ""}
            </span>
            {exitNode?.kind && (
              <span className="shrink-0 text-(--rk-fg-muted)">· {exitNode.kind}</span>
            )}
            {exitNode && exitNode.delay !== null && (
              <Badge
                variant="plain"
                size="sm"
                tone={delayTone(exitNode)}
                className="um-num shrink-0"
              >
                {api.delayLabel(exitNode)}
              </Badge>
            )}
          </span>
        );
      })()
    ) : (
      <span className="truncate">
        {direction === "direct"
          ? t("Direct, without proxy")
          : direction === "auto"
            ? `AUTO · ${t(WAITING.auto)}`
            : t(WAITING.manual)}
      </span>
    );
    if (killSwitchAction) {
      return (
        <span className="inline-flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1">
          {baseDescription}
          {killSwitchAction}
        </span>
      );
    }
    return baseDescription;
  })();

  if (groupEditor) {
    return (
      <div className="flex min-h-0 flex-1 flex-col">
        <div className="flex items-center gap-2 border-b border-(--rk-hairline-subtle) px-4 py-2">
          <Button
            variant="ghost"
            size="sm"
            leadingIcon={<ArrowLeft />}
            onClick={onCloseGroupEditor}
          >
            {t("Groups")}
          </Button>
        </div>
        {groupEditorContent}
      </div>
    );
  }

  const editAuto = () => setAutoDraft(exclude);

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <HeroBand
        bordered
        leading={
          <PowerButton
            variant="tile"
            state={powerState}
            disabled={powerDisabled}
            onClick={onPower}
            aria-label={canStopThis ? t("Disconnect") : t("Connect")}
            labels={{
              off: t("Connect"),
              on: t("Disconnect"),
              pending: stopping
                ? t("Disconnecting…")
                : qdMode && qdCheckingState
                  ? t("Disconnect")
                  : t("Connecting…"),
              error: canStopThis ? t("Disconnect") : t("Connect"),
            }}
          />
        }
        title={heroTitle}
        titleMeta={
          isThisRunning ? (
            <Uptime started={status.started} fallback={t("just now")} />
          ) : qdMode ? (
            "QD"
          ) : undefined
        }
        description={heroDescription}
        end={
          qdMode ? (
            <div className="flex flex-wrap items-center justify-end gap-1.5">
              {qdState?.allowExit && (
                <SegmentedControl
                  size="xs"
                  variant="soft"
                  aria-label={t("Exit")}
                  options={[
                    { value: "entry" as const, label: "Ingress" },
                    { value: "egress" as const, label: "+Egress" },
                  ]}
                  value={qdEgress ? "egress" : "entry"}
                  disabled={!qdState || qdBusy}
                  onValueChange={(value) => void flipQd({ egress: value === "egress" })}
                />
              )}
              <SegmentedControl
                size="xs"
                variant="soft"
                aria-label={t("Ads")}
                options={[
                  { value: "allow" as const, label: t("Don't block") },
                  { value: "block" as const, label: "AdBlock" },
                ]}
                value={qdAdblock ? "block" : "allow"}
                disabled={!qdState || qdBusy}
                onValueChange={(value) => void flipQd({ adblock: value === "block" })}
              />
            </div>
          ) : (
            <SegmentedControl
              size="xs"
              variant="soft"
              aria-label={t("Capture")}
              options={MODES.filter(available).map((item) => ({
                value: item.value,
                label: item.label,
                hint: t(item.hint),
              }))}
              value={mode}
              disabled={appBusy}
              onValueChange={onMode}
            />
          )
        }
        endMeta={
          qdMode ? (
            qdConnected ? (
              <span className="inline-flex items-center gap-1.5">
                {qdSpark.length > 1 && (
                  <Sparkline
                    data={qdSpark}
                    width={44}
                    height={14}
                    tone="accent"
                    fill={false}
                    min={0}
                  />
                )}
                <Text size="xs" mono tone="muted" className="um-num">
                  ↓ {perSecond(qdCurrent.down)}
                </Text>
              </span>
            ) : undefined
          ) : runningMode !== null && runningMode !== mode ? (
            <Badge size="sm" variant="plain" tone="warning">
              {t("restart pending")}
            </Badge>
          ) : (
            <span className="inline-flex flex-wrap items-center justify-end gap-2.5">
              {address && (
                <CopyButton
                  inline
                  size="xs"
                  value={address}
                  aria-label={t("Copy proxy address")}
                  copiedLabel={t("Copied")}
                  errorLabel={t("Copy failed")}
                  copyingLabel={t("Copying…")}
                >
                  {address}
                </CopyButton>
              )}
              {status.running && (
                <span className="inline-flex items-center gap-1.5">
                  {sparkData.length > 1 && (
                    <Sparkline
                      data={sparkData}
                      width={44}
                      height={14}
                      tone="accent"
                      fill={false}
                      min={0}
                    />
                  )}
                  <Text size="xs" mono tone="muted" className="um-num">
                    ↓ {perSecond(live.current.down)}
                  </Text>
                </span>
              )}
            </span>
          )
        }
      />

      <div className="px-5 pb-1 pt-2">
        <Tabs
          value={subtab}
          onValueChange={(next) => {
            setAutoDraft(null);
            setSubtab(next as SubTab);
          }}
          variant="line"
        >
          <TabList
            bordered={false}
            end={
              <div className="flex items-center gap-1">
                {subtab === "nodes" && !autoDraft && (
                  <SlashFilter
                    variant="subtle"
                    expandOnFocus
                    hotkey="/"
                    aria-label={t("Search nodes")}
                    placeholder={t("Search...")}
                    value={query}
                    onValueChange={filter}
                    clearLabel={t("Clear")}
                  />
                )}
                <IconButton
                  size="sm"
                  variant="ghost"
                  active={hidden}
                  onClick={onHidden}
                  aria-label={
                    hidden
                      ? t("Show addresses and subscription names")
                      : t("Hide addresses and subscription names")
                  }
                  title={
                    hidden
                      ? t("Show addresses and subscription names")
                      : t("Hide addresses and subscription names")
                  }
                >
                  {hidden ? <EyeOff /> : <Eye />}
                </IconButton>
                {subtab === "sources" && (
                  <IconButton
                    size="sm"
                    variant="ghost"
                    loading={refreshing}
                    disabled={measuring}
                    onClick={refresh}
                    aria-label={t("Refresh subscriptions and measure latency again")}
                    title={t("Refresh subscriptions and measure latency again")}
                  >
                    <RefreshCw />
                  </IconButton>
                )}
                <IconButton
                  size="sm"
                  variant="ghost"
                  loading={measuring}
                  disabled={refreshing || nodes.length === 0}
                  onClick={() => measure(true)}
                  aria-label={t("Check latency: {method}. Change the method in Settings", {
                    method: api.PING_LABEL[ping],
                  })}
                  title={t("Check latency: {method}. Change the method in Settings", {
                    method: api.PING_LABEL[ping],
                  })}
                >
                  <Gauge />
                </IconButton>
              </div>
            }
          >
            <Tab value="nodes" badge={nodes.length}>
              {t("Nodes")}
            </Tab>
            <Tab value="groups" badge={groupsCount}>
              {t("Groups")}
            </Tab>
            <Tab value="sources" badge={sourcesCount}>
              {t("Sources")}
            </Tab>
          </TabList>
        </Tabs>
      </div>

      <div className="um-scroll flex min-h-0 flex-1 flex-col overflow-y-auto pt-1">
        <MotionLayer
          key={autoDraft ? "auto-editor" : subtab}
          className="flex min-h-0 flex-1 flex-col"
          animate
        >
          {autoDraft ? (
            <div className="px-5 pb-4">
              <AutoEditor
                nodes={nodes}
                sources={sources}
                peers={user}
                built={built}
                hidden={hidden}
                draft={autoDraft}
                update={setAutoDraft}
                save={exclusions}
              />
            </div>
          ) : subtab === "sources" ? (
            <SourceList
              sources={sources}
              nodes={nodes}
              hidden={hidden}
              schedule={schedule}
              drafts={drafts}
              onDraft={onDraft}
              onDisk={onDisk}
              onChanged={async () => {
                await onSourcesChanged();
                poll();
              }}
              onAdd={onAdd}
              onMessage={onMessage}
              qdPresent={status.qdPresent}
              qdStatus={qdStatus}
              qdError={qdError}
              qdChecking={qdChecking}
              qdLabel={status.qdLabel}
              onQdChanged={() => {
                void onReloadQd();
              }}
              onQdResolvePending={onResolvePending}
            />
          ) : subtab === "groups" ? (
            <GroupsView
              onAuto={editAuto}
              nodes={nodes}
              sources={sources}
              built={built}
              user={user}
              hidden={hidden}
              rates={live.rates}
              selected={selected}
              icons={icons}
              onIcons={onIcons}
              onChoose={pick}
              onEdit={setEditing}
              onEditGroup={onEditGroup}
              onCreate={onCreateGroup}
              onStatus={onStatus}
              onChanged={() => {
                readGroups();
                poll();
              }}
              onMessage={onMessage}
              qdPresent={status.qdPresent}
              qdSelected={qdMode}
              qdConnected={qdConnected}
              qdLabel={status.qdLabel}
              qdState={qdState}
              qdNodes={qdNodes}
              onSelectQd={onSelectQd}
            />
          ) : (
            <>
              <NodesView
                nodes={nodes}
                sources={sources}
                built={built}
                user={user}
                icons={icons}
                query={query}
                onQueryChange={filter}
                hidden={hidden}
                rates={live.rates}
                selected={selected}
                qdPresent={status.qdPresent}
                qdSelected={qdMode}
                qdLabel={status.qdLabel}
                qdNodesCount={qdState?.nodes.total ?? qdNodes.length}
                onSelectQd={onSelectQd}
                onChoose={pick}
                onEdit={setEditing}
                onRename={setRenaming}
              />
              {nodes.length === 0 && !status.qdPresent && (
                <div className="px-5 py-8">
                  <EmptyState
                    icon={<Server />}
                    title={t("No nodes")}
                    action={
                      <AddMenu
                        onPick={onAdd}
                        trigger={<Button variant="primary">{t("Add source")}</Button>}
                      />
                    }
                    description={t("Add a subscription or a link.")}
                  />
                </div>
              )}
            </>
          )}
        </MotionLayer>
      </div>

      {editing !== null &&
        (() => {
          const item = nodes.find((entry) => entry.name === editing);
          return item === undefined ? null : (
            <NodeEditor node={item} onClose={() => setEditing(null)} onChanged={poll} />
          );
        })()}
      {renaming !== null && (
        <SourceDialog
          source={renaming}
          hidden={hidden}
          onClose={() => setRenaming(null)}
          onSaved={onSourcesChanged}
        />
      )}
    </div>
  );
}
