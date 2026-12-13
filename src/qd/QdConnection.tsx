import { Server, ShieldAlert } from "lucide-react";
import { useCallback, useMemo, useState } from "react";
import {
  Button,
  Callout,
  EmptyState,
  HeroBand,
  List,
  ListRow,
  PowerButton,
  type PowerState,
  SegmentedControl,
  SettingsGroup,
  Sparkline,
  Text,
} from "rootik";
import { formatBytes, formatUptime } from "../api";
import NodeDelay from "../connection/NodeDelay";
import { smooth } from "../connection/rate";
import { useCached } from "../hooks/useCached";
import { useNow } from "../hooks/useNow";
import { unchanged, usePoll } from "../hooks/usePoll";
import { type Speed as Rate, ZERO } from "../hooks/useTraffic";
import { t } from "../i18n";
import { failure, type Message, notice } from "../shell/Banner";
import Flag from "../shell/Flag";
import { hide } from "../shell/secret";
import Uptime from "../shell/Uptime";
import type { AddKind } from "../sources/AddMenu";
import * as qd from "./api";
import QdSubscription from "./QdSubscription";
import { qdHealth } from "./useQd";

type Wish = { egress?: boolean; adblock?: boolean };

type Props = {
  os?: "windows" | "linux" | "macos";
  status: qd.Status | null;
  error?: string | null;
  lastReplyAt?: number | null;
  checking?: boolean;
  coreActive?: boolean;
  started: number | null;
  other: string | null;
  powering: boolean;
  onPower: () => void;
  onStop?: () => void;
  onChanged: () => Promise<void> | void;
  onElevate: () => void;
  onAdd: (kind: AddKind) => void;
  hidden: boolean;
  onHidden: () => void;
  onMessage: (message: Message) => void;
};

const perSecond = (value: number) => t("{rate}/s", { rate: formatBytes(value) });

export default function QdConnection({
  os,
  status,
  error = null,
  lastReplyAt = null,
  checking = false,
  coreActive = false,
  started,
  other,
  powering,
  onPower,
  onStop,
  onChanged,
  onElevate,
  onAdd,
  hidden,
  onHidden,
  onMessage,
}: Props) {
  const isLinux = os === "linux";
  const [nodes, setNodes] = useCached<qd.Node[]>("qd.nodes", []);
  const [history, setHistory] = useCached<Rate[]>("qd.history", []);
  const [wish, setWish] = useState<Wish>({});
  const health = qdHealth(coreActive, { status, error, lastReplyAt });
  const state = error ? null : (status?.state ?? null);
  const connected = health.kind === "connected";
  const checkingState = health.kind === "checking";
  const canStop = coreActive || connected;
  const now = useNow(1000, checkingState && health.lastReplyAt !== null);

  const reloadNodes = useCallback(() => {
    qd.nodes().then(unchanged(setNodes), () => {});
  }, []);
  usePoll(reloadNodes, Boolean(state));
  usePoll(() => {
    qd.history(1).then(
      (got) => setHistory(got.points.map((point) => ({ down: point.down, up: point.up }))),
      () => {},
    );
  }, connected);

  const flip = useCallback(
    async (patch: Wish) => {
      setWish((was) => ({ ...was, ...patch }));
      try {
        await qd.toggle(patch);
        await onChanged();
      } catch (e) {
        onMessage(failure(e));
      } finally {
        setWish((was) => {
          const rest = { ...was };
          for (const key of Object.keys(patch) as (keyof Wish)[]) delete rest[key];
          return rest;
        });
      }
    },
    [onChanged, onMessage],
  );

  const egress = wish.egress ?? state?.egress ?? false;
  const adblock = wish.adblock ?? state?.adblock ?? false;
  const shown = useMemo(() => nodes.map(qd.asNode), [nodes]);
  const pick = useCallback(
    () => onMessage(notice(t("qd picks the entry node itself."))),
    [onMessage],
  );

  const node = connected ? (state?.node ?? null) : null;
  const total = state?.nodes.total ?? 0;
  const face = node ?? (total === 1 ? (nodes[0] ?? null) : null);
  const current = history.at(-1) ?? ZERO;
  const sparkData = useMemo(
    () => (connected && history.length > 1 ? smooth(history.map((p) => p.down)) : []),
    [connected, history],
  );
  const powerState: PowerState = powering
    ? "pending"
    : checkingState
      ? health.problem
        ? "error"
        : "pending"
      : connected
        ? "on"
        : state?.failed || (health.kind === "disconnected" && health.problem)
          ? "error"
          : "off";
  const problem = health.kind === "connected" ? null : health.problem;
  const lastReplyAge =
    checkingState && health.lastReplyAt !== null
      ? formatUptime(Math.floor(health.lastReplyAt / 1000), now)
      : null;

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <HeroBand
        bordered
        leading={
          <PowerButton
            variant="tile"
            state={powerState}
            disabled={(!canStop && Boolean(status && !status.elevated)) || Boolean(other)}
            onClick={onPower}
            aria-label={canStop ? t("Disconnect") : t("Connect")}
          />
        }
        title={
          powering
            ? t("Connecting…")
            : checkingState
              ? t("Checking connection")
              : connected
                ? t("Connected")
                : t("Disconnected")
        }
        titleMeta={connected ? <Uptime started={started} fallback={t("just now")} /> : "qd"}
        description={
          <span className="inline-flex min-w-0 items-center gap-1.5">
            <Server className="size-3.5 shrink-0 text-(--rk-fg-muted)" />
            <span className="truncate font-medium text-(--rk-fg-primary)">
              {face ? hide(face.name, hidden) : t("No exit selected")}
            </span>
            {face && face.latencyMs !== undefined && <NodeDelay node={qd.asNode(face)} />}
          </span>
        }
        end={
          <div className="flex flex-wrap items-center gap-2">
            {state?.allowExit && (
              <SegmentedControl
                size="xs"
                variant="soft"
                aria-label={t("Exit")}
                options={[
                  { value: "entry" as const, label: t("Entry node") },
                  { value: "egress" as const, label: t("Exit node") },
                ]}
                value={egress ? "egress" : "entry"}
                onValueChange={(value) => flip({ egress: value === "egress" })}
              />
            )}
            <SegmentedControl
              size="xs"
              variant="soft"
              aria-label={t("Ads")}
              options={[
                { value: "allow" as const, label: t("Don't block") },
                { value: "block" as const, label: t("Block") },
              ]}
              value={adblock ? "block" : "allow"}
              disabled={!state}
              onValueChange={(value) => flip({ adblock: value === "block" })}
            />
          </div>
        }
        endMeta={
          connected ? (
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
                ↓ {perSecond(current.down)}
              </Text>
            </span>
          ) : undefined
        }
      />

      <div className="um-scroll flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-5 py-4">
        {(checkingState || problem) && (
          <Callout
            tone={problem ? "danger" : "warning"}
            title={problem ?? t("Checking connection")}
          >
            <div className="flex flex-wrap items-center gap-2">
              {checkingState && (
                <span>
                  {lastReplyAge
                    ? t("Last reply {age} ago", { age: lastReplyAge })
                    : t("No reply yet")}
                </span>
              )}
              <Button size="xs" variant="soft" loading={checking} onClick={() => void onChanged()}>
                {t("Try again")}
              </Button>
              {canStop && (
                <Button size="xs" variant="ghost" onClick={onStop ?? onPower}>
                  {t("Disconnect")}
                </Button>
              )}
            </div>
          </Callout>
        )}
        {other && (
          <Callout tone="info" title={t("{engine} is running now", { engine: other })}>
            {t("Disconnect {engine} before switching to {next}.", { engine: other, next: "qd" })}
          </Callout>
        )}
        {status && !status.elevated && state === null ? (
          <EmptyState
            icon={<ShieldAlert />}
            title={
              isLinux
                ? t("Connecting qd requires polkit (pkexec) for this session.")
                : t("qd needs administrator rights")
            }
            action={
              isLinux ? undefined : (
                <Button onClick={onElevate}>{t("Restart as administrator")}</Button>
              )
            }
            description={
              isLinux
                ? undefined
                : t("It captures traffic with WinDivert, which only works with admin rights.")
            }
          />
        ) : (
          <>
            {status && !status.elevated && (
              <Callout
                tone="warning"
                title={
                  isLinux
                    ? t("Connecting qd requires polkit (pkexec) for this session.")
                    : t("qd needs administrator rights")
                }
              >
                {!isLinux && (
                  <Button size="xs" variant="soft" onClick={onElevate}>
                    {t("Restart as administrator")}
                  </Button>
                )}
              </Callout>
            )}
            <QdSubscription
              state={state}
              hidden={hidden}
              onHidden={onHidden}
              onChanged={onChanged}
              onAdd={onAdd}
              onMessage={onMessage}
            />
            {shown.length > 0 && (
              <SettingsGroup title={t("Entry nodes")}>
                <List variant="inset">
                  {shown.map((item) => {
                    const active = nodes.some(
                      (n) => n.name === item.name && n.selected && connected,
                    );
                    const nodeName = hide(item.name, hidden) ?? item.name;
                    return (
                      <ListRow
                        key={item.name}
                        active={active}
                        onSelect={pick}
                        selectLabel={nodeName}
                        leading={<Flag country={item.country} />}
                        title={nodeName}
                        subtitle={item.kind}
                        meta={<NodeDelay node={item} />}
                      />
                    );
                  })}
                </List>
              </SettingsGroup>
            )}
          </>
        )}
      </div>
    </div>
  );
}
