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
import { formatBytes } from "../api";
import NodeDelay from "../connection/NodeDelay";
import { smooth } from "../connection/rate";
import { useCached } from "../hooks/useCached";
import { unchanged, usePoll } from "../hooks/usePoll";
import { type Speed as Rate, ZERO } from "../hooks/useTraffic";
import { t } from "../i18n";
import { failure, type Message, notice } from "../shell/Banner";
import Flag from "../shell/Flag";
import Uptime from "../shell/Uptime";
import type { AddKind } from "../sources/AddMenu";
import * as qd from "./api";
import QdSubscription from "./QdSubscription";

type Wish = { egress?: boolean; adblock?: boolean };

type Props = {
  status: qd.Status | null;
  started: number | null;
  other: string | null;
  powering: boolean;
  onPower: () => void;
  onChanged: () => Promise<void> | void;
  onElevate: () => void;
  onAdd: (kind: AddKind) => void;
  hidden: boolean;
  onHidden: () => void;
  onMessage: (message: Message) => void;
};

const perSecond = (value: number) => t("{rate}/s", { rate: formatBytes(value) });

export default function QdConnection({
  status,
  started,
  other,
  powering,
  onPower,
  onChanged,
  onElevate,
  onAdd,
  hidden,
  onHidden,
  onMessage,
}: Props) {
  const [nodes, setNodes] = useCached<qd.Node[]>("qd.nodes", []);
  const [history, setHistory] = useCached<Rate[]>("qd.history", []);
  const [wish, setWish] = useState<Wish>({});
  const state = status?.state ?? null;
  const connected = state?.connected ?? false;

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
    : connected
      ? "on"
      : state?.failed
        ? "error"
        : "off";

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <HeroBand
        bordered
        leading={
          <PowerButton
            variant="tile"
            state={powerState}
            disabled={Boolean(status && !status.elevated)}
            onClick={onPower}
            aria-label={connected ? t("Disconnect") : t("Connect")}
          />
        }
        title={powering ? t("Connecting…") : connected ? t("Connected") : t("Disconnected")}
        titleMeta={connected ? <Uptime started={started} fallback={t("just now")} /> : "qd"}
        description={
          <span className="inline-flex min-w-0 items-center gap-1.5">
            <Server className="size-3.5 shrink-0 text-(--rk-fg-muted)" />
            <span className="truncate font-medium text-(--rk-fg-primary)">
              {face ? face.name : t("No exit selected")}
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
                { value: "allow" as const, label: t("Allow") },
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
        {status?.problem && <Callout tone="danger" title={status.problem} />}
        {other && (
          <Callout tone="info" title={t("{engine} is running now", { engine: other })}>
            {t("Turning qd on stops {engine} first.", { engine: other })}
          </Callout>
        )}
        {status && !status.elevated ? (
          <EmptyState
            icon={<ShieldAlert />}
            title={t("qd needs administrator rights")}
            action={<Button onClick={onElevate}>{t("Restart as administrator")}</Button>}
            description={t(
              "It captures traffic with WinDivert, which only works with admin rights.",
            )}
          />
        ) : (
          <>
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
                    return (
                      <ListRow
                        key={item.name}
                        active={active}
                        onSelect={pick}
                        selectLabel={item.name}
                        leading={<Flag country={item.country} />}
                        title={item.name}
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
