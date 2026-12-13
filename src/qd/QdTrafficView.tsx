import { Server } from "lucide-react";
import { useMemo } from "react";
import { AreaChart, Badge, EmptyState, SettingsGroup, StatStrip, Surface, Text } from "rootik";
import { formatBytes } from "../api";
import NodeDelay from "../connection/NodeDelay";
import { smooth } from "../connection/rate";
import { useCached } from "../hooks/useCached";
import { unchanged, usePoll } from "../hooks/usePoll";
import { type Speed, ZERO } from "../hooks/useTraffic";
import { t } from "../i18n";
import { hide } from "../shell/secret";
import * as qd from "./api";

type Props = {
  status: qd.Status | null;
  running: boolean;
  hidden?: boolean;
};

const perSecond = (value: number) => t("{rate}/s", { rate: formatBytes(value) });

/// «Монитор → Трафик» в режиме QuickDive (qd): скорость в реальном времени,
/// суммарный трафик подписки и активный путь ingress / +egress.
export default function QdTrafficView({ status, running, hidden = false }: Props) {
  const [history, setHistory] = useCached<Speed[]>("qd.history", []);
  const [about, setAbout] = useCached<qd.About | null>("qd.about", null);
  const state = status?.state ?? null;

  usePoll(() => {
    qd.history(1).then(
      (got) => setHistory(got.points.map((point) => ({ down: point.down, up: point.up }))),
      () => {},
    );
  }, running);

  usePoll(() => {
    qd.about().then(unchanged(setAbout), () => {});
  }, Boolean(state?.imported));

  const current = running ? (history.at(-1) ?? ZERO) : ZERO;
  const downSeries = useMemo(
    () => (running && history.length > 1 ? smooth(history.map((point) => point.down)) : []),
    [running, history],
  );
  const upSeries = useMemo(
    () => (running && history.length > 1 ? smooth(history.map((point) => point.up)) : []),
    [running, history],
  );

  if (!state) {
    return (
      <div className="px-5 py-6">
        <EmptyState
          title={t("qd is not running")}
          description={t("Connect QuickDive to see live traffic and active path.")}
        />
      </div>
    );
  }

  const stats = [
    {
      id: "down",
      label: t("Download"),
      value: running ? perSecond(current.down) : "—",
      tone: "accent" as const,
    },
    {
      id: "up",
      label: t("Upload"),
      value: running ? perSecond(current.up) : "—",
      tone: "success" as const,
    },
    {
      id: "total",
      label: t("Total"),
      value: about ? `↓ ${formatBytes(about.down)} · ↑ ${formatBytes(about.up)}` : "—",
      tone: "primary" as const,
    },
  ];

  return (
    <div className="flex flex-col gap-6 px-5 pb-8 pt-2">
      <Surface material="raised" radius="lg" padding="md" className="flex flex-col gap-3">
        <StatStrip items={stats} layout="stacked" />
        {downSeries.length > 1 ? (
          <AreaChart
            curve="linear"
            label={t("Speed over the last minute")}
            height={110}
            showLegend={false}
            showGrid={false}
            formatValue={perSecond}
            min={0}
            series={[
              { id: "down", label: t("Download"), data: downSeries, tone: "accent" },
              { id: "up", label: t("Upload"), data: upSeries, tone: "success" },
            ]}
          />
        ) : (
          <Text tone="muted" size="xs" className="py-3 text-center">
            {running ? t("Gathering speed data…") : t("The chart shows up once you connect.")}
          </Text>
        )}
      </Surface>

      <SettingsGroup title={t("Active path")}>
        <Surface padding="sm" material="surface" border radius="lg">
          <div className="flex flex-wrap items-center justify-between gap-2 px-2 py-1">
            <div className="flex min-w-0 items-center gap-2">
              <Server className="size-4 shrink-0 text-(--rk-fg-muted)" />
              <Badge size="sm" variant="soft">
                {state.node?.role || "ingress"}
              </Badge>
              <Text size="sm" className="truncate font-medium">
                {state.node ? hide(state.node.name, hidden) : t("No exit selected")}
              </Text>
              {state.allowExit && state.egress && (
                <>
                  <Text size="xs" tone="muted">
                    →
                  </Text>
                  <Badge size="sm" variant="soft" tone="accent">
                    egress
                  </Badge>
                </>
              )}
            </div>
            <div className="flex items-center gap-2">
              {state.road && (
                <Badge size="sm" variant="plain">
                  {state.road}
                </Badge>
              )}
              {state.node && state.node.latencyMs !== undefined && (
                <NodeDelay node={qd.asNode(state.node)} />
              )}
            </div>
          </div>
        </Surface>
      </SettingsGroup>
    </div>
  );
}
