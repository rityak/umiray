import { AppWindow, ChevronDown, ChevronRight, Ellipsis, Server } from "lucide-react";
import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import {
  AreaChart,
  EmptyState,
  IconButton,
  List,
  ListRow,
  Menu,
  MenuItem,
  SettingsGroup,
  SlashFilter,
  StatStrip,
  StatusDot,
  Surface,
  Text,
} from "rootik";
import * as api from "../api";
import { useCached } from "../hooks/useCached";
import { unchanged, usePoll } from "../hooks/usePoll";
import type { Live } from "../hooks/useTraffic";
import { t } from "../i18n";
import Flag from "../shell/Flag";
import { plainName } from "./groups";
import NodeDelay from "./NodeDelay";
import { smooth } from "./rate";

type Props = {
  live: Live;
  running: boolean;
  hidden: boolean;
  onRule: (name: string, target: string) => void;
};

const perSecond = (value: number) => t("{rate}/s", { rate: api.formatBytes(value) });

const MAX_MONITOR_ICONS = 256;
const MONITOR_ICON_CACHE = new Map<string, string | null>();

function MonitorProcessIcon({ name, path }: { name: string; path?: string | null }) {
  const key = `${name.toLowerCase()}|${(path ?? "").toLowerCase()}`;
  const cached = MONITOR_ICON_CACHE.get(key);
  const [uri, setUri] = useState<string | null | undefined>(cached);

  useEffect(() => {
    if (!name) {
      setUri(null);
      return;
    }
    if (MONITOR_ICON_CACHE.has(key)) {
      setUri(MONITOR_ICON_CACHE.get(key));
      return;
    }
    let alive = true;
    api.rulesProcessIconFor(name, path).then(
      (result) => {
        if (MONITOR_ICON_CACHE.size >= MAX_MONITOR_ICONS) {
          const oldest = MONITOR_ICON_CACHE.keys().next().value;
          if (oldest !== undefined) MONITOR_ICON_CACHE.delete(oldest);
        }
        MONITOR_ICON_CACHE.set(key, result);
        if (alive) setUri(result);
      },
      () => {
        if (alive) setUri(null);
      },
    );
    return () => {
      alive = false;
    };
  }, [key, name, path]);

  if (uri) {
    return (
      <img
        src={uri}
        alt=""
        width={22}
        height={22}
        className="h-5.5 w-5.5 shrink-0 rounded-md object-contain"
      />
    );
  }
  return (
    <span className="flex h-5.5 w-5.5 shrink-0 items-center justify-center rounded-md bg-(--rk-bg-recessed) text-(--rk-fg-muted)">
      <AppWindow size={14} aria-hidden="true" />
    </span>
  );
}

function TrafficTotals({ down, up }: { down: number; up: number }) {
  return (
    <Text
      size="xs"
      mono
      tone="muted"
      className="um-num inline-grid grid-cols-[10ch_10ch] gap-3 text-right whitespace-nowrap"
    >
      <span className="flex justify-between">
        <span>↓</span>
        {api.formatBytes(down)}
      </span>
      <span className="flex justify-between">
        <span>↑</span>
        {api.formatBytes(up)}
      </span>
    </Text>
  );
}

export default function TrafficView({ live, running, hidden, onRule }: Props) {
  const [query, filter] = useState("");
  const [open, expand] = useState<string | null>(null);
  const [nodes, setNodes] = useCached<api.Node[]>("connection.nodes", []);

  const poll = useCallback(() => {
    api.connectionSnapshot().then(
      (snapshot) => unchanged(setNodes)(snapshot.nodes),
      () => {},
    );
  }, []);
  usePoll(poll);

  const byName = useMemo(() => new Map(nodes.map((n) => [n.name, n])), [nodes]);

  const activeNodes = useMemo(() => {
    const list = live.totals?.nodes ?? [];
    return list
      .map((item) => {
        const meta = byName.get(item.node);
        const rate = live.rates[item.node];
        return {
          name: item.node,
          meta,
          up: item.up,
          down: item.down,
          connections: item.connections,
          downRate: rate?.down ?? 0,
          upRate: rate?.up ?? 0,
        };
      })
      .filter((row) => row.connections > 0 || row.downRate > 0 || row.upRate > 0)
      .sort(
        (a, b) =>
          b.downRate + b.upRate - (a.downRate + a.upRate) ||
          b.connections - a.connections ||
          b.down + b.up - (a.down + a.up),
      );
  }, [live.totals, live.rates, byName]);

  const term = query.trim().toLowerCase();
  const items =
    live.totals?.processes?.filter(
      (p) =>
        p.name.toLowerCase().includes(term) ||
        (!hidden && (p.path ?? "").toLowerCase().includes(term)) ||
        (!hidden && p.hosts.some((host) => host.toLowerCase().includes(term))),
    ) ?? [];

  const stats = [
    {
      id: "down",
      label: t("Download"),
      value: running ? perSecond(live.current.down) : "—",
      tone: "accent" as const,
    },
    {
      id: "up",
      label: t("Upload"),
      value: running ? perSecond(live.current.up) : "—",
      tone: "success" as const,
    },
    {
      id: "session",
      label: t("Session"),
      value: running && live.totals ? api.formatBytes(live.totals.down + live.totals.up) : "—",
      tone: "primary" as const,
    },
    {
      id: "connections",
      label: t("Connections"),
      value: running && live.totals ? String(live.totals.connections) : "—",
      tone: "secondary" as const,
    },
  ];

  return (
    <div className="flex flex-col gap-6 px-5 pb-8 pt-2">
      <Surface material="raised" radius="lg" padding="md" className="flex flex-col gap-3">
        <StatStrip items={stats} layout="stacked" />
        {running && live.history.length > 1 ? (
          // TODO(rootik #97): smooth() already filters the data. A second easing flattens every sample.
          <AreaChart
            curve="linear"
            label={t("Speed over the last 90 seconds")}
            height={110}
            showLegend={false}
            showGrid={false}
            formatValue={perSecond}
            min={0}
            series={[
              {
                id: "download",
                label: t("Download"),
                data: smooth(live.history.map((point) => point.down)),
                tone: "accent",
              },
              {
                id: "upload",
                label: t("Upload"),
                data: smooth(live.history.map((point) => point.up)),
                tone: "success",
              },
            ]}
          />
        ) : (
          <Text tone="muted" size="xs" className="py-3 text-center">
            {running ? t("Gathering speed data…") : t("The chart shows up once you connect.")}
          </Text>
        )}
      </Surface>

      {activeNodes.length > 0 && (
        <SettingsGroup title={`${t("Active nodes")} (${activeNodes.length})`}>
          <List variant="inset">
            {activeNodes.map((row) => {
              const activeSpeed = row.downRate > 0 || row.upRate > 0;
              return (
                <ListRow
                  key={row.name}
                  leading={
                    row.meta ? (
                      <Flag country={row.meta.country} />
                    ) : (
                      <Server className="size-4 text-(--rk-fg-muted)" />
                    )
                  }
                  title={plainName(row.name)}
                  subtitle={[row.meta?.kind, t("connections {n}", { n: row.connections })]
                    .filter(Boolean)
                    .join(" · ")}
                  description={
                    activeSpeed
                      ? `↓ ${perSecond(row.downRate)} · ↑ ${perSecond(row.upRate)}`
                      : undefined
                  }
                  descriptionMono
                  meta={
                    <span className="flex items-center gap-3">
                      <span className="inline-flex items-center gap-1.5 text-xs text-(--rk-fg-muted) um-num">
                        <StatusDot tone="success" label={t("Traffic")} />
                        {row.connections}
                      </span>
                      <TrafficTotals down={row.down} up={row.up} />
                    </span>
                  }
                  trailing={
                    <span className="flex w-16 justify-end">
                      {row.meta && <NodeDelay node={row.meta} />}
                    </span>
                  }
                />
              );
            })}
          </List>
        </SettingsGroup>
      )}

      <SettingsGroup
        title={`${t("Processes")} (${items.length})`}
        action={
          <SlashFilter
            variant="subtle"
            expandOnFocus
            aria-label={t("Filter processes")}
            placeholder={t("Filter processes")}
            hotkey="/"
            value={query}
            onValueChange={filter}
            clearLabel={t("Clear")}
          />
        }
      >
        <List variant="inset">
          {items.map((p) => {
            const title = p.name || t("Unknown process");
            const expanded = open === p.name;
            const expandable = !hidden && p.hosts.length > 0;
            return (
              <Fragment key={p.name}>
                <ListRow
                  onSelect={expandable ? () => expand(expanded ? null : p.name) : undefined}
                  selectLabel={expandable ? title : undefined}
                  leading={<MonitorProcessIcon name={p.name} path={p.path} />}
                  title={title}
                  subtitle={t("connections {n}", { n: p.connections })}
                  description={!hidden && p.path ? p.path : undefined}
                  meta={<TrafficTotals down={p.down} up={p.up} />}
                  trailing={
                    <span className="flex w-16 items-center justify-between">
                      {p.name && !/[,\r\n]/.test(p.name) ? (
                        <Menu
                          align="end"
                          trigger={(props) => (
                            <IconButton
                              {...props}
                              size="sm"
                              variant="ghost"
                              aria-label={t("Rules for {name}", { name: title })}
                            >
                              <Ellipsis />
                            </IconButton>
                          )}
                        >
                          <MenuItem onSelect={() => onRule(p.name, "umiray")}>
                            {t("Create rule")}
                          </MenuItem>
                          <MenuItem onSelect={() => onRule(p.name, "REJECT")}>
                            {t("Block rule")}
                          </MenuItem>
                        </Menu>
                      ) : (
                        <span />
                      )}
                      {expandable && (
                        <IconButton
                          data-rk-keep-visible="true"
                          size="sm"
                          variant="ghost"
                          aria-label={title}
                          aria-expanded={expanded}
                          onClick={() => expand(expanded ? null : p.name)}
                        >
                          {expanded ? <ChevronDown /> : <ChevronRight />}
                        </IconButton>
                      )}
                    </span>
                  }
                />
                {expanded &&
                  !hidden &&
                  p.hosts.map((host) => (
                    <ListRow key={host} variant="subrow" title={host} descriptionMono />
                  ))}
              </Fragment>
            );
          })}
        </List>
        {!items.length && <EmptyState title={t("No active processes found")} />}
      </SettingsGroup>
    </div>
  );
}
