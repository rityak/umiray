import { AppWindow, GitBranch, PencilLine, Terminal } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Badge,
  Button,
  Callout,
  EmptyState,
  Input,
  List,
  ListRow,
  Modal,
  SegmentedControl,
} from "rootik";
import { asAppError, type ProcessScopeMode } from "../api";
import { useCached } from "../hooks/useCached";
import { unchanged, usePoll } from "../hooks/usePoll";
import { t, tn } from "../i18n";

export type Process = {
  name: string;
  title?: string;
  path?: string;
  icon?: string;
  iconKey?: string;
  isGui?: boolean;
  instances?: number;
  members?: string[];
  scope?: string;
  cmdline?: string;
  connections?: number;
};

type Props = {
  taken: Set<string>;
  targetKey?: (target: { process: string; path?: string }) => string;
  onPick: (pick: { process: string; processes: string[]; path?: string }) => void;
  onClose: () => void;
  load: (mode?: ProcessScopeMode) => Promise<Process[]>;
  supportsModes?: boolean;
  loadIcon?: (key: string) => Promise<string | null>;
  cacheKey: string;
  title: string;
  searchLabel: string;
};

const MAX_ICON_CACHE = 512;
const ICON_CACHE = new Map<string, string | null>();

const keyOf = (item: {
  name?: string;
  process?: string;
  path?: string;
  cmdline?: string;
  scope?: string;
}) =>
  item.scope === "exact" || item.scope === "tree"
    ? `${item.scope}:${(item.path || item.name || "").toLowerCase()}:${(item.cmdline || "").toLowerCase()}`
    : (item.path || item.name || item.process || "").toLowerCase();

const labelOf = (item: Process) => item.title || item.name;

const membersOf = (item: Process): string[] => {
  const list = item.members?.length ? item.members : [item.name];
  const seen = new Set<string>();
  const unique: string[] = [];
  for (const name of list) {
    const clean = name.trim();
    if (!clean) continue;
    const low = clean.toLowerCase();
    if (seen.has(low)) continue;
    seen.add(low);
    unique.push(clean);
  }
  return unique.length ? unique : [item.name];
};

function ProcessIcon({
  item,
  loadIcon,
  tree,
}: {
  item: Process;
  loadIcon?: (key: string) => Promise<string | null>;
  tree?: boolean;
}) {
  const cached = item.iconKey ? ICON_CACHE.get(item.iconKey) : undefined;
  const [loaded, setLoaded] = useState<string | null | undefined>(cached);

  useEffect(() => {
    const key = item.iconKey;
    if (item.icon || !key || !loadIcon) {
      setLoaded(undefined);
      return;
    }
    if (ICON_CACHE.has(key)) {
      setLoaded(ICON_CACHE.get(key));
      return;
    }
    let alive = true;
    loadIcon(key).then(
      (uri) => {
        if (ICON_CACHE.size >= MAX_ICON_CACHE) {
          const oldest = ICON_CACHE.keys().next().value;
          if (oldest !== undefined) ICON_CACHE.delete(oldest);
        }
        ICON_CACHE.set(key, uri);
        if (alive) setLoaded(uri);
      },
      () => {
        if (alive) setLoaded(null);
      },
    );
    return () => {
      alive = false;
    };
  }, [item.icon, item.iconKey, loadIcon]);

  const src = item.icon ?? (typeof loaded === "string" ? loaded : undefined);
  if (src) {
    return (
      <img
        src={src}
        alt=""
        width={24}
        height={24}
        className="h-6 w-6 shrink-0 rounded-md object-contain"
      />
    );
  }
  return (
    <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-(--rk-bg-recessed) text-(--rk-fg-muted)">
      {tree ? (
        <GitBranch size={15} aria-hidden="true" />
      ) : item.isGui === false ? (
        <Terminal size={15} aria-hidden="true" />
      ) : (
        <AppWindow size={16} aria-hidden="true" />
      )}
    </span>
  );
}

export default function ProcessPicker({
  taken,
  targetKey,
  onPick,
  onClose,
  load,
  supportsModes = false,
  loadIcon,
  cacheKey,
  title,
  searchLabel,
}: Props) {
  const [mode, setMode] = useState<ProcessScopeMode>("app");
  const [legacyScope, setLegacyScope] = useState<"apps" | "all">("apps");
  const [running, setRunning] = useCached<Process[]>(
    supportsModes ? `${cacheKey}.${mode}` : cacheKey,
    [],
  );
  const [loadedOnce, setLoadedOnce] = useState(running.length > 0);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [retrying, setRetrying] = useState(false);
  const [term, setTerm] = useState("");
  const inFlight = useRef(false);
  const requestSeq = useRef(0);

  const poll = useCallback(
    (force = false) => {
      if (inFlight.current && !force) return;
      const mine = ++requestSeq.current;
      inFlight.current = true;
      if (force) setRetrying(true);
      load(supportsModes ? mode : undefined)
        .then(
          (list) => {
            if (mine !== requestSeq.current) return;
            unchanged(setRunning)(list);
            setLoadedOnce(true);
            setLoadError(null);
          },
          (error) => {
            if (mine !== requestSeq.current) return;
            setLoadError(asAppError(error).message);
          },
        )
        .finally(() => {
          if (mine === requestSeq.current) {
            inFlight.current = false;
            setRetrying(false);
          }
        });
    },
    [load, supportsModes, mode],
  );

  usePoll(() => poll(false), true, 5000);

  const hasLegacyScope = useMemo(
    () =>
      !supportsModes &&
      running.some((item) => item.isGui === true) &&
      running.some((item) => item.isGui === false),
    [running, supportsModes],
  );
  const needle = term.trim().toLowerCase();

  const manualTaken = taken.has(targetKey?.({ process: term.trim() }) ?? needle);

  const shown = useMemo(() => {
    const folded = new Map<string, Process & { instances: number }>();
    const appsOnly = supportsModes
      ? mode === "app" && !needle
      : hasLegacyScope && legacyScope === "apps" && !needle;

    for (const item of running) {
      if (appsOnly && item.isGui === false) {
        continue;
      }
      if (needle) {
        const members = item.members ?? [];
        const matched =
          item.name.toLowerCase().includes(needle) ||
          (item.title ?? "").toLowerCase().includes(needle) ||
          (item.path ?? "").toLowerCase().includes(needle) ||
          (item.cmdline ?? "").toLowerCase().includes(needle) ||
          members.some((m) => m.toLowerCase().includes(needle));
        if (!matched) continue;
      }
      const key = targetKey?.({ process: item.name, path: item.path }) ?? keyOf(item);
      const count = item.instances ?? 1;
      const seen = folded.get(key);
      if (seen) {
        seen.instances += count;
        seen.connections =
          seen.connections === undefined && item.connections === undefined
            ? undefined
            : (seen.connections ?? 0) + (item.connections ?? 0);
        seen.icon = seen.icon || item.icon;
        seen.iconKey = seen.iconKey || item.iconKey;
        seen.title = seen.title || item.title;
        seen.isGui = Boolean(seen.isGui || item.isGui);
        seen.members = membersOf({
          ...seen,
          members: [...(seen.members ?? [seen.name]), ...(item.members ?? [item.name])],
        });
        continue;
      }
      folded.set(key, { ...item, instances: count, members: membersOf(item) });
    }

    return [...folded.values()].sort(
      (a, b) =>
        (b.connections ?? 0) - (a.connections ?? 0) ||
        Number(Boolean(b.isGui)) - Number(Boolean(a.isGui)) ||
        labelOf(a).localeCompare(labelOf(b)),
    );
  }, [running, needle, supportsModes, mode, hasLegacyScope, legacyScope, targetKey]);

  const listed = running.some(
    (item) =>
      item.name.toLowerCase() === needle ||
      (item.members ?? []).some((m) => m.toLowerCase() === needle),
  );

  const take = (pick: { process: string; processes: string[]; path?: string }) => {
    onPick(pick);
    onClose();
  };

  return (
    <Modal
      open
      size="md"
      title={title}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      closeLabel={t("Close")}
    >
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="min-w-44 flex-1">
            <Input
              autoFocus
              size="sm"
              variant="soft"
              aria-label={searchLabel}
              placeholder={searchLabel}
              value={term}
              onChange={(event) => setTerm(event.target.value)}
              onClear={() => setTerm("")}
              type="search"
              clearable
            />
          </div>
          {supportsModes ? (
            <SegmentedControl
              size="xs"
              variant="soft"
              aria-label={t("Filter processes")}
              value={mode}
              options={[
                { value: "app" as const, label: t("Apps") },
                { value: "tree" as const, label: t("Process trees") },
                { value: "exact" as const, label: t("All") },
              ]}
              onValueChange={(next) => {
                setLoadError(null);
                setLoadedOnce(false);
                requestSeq.current++;
                inFlight.current = false;
                setMode(next);
              }}
            />
          ) : (
            hasLegacyScope && (
              <SegmentedControl
                size="xs"
                variant="soft"
                aria-label={t("Filter processes")}
                value={needle ? "all" : legacyScope}
                options={[
                  { value: "apps", label: t("Apps") },
                  { value: "all", label: t("All") },
                ]}
                onValueChange={setLegacyScope}
              />
            )
          )}
        </div>
        {loadError && running.length > 0 && (
          <Callout tone="warning" title={t("Failed to refresh running processes")}>
            <div className="flex flex-wrap items-center gap-2">
              <span>{loadError}</span>
              <Button size="xs" variant="soft" loading={retrying} onClick={() => poll(true)}>
                {t("Try again")}
              </Button>
            </div>
          </Callout>
        )}
        {shown.length === 0 && !needle ? (
          loadError ? (
            <EmptyState
              icon={<AppWindow />}
              title={t("Failed to load running processes")}
              description={loadError}
              action={
                <Button size="sm" variant="soft" loading={retrying} onClick={() => poll(true)}>
                  {t("Try again")}
                </Button>
              }
            />
          ) : !loadedOnce ? (
            <EmptyState icon={<AppWindow />} title={t("Loading running processes…")} />
          ) : (
            <EmptyState icon={<AppWindow />} title={t("No running apps")} />
          )
        ) : (
          <List variant="inset" style={{ maxHeight: 380, overflowY: "auto" }}>
            {shown.map((item) => {
              const processes = membersOf(item);
              const extras = processes.filter((p) => p.toLowerCase() !== item.name.toLowerCase());
              const target = { process: item.name, path: item.path };
              const key = targetKey?.(target) ?? keyOf(item);
              const ruled = targetKey
                ? taken.has(key)
                : processes.every((p) => taken.has(p.toLowerCase()) || taken.has(key));
              const display = labelOf(item);
              const baseDesc = item.cmdline
                ? item.cmdline
                : item.title
                  ? item.path
                    ? `${item.name} · ${item.path}`
                    : item.name
                  : (item.path ?? (item.isGui === false ? t("background process") : undefined));
              const desc =
                extras.length > 0
                  ? `${baseDesc ? `${baseDesc} · ` : ""}+${extras.slice(0, 3).join(", ")}${extras.length > 3 ? ` +${extras.length - 3}` : ""}`
                  : baseDesc;

              return (
                <ListRow
                  key={key}
                  disabled={ruled}
                  onClick={() => take({ ...target, processes })}
                  title={item.instances > 1 ? `${display} ×${item.instances}` : display}
                  subtitle={
                    extras.length > 0 ? tn(extras.length, "+{n} child", "+{n} children") : undefined
                  }
                  description={desc}
                  meta={
                    ruled ? (
                      <Badge size="sm" variant="soft">
                        {t("in rules")}
                      </Badge>
                    ) : item.connections ? (
                      <Badge size="sm" variant="soft" tone="accent">
                        {t("connections {n}", { n: item.connections })}
                      </Badge>
                    ) : undefined
                  }
                  leading={
                    <ProcessIcon
                      item={item}
                      loadIcon={loadIcon}
                      tree={supportsModes && mode === "tree" && extras.length > 0}
                    />
                  }
                />
              );
            })}
            {needle && !listed && (
              <ListRow
                disabled={manualTaken}
                onClick={() => take({ process: term.trim(), processes: [term.trim()] })}
                title={term.trim()}
                description={t("not running — the rule matches the process name")}
                meta={
                  manualTaken ? (
                    <Badge size="sm" variant="soft">
                      {t("in rules")}
                    </Badge>
                  ) : undefined
                }
                leading={
                  <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-(--rk-bg-recessed) text-(--rk-fg-muted)">
                    <PencilLine size={15} aria-hidden="true" />
                  </span>
                }
              />
            )}
          </List>
        )}
      </div>
    </Modal>
  );
}
