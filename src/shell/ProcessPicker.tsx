import { AppWindow, PencilLine, Terminal } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Badge, Dialog, EmptyState, Item, ItemGroup, SearchInput, SegmentedControl } from "rootik";
import { useCached } from "../hooks/useCached";
import { unchanged, usePoll } from "../hooks/usePoll";
import { t } from "../i18n";

export type Process = {
  name: string;
  title?: string;
  path?: string;
  icon?: string;
  iconKey?: string;
  isGui?: boolean;
  instances?: number;
  connections?: number;
};

type Props = {
  taken: Set<string>;
  onPick: (pick: { process: string; path?: string }) => void;
  onClose: () => void;
  load: () => Promise<Process[]>;
  loadIcon?: (key: string) => Promise<string | null>;
  cacheKey: string;
  title: string;
  searchLabel: string;
};

const MAX_ICON_CACHE = 512;
const ICON_CACHE = new Map<string, string | null>();

const keyOf = (item: { name?: string; process?: string; path?: string }) =>
  (item.path || item.name || item.process || "").toLowerCase();

const labelOf = (item: Process) => item.title || item.name;

function ProcessIcon({
  item,
  loadIcon,
}: {
  item: Process;
  loadIcon?: (key: string) => Promise<string | null>;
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
    <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-(--rk-well) text-(--rk-text-2)">
      {item.isGui === false ? (
        <Terminal size={15} aria-hidden="true" />
      ) : (
        <AppWindow size={16} aria-hidden="true" />
      )}
    </span>
  );
}

export default function ProcessPicker({
  taken,
  onPick,
  onClose,
  load,
  loadIcon,
  cacheKey,
  title,
  searchLabel,
}: Props) {
  const [running, setRunning] = useCached<Process[]>(cacheKey, []);
  const [term, setTerm] = useState("");
  const [scope, setScope] = useState<"apps" | "all">("apps");

  usePoll(
    () => {
      load().then(unchanged(setRunning), () => {});
    },
    true,
    5000,
  );

  const hasScope = useMemo(
    () =>
      running.some((item) => item.isGui === true) && running.some((item) => item.isGui === false),
    [running],
  );
  const needle = term.trim().toLowerCase();

  const shown = useMemo(() => {
    const folded = new Map<string, Process & { instances: number }>();
    const appsOnly = hasScope && scope === "apps" && !needle;
    for (const item of running) {
      if (appsOnly && item.isGui === false) {
        continue;
      }
      if (
        needle &&
        !item.name.toLowerCase().includes(needle) &&
        !(item.title ?? "").toLowerCase().includes(needle) &&
        !(item.path ?? "").toLowerCase().includes(needle)
      ) {
        continue;
      }
      const key = keyOf(item);
      const count = item.instances ?? 1;
      const seen = folded.get(key);
      if (seen) {
        seen.instances += count;
        seen.connections = (seen.connections ?? 0) + (item.connections ?? 0);
        seen.icon = seen.icon || item.icon;
        seen.iconKey = seen.iconKey || item.iconKey;
        seen.title = seen.title || item.title;
        seen.isGui = Boolean(seen.isGui || item.isGui);
        continue;
      }
      folded.set(key, { ...item, instances: count });
    }
    return [...folded.values()].sort(
      (a, b) =>
        (b.connections ?? 0) - (a.connections ?? 0) ||
        Number(Boolean(b.isGui)) - Number(Boolean(a.isGui)) ||
        labelOf(a).localeCompare(labelOf(b)),
    );
  }, [running, needle, hasScope, scope]);

  const listed = running.some((item) => item.name.toLowerCase() === needle);

  const take = (pick: { process: string; path?: string }) => {
    onPick(pick);
    onClose();
  };

  return (
    <Dialog open size="md" title={title} onClose={onClose}>
      <div className="flex flex-col gap-3">
        <div className="flex items-center gap-2">
          <div className="min-w-0 flex-1">
            <SearchInput
              autoFocus
              aria-label={searchLabel}
              placeholder={searchLabel}
              value={term}
              onChange={(event) => setTerm(event.target.value)}
              onClear={() => setTerm("")}
            />
          </div>
          {hasScope && (
            <SegmentedControl
              size="sm"
              aria-label={t("Filter processes")}
              value={needle ? "all" : scope}
              onChange={setScope}
              options={[
                { value: "apps", label: t("Apps") },
                { value: "all", label: t("All") },
              ]}
            />
          )}
        </div>
        {shown.length === 0 && !needle ? (
          <EmptyState size="sm" icon={<AppWindow />} title={t("No running apps")} />
        ) : (
          <ItemGroup variant="divided" maxHeight={380}>
            {shown.map((item) => {
              const ruled = taken.has(keyOf(item)) || taken.has(item.name.toLowerCase());
              const display = labelOf(item);
              const desc = item.title
                ? item.path
                  ? `${item.name} · ${item.path}`
                  : item.name
                : (item.path ?? (item.isGui === false ? t("background process") : undefined));
              return (
                <Item
                  key={keyOf(item)}
                  size="sm"
                  disabled={ruled}
                  onClick={() => take({ process: item.name, path: item.path })}
                  media={<ProcessIcon item={item} loadIcon={loadIcon} />}
                  title={item.instances > 1 ? `${display} ×${item.instances}` : display}
                  description={desc}
                  meta={
                    ruled ? (
                      <Badge size="sm">{t("in rules")}</Badge>
                    ) : item.connections ? (
                      <Badge size="sm" tone="accent">
                        {t("connections {n}", { n: item.connections })}
                      </Badge>
                    ) : undefined
                  }
                />
              );
            })}
            {needle && !listed && (
              <Item
                size="sm"
                disabled={taken.has(needle)}
                onClick={() => take({ process: term.trim() })}
                media={
                  <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-(--rk-well) text-(--rk-text-2)">
                    <PencilLine size={15} aria-hidden="true" />
                  </span>
                }
                title={term.trim()}
                description={t("not running — the rule matches the process name")}
                meta={taken.has(needle) ? <Badge size="sm">{t("in rules")}</Badge> : undefined}
              />
            )}
          </ItemGroup>
        )}
      </div>
    </Dialog>
  );
}
