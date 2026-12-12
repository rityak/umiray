import { Pencil, SlidersHorizontal, Star } from "lucide-react";
import { useMemo } from "react";
import { Button, EmptyState, IconButton, List, Popover, Select } from "rootik";
import type { Node, Source } from "../api";
import { useCached } from "../hooks/useCached";
import type { NodeSpeed } from "../hooks/useTraffic";
import { t } from "../i18n";
import { hide } from "../shell/secret";
import DirectoryRow from "./DirectoryRow";
import { nodeIdentity, useFavorites } from "./favorites";
import { nodeSearchIndex } from "./groups";

type Props = {
  nodes: Node[];
  sources: Source[];
  query: string;
  onQueryChange: (query: string) => void;
  hidden: boolean;
  selected: string | null;
  rates: Record<string, NodeSpeed>;
  onChoose: (name: string) => void;
  onEdit: (name: string) => void;
  onRename: (source: Source) => void;
  headerEnd?: React.ReactNode;
};

export default function NodeDirectory({
  nodes,
  sources,
  query,
  onQueryChange,
  hidden,
  selected,
  rates,
  onChoose,
  onEdit,
  onRename,
  headerEnd,
}: Props) {
  const { stars, toggleId: toggle } = useFavorites();
  const [only, limit] = useCached("directory.starred", false);
  const [order, sort] = useCached("directory.order", "default");
  const [sourceId, scope] = useCached("directory.source", "");
  const source = sources.find((s) => s.id === sourceId);
  const names = useMemo(
    () => new Map(sources.map((s) => [s.id, hide(s.name, hidden)])),
    [sources, hidden],
  );
  const searchable = useMemo(() => nodeSearchIndex(nodes), [nodes]);
  const rows = useMemo(() => {
    const term = query.trim().toLowerCase();
    const entries = nodes.filter(
      (n) =>
        (!source || source.id === n.source) &&
        (!only || stars.has(nodeIdentity(n))) &&
        (!term || searchable.get(n)?.includes(term)),
    );
    if (order === "latency") entries.sort((a, b) => (a.delay ?? Infinity) - (b.delay ?? Infinity));
    if (order === "country")
      entries.sort(
        (a, b) =>
          (a.country ?? "ZZ").localeCompare(b.country ?? "ZZ") || a.name.localeCompare(b.name),
      );
    return entries;
  }, [nodes, source, query, order, stars, only, searchable]);

  const hasFilter = Boolean(source || only || order !== "default");

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex items-center justify-between gap-2 px-5 pb-2">
        <div className="min-w-0 flex-1">{headerEnd}</div>
        <div className="flex shrink-0 items-center gap-1">
          {stars.size > 0 && (
            <IconButton
              size="sm"
              variant="ghost"
              active={only}
              aria-label={t("Favorites")}
              title={t("Favorites")}
              onClick={() => limit(!only)}
            >
              <Star fill={only ? "currentColor" : "none"} />
            </IconButton>
          )}
          <Popover
            trigger={(props) => (
              <IconButton
                {...props}
                size="sm"
                variant="ghost"
                active={hasFilter}
                aria-label={t("Filter and sort nodes")}
                title={t("Filter and sort nodes")}
              >
                <SlidersHorizontal />
              </IconButton>
            )}
          >
            <div className="flex min-w-52 flex-col gap-3 p-1">
              <div className="flex items-center gap-1.5">
                <Select
                  size="sm"
                  variant="soft"
                  aria-label={t("Sources")}
                  value={source?.id ?? ""}
                  onChange={(e) => scope(e.target.value)}
                >
                  <option value="">{t("All sources")}</option>
                  {sources.map((s) => (
                    <option key={s.id} value={s.id}>
                      {names.get(s.id)}
                    </option>
                  ))}
                </Select>
                {source && (
                  <IconButton
                    size="sm"
                    variant="ghost"
                    aria-label={t("Rename source")}
                    onClick={() => onRename(source)}
                  >
                    <Pencil />
                  </IconButton>
                )}
              </div>
              <Select
                size="sm"
                variant="soft"
                aria-label={t("Sort nodes")}
                value={order}
                onChange={(e) => sort(e.target.value)}
              >
                <option value="default">{t("Original order")}</option>
                <option value="latency">{t("By latency")}</option>
                <option value="country">{t("By country")}</option>
              </Select>
              {hasFilter && (
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    scope("");
                    limit(false);
                    sort("default");
                  }}
                >
                  {t("Reset filters")}
                </Button>
              )}
            </div>
          </Popover>
        </div>
      </div>
      <div className="um-directory px-3 pb-3" key={JSON.stringify([order, sourceId, only])}>
        <List variant="inset">
          {rows.map((n) => {
            const id = nodeIdentity(n);
            const starred = stars.has(id);
            const active = n.name === selected;
            const rate = rates[n.name];
            return (
              <DirectoryRow
                key={id}
                id={id}
                n={n}
                starred={starred}
                active={active}
                hidden={hidden}
                toggle={toggle}
                onChoose={onChoose}
                onEdit={onEdit}
                connections={rate?.connections ?? 0}
              />
            );
          })}
        </List>
        {!rows.length && nodes.length > 0 && (
          <EmptyState
            title={t("No matching nodes")}
            action={
              <Button
                variant="soft"
                onClick={() => {
                  scope("");
                  limit(false);
                  onQueryChange("");
                }}
              >
                {t("Reset filters")}
              </Button>
            }
          />
        )}
      </div>
    </div>
  );
}
