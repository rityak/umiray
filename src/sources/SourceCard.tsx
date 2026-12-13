import { ChevronDown, ChevronUp, FileCode, RefreshCw, Rss, Star, Trash2, X } from "lucide-react";
import { Badge, IconButton, List, ListRow, MotionLayer, Text, useConfirm } from "rootik";
import type * as api from "../api";
import { updatedLabel } from "../api";
import { useFavorites } from "../connection/favorites";
import { plainName } from "../connection/groups";
import { t, tn } from "../i18n";
import Flag from "../shell/Flag";
import { hide } from "../shell/secret";

type Props = {
  source: api.Source;
  hidden: boolean;
  nodes: api.Node[];
  open: boolean;
  busy: boolean;
  onToggle: () => void;
  onRefresh: () => void;
  onRemove: () => void;
  onDropNode: (node: string) => void;
  /// Shown only in Developer mode (raw provider response editor).
  onCode?: () => void;
  note?: string;
};

function shortUrl(url: string): string {
  try {
    const parsed = new URL(url);
    const tail = `${parsed.pathname}${parsed.search}`.replace(/^\//, "");
    return tail.length > 6 ? `${parsed.host}/${tail.slice(0, 4)}…` : `${parsed.host}/${tail}`;
  } catch {
    return url.length > 28 ? `${url.slice(0, 26)}…` : url;
  }
}

function protocols(nodes: api.Node[]): { kind: string; count: number }[] {
  const seen = new Map<string, number>();
  for (const node of nodes) seen.set(node.kind, (seen.get(node.kind) ?? 0) + 1);
  return [...seen.entries()]
    .map(([kind, count]) => ({ kind, count }))
    .sort((a, b) => b.count - a.count);
}

/**
 * Minimalist source row matching Nodes & Groups: clean inset row without nested box chrome
 * or nested scrollbars; expands smoothly inline in the page scroll flow.
 */
export default function SourceCard({
  source,
  hidden,
  nodes,
  open,
  busy,
  onToggle,
  onRefresh,
  onRemove,
  onDropNode,
  onCode,
  note,
}: Props) {
  const { confirm } = useConfirm();
  const { isStarred, toggleNode } = useFavorites();
  const kinds = protocols(nodes);
  const name = hide(source.name, hidden) ?? "";
  const subtitle =
    source.url !== null ? t("subscription") : source.records ? t("custom nodes") : t("my links");
  const description = [
    tn(source.nodes, "{n} node", "{n} nodes"),
    source.url !== null
      ? updatedLabel(source)
      : source.records
        ? t("added here manually or from a file")
        : t("collected from individual links"),
    source.url !== null ? (note ?? hide(shortUrl(source.url), hidden)) : null,
  ]
    .filter(Boolean)
    .join(" · ");

  return (
    <div className="flex flex-col">
      <ListRow
        onSelect={onToggle}
        selectLabel={name}
        trailingReveal="hover"
        leading={<Rss className="size-4 text-(--rk-fg-muted)" />}
        title={name}
        subtitle={subtitle}
        description={description}
        trailing={
          <>
            {source.url && (
              <IconButton
                size="sm"
                variant="ghost"
                loading={busy}
                data-rk-keep-visible={busy ? "true" : undefined}
                onClick={onRefresh}
                aria-label={t("Refresh")}
                title={t("Refresh")}
              >
                <RefreshCw />
              </IconButton>
            )}
            {onCode && (
              <IconButton
                size="sm"
                variant="ghost"
                onClick={onCode}
                aria-label={t("Source code")}
                title={t("Source code")}
              >
                <FileCode />
              </IconButton>
            )}
            <IconButton
              size="sm"
              variant="ghost"
              className="text-(--rk-danger)"
              aria-label={t("Delete source «{name}»", { name })}
              title={t("Delete")}
              onClick={async () => {
                if (
                  await confirm({
                    title: t("Delete source «{name}»?", { name }),
                    description: tn(
                      source.nodes,
                      "The source, {n} node and its saved changes will be removed. This cannot be undone.",
                      "The source, {n} nodes and their saved changes will be removed. This cannot be undone.",
                    ),
                    confirmLabel: t("Delete source"),
                    tone: "danger",
                  })
                )
                  await onRemove();
              }}
            >
              <Trash2 />
            </IconButton>
            <IconButton
              size="sm"
              variant="ghost"
              data-rk-keep-visible="true"
              aria-expanded={open}
              onClick={onToggle}
              aria-label={open ? t("Fold") : t("Show nodes")}
            >
              {open ? <ChevronUp /> : <ChevronDown />}
            </IconButton>
          </>
        }
      />
      {open && (
        <MotionLayer animate className="flex flex-col gap-2 pb-3 pe-2 ps-7 pt-1">
          {kinds.length > 0 && (
            <div className="flex flex-wrap gap-1.5 px-3">
              {kinds.map((item) => (
                <Badge key={item.kind} size="sm" variant="soft">
                  {item.kind} · {item.count}
                </Badge>
              ))}
            </div>
          )}
          {nodes.length === 0 ? (
            <Text tone="muted" size="xs" className="px-3">
              {t("No nodes — refresh the source or check its response in Code.")}
            </Text>
          ) : (
            <List variant="inset">
              {nodes.map((node) => {
                const starred = isStarred(node);
                const nodeLabel = hide(plainName(node.name), hidden) ?? "";
                return (
                  <ListRow
                    key={node.name}
                    trailingReveal="hover"
                    title={nodeLabel}
                    subtitle={node.kind}
                    meta={
                      !node.supported && (
                        <Badge size="sm" variant="plain" tone="danger">
                          {t("unsupported")}
                        </Badge>
                      )
                    }
                    leading={<Flag country={node.country} />}
                    trailing={
                      <>
                        <IconButton
                          size="sm"
                          variant="ghost"
                          className="um-star"
                          data-rk-keep-visible={starred ? "true" : undefined}
                          aria-pressed={starred}
                          active={starred}
                          aria-label={t("Favorite {name}", { name: nodeLabel })}
                          onClick={() => toggleNode(node)}
                        >
                          <Star fill={starred ? "currentColor" : "none"} />
                        </IconButton>
                        {source.records && (
                          <IconButton
                            size="sm"
                            variant="ghost"
                            className="text-(--rk-danger)"
                            disabled={busy}
                            onClick={async () => {
                              if (
                                await confirm({
                                  title: t("Delete node «{name}»?", {
                                    name: nodeLabel,
                                  }),
                                  description: t(
                                    "The node and its saved changes will be removed. This cannot be undone.",
                                  ),
                                  confirmLabel: t("Delete node"),
                                  tone: "danger",
                                })
                              )
                                await onDropNode(node.name);
                            }}
                            aria-label={
                              hidden
                                ? t("Remove node")
                                : t("Remove node {name}", { name: node.name })
                            }
                          >
                            <X />
                          </IconButton>
                        )}
                      </>
                    }
                  />
                );
              })}
            </List>
          )}
        </MotionLayer>
      )}
    </div>
  );
}
