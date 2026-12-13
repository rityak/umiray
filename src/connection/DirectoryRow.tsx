// D-199. Имя узла относится к строке списка, заголовок раздела находится выше.
import { Pencil, Star } from "lucide-react";
import { memo } from "react";
import { Badge, IconButton, ListRow, StatusDot } from "rootik";
import type { Node } from "../api";
import { t } from "../i18n";
import Flag from "../shell/Flag";
import { tip } from "../shell/secret";
import { plainName } from "./groups";
import NodeDelay from "./NodeDelay";

type Props = {
  id: string;
  n: Node;
  starred: boolean;
  active: boolean;
  connections: number;
  hidden: boolean;
  toggle: (id: string) => void;
  onChoose: (name: string) => void;
  onEdit: (name: string) => void;
};

// Keep unrelated rows mounted across traffic samples and search refinements.
export default memo(function DirectoryRow({
  id,
  n,
  starred,
  active,
  connections,
  hidden,
  toggle,
  onChoose,
  onEdit,
}: Props) {
  const title = plainName(n.name);
  const subtitle = n.edited ? t("edited") : undefined;
  const address = tip(n.address, hidden);
  return (
    <ListRow
      data-node={n.name}
      active={active}
      disabled={!n.supported}
      className="um-node-row"
      title={title}
      subtitle={subtitle}
      selectLabel={title}
      onSelect={n.supported ? () => onChoose(n.name) : undefined}
      trailingReveal="hover"
      onContextMenu={(e) => {
        e.preventDefault();
        onEdit(n.name);
      }}
      leading={
        <span title={address}>
          <Flag country={n.country} />
        </span>
      }
      meta={
        <span className="um-node-meta" data-supported={n.supported ? "true" : "false"}>
          {connections > 0 && (
            <span className="inline-flex items-center justify-end gap-1.5 text-xs text-(--rk-fg-muted) um-num">
              <StatusDot tone="success" label={t("Traffic")} />
              {connections}
            </span>
          )}
          <span className="um-node-proto">
            {n.kind && <span className="um-node-proto-label">{n.kind}</span>}
          </span>
          {n.supported ? (
            <span className="um-node-ping">
              <NodeDelay node={n} />
            </span>
          ) : (
            <span className="um-node-status">
              <Badge variant="plain" size="sm" tone="danger">
                {t("not supported")}
              </Badge>
            </span>
          )}
        </span>
      }
      trailing={
        <>
          <IconButton
            size="sm"
            variant="ghost"
            className="um-star"
            data-rk-keep-visible={starred ? "true" : undefined}
            aria-pressed={starred}
            active={starred}
            aria-label={t("Favorite {name}", { name: n.name })}
            onClick={() => toggle(id)}
          >
            <Star fill={starred ? "currentColor" : "none"} />
          </IconButton>
          <IconButton
            size="sm"
            variant="ghost"
            title={t("Edit")}
            aria-label={t("Edit {name}", { name: n.name })}
            onClick={() => onEdit(n.name)}
          >
            <Pencil />
          </IconButton>
        </>
      }
    />
  );
});
