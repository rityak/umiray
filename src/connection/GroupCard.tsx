import { ChevronDown, ChevronUp, Pencil, Star } from "lucide-react";
import {
  Badge,
  Editable,
  IconButton,
  List,
  ListRow,
  MotionLayer,
  RollingNumber,
  StatusDot,
  Text,
} from "rootik";
import type * as api from "../api";
import { GROUP_KIND, UNKNOWN_KIND } from "../config/kinds";
import type { NodeSpeed } from "../hooks/useTraffic";
import { t, tn } from "../i18n";
import Flag from "../shell/Flag";
import { useFavorites } from "./favorites";
import GroupIcon from "./GroupIcon";
import type { GroupEntry } from "./groups";
import { load, plainName } from "./groups";
import IconPicker from "./IconPicker";
import NodeDelay from "./NodeDelay";

const FLAGS = 5;

type Props = {
  entry: GroupEntry;
  label: string;
  icon: string | null;
  open: boolean;
  active: boolean;
  nodes: api.Node[];
  rates: Record<string, NodeSpeed>;
  selected: string | null;
  onToggle: () => void;
  onChoose: (name: string) => void;
  onIcon: (id: string | null) => void;
  onManage?: () => void;
  onRename?: (name: string) => void;
  onEdit: (node: string) => void;
};

/// One group row in the minimalist Groups view: select by clicking, expand smoothly inline
/// (no nested recessed box or nested scrollbar overlapping latency badges).
export default function GroupCard({
  entry,
  label,
  icon,
  open,
  active,
  nodes,
  rates,
  selected,
  onToggle,
  onChoose,
  onIcon,
  onManage,
  onRename,
  onEdit,
}: Props) {
  const { isStarred, toggleNode } = useFavorites();
  const kind = GROUP_KIND[entry.kind] ?? UNKNOWN_KIND;
  const known = new Map(nodes.map((node) => [node.name, node]));
  const inside = entry.members
    .map((name) => known.get(name))
    .filter((node): node is api.Node => node !== undefined);
  const others = entry.members.filter((name) => !known.has(name));
  const countries = [...new Set(inside.map((node) => node.country).filter(Boolean))] as string[];
  const { lead, connections } = load(entry.members, rates);
  const carrier = inside.find((node) => node.name === lead);

  return (
    <div data-group={entry.name} className="flex flex-col">
      <ListRow
        active={active}
        onSelect={() => onChoose(entry.name)}
        selectLabel={label}
        trailingReveal="hover"
        leading={
          open ? (
            <IconPicker
              value={icon}
              fallback={kind.Icon}
              label={t("Icon of {name}", { name: label })}
              onChange={onIcon}
            />
          ) : (
            <GroupIcon id={icon} fallback={kind.Icon} />
          )
        }
        title={
          open && onRename ? (
            <Editable
              value={entry.name}
              label={t("Rename group")}
              onValueChange={onRename}
              editLabel={t("Edit")}
              saveLabel={t("Save")}
              cancelLabel={t("Cancel")}
            />
          ) : (
            label
          )
        }
        subtitle={`${t(kind.word)} · ${tn(entry.members.length, "{n} node", "{n} nodes")}`}
        meta={
          <span className="flex items-center gap-2.5">
            {connections > 0 && (
              <span className="inline-flex items-center gap-1.5 text-xs text-(--rk-fg-muted) um-num">
                <StatusDot tone="success" label={t("Traffic")} />
                {connections}
              </span>
            )}
            {!open && countries.length > 0 && (
              <span className="flex items-center gap-1">
                {countries.slice(0, FLAGS).map((country) => (
                  <Flag key={country} country={country} />
                ))}
                {countries.length > FLAGS && (
                  <Text tone="muted" size="xs">
                    +{countries.length - FLAGS}
                  </Text>
                )}
              </span>
            )}
          </span>
        }
        trailing={
          <>
            {onManage && (
              <IconButton
                size="sm"
                variant="ghost"
                data-rk-keep-visible={open ? "true" : undefined}
                aria-label={entry.name === "AUTO" ? t("Choose nodes for AUTO") : t("Edit group")}
                title={entry.name === "AUTO" ? t("Choose nodes for AUTO") : t("Edit group")}
                onClick={onManage}
              >
                <Pencil />
              </IconButton>
            )}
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
        <MotionLayer animate className="flex flex-col gap-1.5 pb-3 pe-2 ps-7 pt-1">
          {lead !== null && (
            <div className="flex items-center justify-between gap-2 px-3 pb-1">
              <Text tone="muted" size="xs" className="flex items-center gap-1.5">
                {t("Traffic through")}
                <Flag country={carrier?.country ?? null} />
                <Text size="xs">{plainName(lead)}</Text>
              </Text>
              <Text size="xs" tone="muted">
                <RollingNumber value={connections} /> {tn(connections, "connection", "connections")}
              </Text>
            </div>
          )}
          <List variant="inset">
            {inside.map((n) => {
              const starred = isStarred(n);
              return (
                <ListRow
                  key={n.name}
                  active={selected === n.name}
                  disabled={!n.supported}
                  onSelect={n.supported ? () => onChoose(n.name) : undefined}
                  selectLabel={plainName(n.name)}
                  trailingReveal="hover"
                  leading={<Flag country={n.country} />}
                  title={plainName(n.name)}
                  subtitle={n.kind}
                  meta={
                    <span className="flex items-center gap-2.5">
                      {rates[n.name]?.connections > 0 && (
                        <span className="inline-flex items-center gap-1.5 text-xs text-(--rk-fg-muted) um-num">
                          <StatusDot tone="success" label={t("Traffic")} />
                          {rates[n.name].connections}
                        </span>
                      )}
                      <NodeDelay node={n} />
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
                        onClick={() => toggleNode(n)}
                      >
                        <Star fill={starred ? "currentColor" : "none"} />
                      </IconButton>
                      <IconButton
                        size="sm"
                        variant="ghost"
                        aria-label={t("Edit {name}", { name: n.name })}
                        onClick={() => onEdit(n.name)}
                      >
                        <Pencil />
                      </IconButton>
                    </>
                  }
                />
              );
            })}
          </List>
          {others.length > 0 && (
            <span className="flex flex-wrap gap-1 px-3">
              {others.map((name) => (
                <Badge key={name} size="sm" variant="soft">
                  {name}
                </Badge>
              ))}
            </span>
          )}
        </MotionLayer>
      )}
    </div>
  );
}
