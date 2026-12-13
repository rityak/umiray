import { Zap } from "lucide-react";
import { useMemo } from "react";
import { Chip, ChipGroup } from "rootik";
import type * as api from "../api";
import { GROUP_KIND, targetLook, UNKNOWN_KIND } from "../config/kinds";
import type { NodeSpeed } from "../hooks/useTraffic";
import { t } from "../i18n";
import { hide } from "../shell/secret";
import GroupIcon from "./GroupIcon";
import { entries, groupLabel, iconOf } from "./groups";
import NodeDirectory from "./NodeDirectory";

type Props = {
  nodes: api.Node[];
  sources: api.Source[];
  built: api.BuiltGroup[];
  user: api.Group[];
  icons: Record<string, string>;
  query: string;
  onQueryChange: (query: string) => void;
  /// Private mode (D-127): subscription names and addresses under dots.
  hidden: boolean;
  rates: Record<string, NodeSpeed>;
  /// The marked row: DIRECT, AUTO, group or node (D-166).
  selected: string | null;
  /// Быстрый чип группы QuickDive (qd): виден только при установленном ядре qd.
  qdPresent?: boolean;
  qdSelected?: boolean;
  qdLabel?: string | null;
  qdNodesCount?: number;
  onSelectQd?: () => void;
  onChoose: (name: string) => void;
  onEdit: (node: string) => void;
  onRename: (source: api.Source) => void;
};

/// «Узлы» (Variant A): scrollable quick-exit ChipGroup (AUTO, DIRECT, user/auto groups, QD)
/// directly above a calm inset node list.
export default function NodesView({
  nodes,
  sources,
  built,
  user,
  icons,
  query,
  onQueryChange,
  hidden,
  rates,
  selected,
  qdPresent = false,
  qdSelected = false,
  qdLabel = null,
  qdNodesCount,
  onSelectQd,
  onChoose,
  onEdit,
  onRename,
}: Props) {
  const live = nodes.filter((node) => node.supported);
  const auto = built.find((group) => group.name === "AUTO");
  const direct = targetLook("DIRECT", []);
  const globe = targetLook("AUTO", []);
  const otherGroups = useMemo(
    () => entries(built, user, { sources, nodes }).filter((g) => g.name !== "AUTO"),
    [built, user, sources, nodes],
  );
  const shownQdLabel = hide(qdLabel, hidden);
  const qdChipTitle = shownQdLabel ? `${shownQdLabel} · QD` : "QD";

  const chipStrip = (
    <ChipGroup scrollable aria-label={t("Quick exits")}>
      <Chip
        active={!qdSelected && selected === "AUTO"}
        disabled={live.length === 0}
        icon={<globe.Icon />}
        meta={auto?.members.length ?? (live.length > 0 ? live.length : undefined)}
        onClick={() => onChoose("AUTO")}
      >
        AUTO
      </Chip>
      <Chip
        active={!qdSelected && selected === "DIRECT"}
        icon={<direct.Icon />}
        onClick={() => onChoose("DIRECT")}
      >
        DIRECT
      </Chip>
      {otherGroups.map((entry) => {
        const kind = GROUP_KIND[entry.kind] ?? UNKNOWN_KIND;
        const iconId = iconOf(entry, icons);
        return (
          <Chip
            key={entry.name}
            active={!qdSelected && selected === entry.name}
            icon={<GroupIcon id={iconId} fallback={kind.Icon} />}
            meta={entry.members.length > 0 ? entry.members.length : undefined}
            onClick={() => onChoose(entry.name)}
          >
            {groupLabel(entry, nodes)}
          </Chip>
        );
      })}
      {qdPresent && onSelectQd && (
        <Chip
          active={qdSelected}
          icon={<Zap />}
          meta={qdNodesCount && qdNodesCount > 0 ? qdNodesCount : undefined}
          onClick={onSelectQd}
        >
          {qdChipTitle}
        </Chip>
      )}
    </ChipGroup>
  );

  if (nodes.length === 0) {
    return <div className="px-5 pb-2">{chipStrip}</div>;
  }

  return (
    <div className="um-directory-layout">
      <NodeDirectory
        nodes={nodes}
        sources={sources}
        query={query}
        onQueryChange={onQueryChange}
        hidden={hidden}
        rates={rates}
        selected={qdSelected ? null : selected}
        onChoose={onChoose}
        onEdit={onEdit}
        onRename={onRename}
        headerEnd={chipStrip}
      />
    </div>
  );
}
