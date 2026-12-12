import { useMemo } from "react";
import { Chip, ChipGroup } from "rootik";
import type * as api from "../api";
import { GROUP_KIND, targetLook, UNKNOWN_KIND } from "../config/kinds";
import type { NodeSpeed } from "../hooks/useTraffic";
import { t } from "../i18n";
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
  onChoose: (name: string) => void;
  onEdit: (node: string) => void;
  onRename: (source: api.Source) => void;
};

/// «Узлы» (Variant A): scrollable quick-exit ChipGroup (AUTO, DIRECT, user/auto groups)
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

  const chipStrip = (
    <ChipGroup scrollable aria-label={t("Quick exits")}>
      <Chip
        active={selected === "AUTO"}
        disabled={live.length === 0}
        icon={<globe.Icon />}
        meta={auto?.members.length ?? (live.length > 0 ? live.length : undefined)}
        onClick={() => onChoose("AUTO")}
      >
        AUTO
      </Chip>
      <Chip
        active={selected === "DIRECT"}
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
            active={selected === entry.name}
            icon={<GroupIcon id={iconId} fallback={kind.Icon} />}
            meta={entry.members.length > 0 ? entry.members.length : undefined}
            onClick={() => onChoose(entry.name)}
          >
            {groupLabel(entry, nodes)}
          </Chip>
        );
      })}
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
        selected={selected}
        onChoose={onChoose}
        onEdit={onEdit}
        onRename={onRename}
        headerEnd={chipStrip}
      />
    </div>
  );
}
