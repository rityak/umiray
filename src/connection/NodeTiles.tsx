import { memo } from "react";
import { Badge, Button, Progress, RollingNumber, StatusDot, Surface, Text } from "rootik";
import type { Node } from "../api";
import { targetLook } from "../config/kinds";
import type { NodeSpeed } from "../hooks/useTraffic";
import { t } from "../i18n";
import Flag from "../shell/Flag";
import { hide } from "../shell/secret";
import { isExit } from "./exits";
import { plainName, share } from "./groups";
import NodeDelay from "./NodeDelay";

type Props = {
  nodes: Node[];
  selected: string | null;
  /// Private mode (D-127): the address is covered with dots.
  hidden: boolean;
  rates: Record<string, NodeSpeed>;
  /// No transport details: no address, protocol or load (qd).
  plain?: boolean;
  onSelect: (node: string) => void;
  onEdit?: (node: string) => void;
};

/// Nodes as tiles: "pick a server with the mouse" (D-079, D-172).
export default function NodeTiles({
  nodes,
  selected,
  hidden,
  rates,
  plain,
  onSelect,
  onEdit,
}: Props) {
  return (
    <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,17em),1fr))] content-start gap-2">
      {nodes.map((node) => (
        <Tile
          key={`${node.source}/${node.name}`}
          node={node}
          selected={selected === node.name}
          hidden={hidden}
          rate={rates[node.name]}
          load={share(node.name, rates)}
          plain={plain}
          onSelect={onSelect}
          onEdit={isExit(node) ? undefined : onEdit}
        />
      ))}
    </div>
  );
}

type TileProps = {
  node: Node;
  selected: boolean;
  hidden: boolean;
  rate: NodeSpeed | undefined;
  /// Share of the busiest node's connections, 0…1: the bar under the tile.
  load: number;
  plain?: boolean;
  onSelect: (node: string) => void;
  onEdit?: (node: string) => void;
};

/// One tile. Separate and under `memo`: rates arrive every poll tick but change for one or
/// two nodes — no reason to redraw the other hundreds of tiles.
const Tile = memo(function Tile({
  node,
  selected,
  hidden,
  rate,
  load,
  plain,
  onSelect,
  onEdit,
}: TileProps) {
  // Значок выхода — тот же, что у цели правила в «Маршрутизации»: одно имя, один облик.
  const look = isExit(node) ? targetLook(node.name, []) : null;
  // A node the core will not bring up cannot be selected (D-063).
  const pick = node.supported ? () => onSelect(node.name) : undefined;
  const connections = rate?.connections ?? 0;
  return (
    <Surface
      data-node={node.name}
      padding="md"
      onContextMenu={
        onEdit &&
        ((event) => {
          event.preventDefault();
          onEdit(node.name);
        })
      }
      material={selected ? "raised" : "surface"}
      border
      radius="sm"
      className="um-node-tile flex min-w-0 flex-col gap-2"
      data-selected={selected}
    >
      <div className="flex min-w-0 items-center justify-between gap-2">
        <Button
          variant="ghost"
          onClick={pick}
          disabled={!pick}
          aria-pressed={selected}
          className="um-node-select static min-h-0 min-w-0 flex-1 justify-start px-0 py-0 after:absolute after:inset-0 after:content-['']"
        >
          <span className="flex min-w-0 items-center gap-2">
            {look ? <look.Icon className="size-4 shrink-0" /> : <Flag country={node.country} />}
            <Text size="sm" weight="semibold" truncate>
              {plainName(node.name)}
            </Text>
          </span>
        </Button>
        <span className="relative z-10 flex shrink-0 items-center gap-2">
          {!isExit(node) && <NodeDelay node={node} />}
        </span>
      </div>
      <div className="um-panel-body">
        {!plain && (
          <div className="flex flex-col gap-2">
            <Text tone="muted" size="xs" mono truncate>
              {node.address === null ? node.kind : hide(node.address, hidden)}
            </Text>
            {!isExit(node) && (
              // One line, one centre line: the badges and the count share it.
              <div className="flex items-center justify-between gap-2">
                <span className="flex min-w-0 flex-wrap items-center gap-1">
                  <Text size="xs" tone="secondary">
                    {node.kind}
                  </Text>
                  {!node.supported && (
                    <Badge size="sm" tone="danger">
                      {t("not supported")}
                    </Badge>
                  )}
                  {node.edited && (
                    <Badge size="sm" variant="outline">
                      {t("edited")}
                    </Badge>
                  )}
                </span>
                <span className="flex shrink-0 items-center gap-1.5">
                  {connections > 0 && <StatusDot tone="success" pulse label={t("Traffic")} />}
                  <Text size="xs" tone={connections > 0 ? "secondary" : "muted"}>
                    <RollingNumber value={connections} />{" "}
                    <Text tone="muted" size="xs">
                      {t("conn.")}
                    </Text>
                  </Text>
                </span>
              </div>
            )}
          </div>
        )}
        {!plain && !isExit(node) && (
          <div className="mt-1 h-1">
            {load > 0 && (
              <Progress
                className="h-1"
                tone="accent"
                value={Math.round(load * 100)}
                aria-label={t("Load")}
              />
            )}
          </div>
        )}
      </div>
    </Surface>
  );
});
