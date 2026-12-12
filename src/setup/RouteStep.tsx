import { useEffect, useState } from "react";
import { Badge, List, ListRow, Spinner, Text } from "rootik";
import * as api from "../api";
import { targetLook } from "../config/kinds";
import { choice, chosen } from "../connection/exits";
import { plainName } from "../connection/groups";
import NodeDelay from "../connection/NodeDelay";
import { t, tn } from "../i18n";
import Flag from "../shell/Flag";

type Props = {
  direction: api.Direction;
  node: string | null;
  onChange: (direction: api.Direction, node: string | null) => void;
};

/// Шаг мастера «Маршрут» (D-162): спокойный inset-список выходов — AUTO, DIRECT и узлы.
export default function RouteStep({ direction, node, onChange }: Props) {
  const [nodes, setNodes] = useState<api.Node[] | null>(null);

  useEffect(() => {
    api.nodesList().then(
      (list) => setNodes(list.filter((item) => item.supported)),
      () => setNodes([]),
    );
  }, []);

  if (nodes === null) return <Spinner label={t("Reading nodes…")} />;
  const selected = chosen(direction, node);
  const auto = targetLook("AUTO", []);
  const direct = targetLook("DIRECT", []);

  const pick = (name: string) => {
    const next = choice(name);
    onChange(next.direction, next.node ?? null);
  };

  return (
    <div className="flex min-h-0 flex-col gap-3">
      <div className="um-scroll max-h-72 overflow-y-auto">
        <List variant="inset">
          <ListRow
            active={selected === "AUTO"}
            disabled={nodes.length === 0}
            onSelect={nodes.length > 0 ? () => pick("AUTO") : undefined}
            selectLabel="AUTO"
            leading={<auto.Icon className="size-4 text-(--rk-primary)" />}
            title="AUTO"
            subtitle={t("spread across working nodes")}
            meta={
              nodes.length > 0 ? (
                <Badge size="sm" variant="plain" tone="neutral">
                  {tn(nodes.length, "{n} node", "{n} nodes")}
                </Badge>
              ) : undefined
            }
          />
          <ListRow
            active={selected === "DIRECT"}
            onSelect={() => pick("DIRECT")}
            selectLabel="DIRECT"
            leading={<direct.Icon className="size-4 text-(--rk-fg-muted)" />}
            title="DIRECT"
            subtitle={t("Direct, without proxy")}
          />
          {nodes.map((item) => (
            <ListRow
              key={item.name}
              active={selected === item.name}
              onSelect={() => pick(item.name)}
              selectLabel={plainName(item.name)}
              leading={<Flag country={item.country} />}
              title={plainName(item.name)}
              subtitle={item.kind}
              meta={<NodeDelay node={item} />}
            />
          ))}
        </List>
      </div>
      {nodes.length === 0 && (
        <Text tone="muted" size="xs" className="block">
          {t("Add a source first — then AUTO and nodes can be chosen.")}
        </Text>
      )}
    </div>
  );
}
