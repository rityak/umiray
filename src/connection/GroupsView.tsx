import { ChevronDown, ChevronUp, Plus, Server, Zap } from "lucide-react";
import { useMemo } from "react";
import { Badge, Button, IconButton, List, ListRow, MotionLayer, StatusDot } from "rootik";
import * as api from "../api";
import { useCached } from "../hooks/useCached";
import type { NodeSpeed } from "../hooks/useTraffic";
import { t, tn } from "../i18n";
import * as qd from "../qd/api";
import { failure, type Message } from "../shell/Banner";
import { hide } from "../shell/secret";
import AutoGroupsMenu from "./AutoGroupsMenu";
import GroupCard from "./GroupCard";
import { activeFirst, entries, groupLabel, iconOf } from "./groups";
import NodeDelay from "./NodeDelay";

type Props = {
  nodes: api.Node[];
  sources: api.Source[];
  built: api.BuiltGroup[];
  user: api.Group[];
  hidden?: boolean;
  rates: Record<string, NodeSpeed>;
  selected: string | null;
  icons: Record<string, string>;
  onIcons: (icons: Record<string, string>) => void;
  onChoose: (name: string) => void;
  onEdit: (node: string) => void;
  onEditGroup: (name?: string) => void;
  onCreate: () => void;
  onAuto: () => void;
  onStatus: (status: api.Status) => void;
  onChanged: () => void;
  onMessage: (message: Message) => void;
  qdPresent?: boolean;
  qdSelected?: boolean;
  qdConnected?: boolean;
  qdLabel?: string | null;
  qdState?: qd.State | null;
  qdNodes?: qd.Node[];
  onSelectQd?: () => void;
};

/// «Группы» (Variant A): clear Auto-groups and + Create actions above a calm inset group list.
export default function GroupsView({
  nodes,
  sources,
  built,
  user,
  hidden = false,
  rates,
  selected,
  icons,
  onIcons,
  onChoose,
  onEdit,
  onEditGroup,
  onCreate,
  onAuto,
  onStatus,
  onChanged,
  onMessage,
  qdPresent = false,
  qdSelected = false,
  qdConnected = false,
  qdLabel = null,
  qdState = null,
  qdNodes = [],
  onSelectQd,
}: Props) {
  const [opened, setOpened] = useCached<string[]>("connection.groups.opened", []);

  const list = useMemo(
    () => activeFirst(entries(built, user, { sources, nodes }), qdSelected ? null : selected),
    [built, user, sources, nodes, selected, qdSelected],
  );

  const rename = async (from: string, to: string) => {
    try {
      onStatus(await api.groupsRename(from, to));
      setOpened((current) => current.map((name) => (name === from ? to : name)));
      onChanged();
    } catch (e) {
      onMessage(failure(e));
    }
  };

  const setIcon = (name: string, id: string | null) => {
    const next = { ...icons };
    if (id === null) delete next[name];
    else next[name] = id;
    onIcons(next);
  };

  const qdOpen = opened.includes("__qd__");
  const shownQdLabel = hide(qdLabel, hidden);
  const qdTitle = shownQdLabel ? `${shownQdLabel} · QD` : "QuickDive · QD";
  const qdCount = qdState?.nodes.total ?? qdNodes.length;
  const qdSubtitle = [
    "QuickDive",
    qdState?.allowExit ? "ingress + egress" : qdState ? "ingress" : null,
    qdCount > 0 ? tn(qdCount, "{n} node", "{n} nodes") : null,
  ]
    .filter(Boolean)
    .join(" · ");
  const qdActiveNode = qdState?.node ?? qdNodes.find((n) => n.selected) ?? qdNodes[0] ?? null;

  const qdRow = qdPresent && onSelectQd && (
    <div key="__qd__" data-group="__qd__" className="flex flex-col">
      <ListRow
        active={qdSelected}
        onSelect={onSelectQd}
        selectLabel={qdTitle}
        leading={<Zap className="size-4 text-(--rk-primary)" />}
        title={qdTitle}
        subtitle={qdSubtitle}
        meta={
          <span className="flex items-center gap-2">
            {qdConnected && <StatusDot tone="success" label={t("Connected")} />}
            {qdActiveNode && qdActiveNode.latencyMs !== undefined && (
              <NodeDelay node={qd.asNode(qdActiveNode)} />
            )}
          </span>
        }
        trailing={
          qdNodes.length > 0 ? (
            <IconButton
              size="sm"
              variant="ghost"
              data-rk-keep-visible="true"
              aria-expanded={qdOpen}
              onClick={() =>
                setOpened((current) =>
                  qdOpen ? current.filter((n) => n !== "__qd__") : [...current, "__qd__"],
                )
              }
              aria-label={qdOpen ? t("Fold") : t("Show nodes")}
            >
              {qdOpen ? <ChevronUp /> : <ChevronDown />}
            </IconButton>
          ) : undefined
        }
      />
      {qdOpen && qdNodes.length > 0 && (
        <MotionLayer animate className="flex flex-col gap-1.5 pb-3 pe-2 ps-7 pt-1">
          <List variant="inset">
            {qdNodes.map((item) => {
              const nodeName = hide(item.name, hidden) ?? item.name;
              return (
                <ListRow
                  key={item.id}
                  active={qdConnected && item.selected}
                  leading={<Server className="size-4 text-(--rk-fg-muted)" />}
                  title={nodeName}
                  subtitle={item.role || "ingress"}
                  meta={
                    <span className="flex items-center gap-2">
                      {!item.reachable && (
                        <Badge size="sm" variant="plain" tone="warning">
                          {t("unreachable")}
                        </Badge>
                      )}
                      {item.latencyMs !== undefined && <NodeDelay node={qd.asNode(item)} />}
                    </span>
                  }
                />
              );
            })}
          </List>
        </MotionLayer>
      )}
    </div>
  );

  return (
    <div className="flex flex-col gap-2 px-3 pb-4">
      <div className="flex flex-wrap items-center gap-2 px-2 pb-1">
        <AutoGroupsMenu onStatus={onStatus} onChanged={onChanged} onMessage={onMessage} />
        <span className="flex-1" />
        <Button size="sm" variant="soft" onClick={onCreate} leadingIcon={<Plus />}>
          {t("Create group")}
        </Button>
      </div>
      <List variant="inset">
        {qdSelected && qdRow}
        {list.map((entry) => {
          const open = opened.includes(entry.name);
          return (
            <GroupCard
              key={entry.name}
              entry={entry}
              label={groupLabel(entry, nodes)}
              icon={iconOf(entry, icons)}
              open={open}
              active={!qdSelected && selected === entry.name}
              nodes={nodes}
              rates={rates}
              selected={qdSelected ? null : selected}
              onToggle={() =>
                setOpened((current) =>
                  open ? current.filter((name) => name !== entry.name) : [...current, entry.name],
                )
              }
              onChoose={onChoose}
              onIcon={(id) => setIcon(entry.name, id)}
              onRename={entry.own ? (to) => rename(entry.name, to) : undefined}
              onManage={
                entry.own
                  ? () => onEditGroup(entry.name)
                  : entry.name === "AUTO"
                    ? onAuto
                    : undefined
              }
              onEdit={onEdit}
            />
          );
        })}
        {!qdSelected && qdRow}
      </List>
    </div>
  );
}
