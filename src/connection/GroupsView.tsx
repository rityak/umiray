import { Plus } from "lucide-react";
import { useMemo } from "react";
import { Button, List } from "rootik";
import * as api from "../api";
import { useCached } from "../hooks/useCached";
import type { NodeSpeed } from "../hooks/useTraffic";
import { t } from "../i18n";
import { failure, type Message } from "../shell/Banner";
import AutoGroupsMenu from "./AutoGroupsMenu";
import GroupCard from "./GroupCard";
import { activeFirst, entries, groupLabel, iconOf } from "./groups";

type Props = {
  nodes: api.Node[];
  sources: api.Source[];
  built: api.BuiltGroup[];
  user: api.Group[];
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
};

/// «Группы» (Variant A): clear Auto-groups and + Create actions above a calm inset group list.
export default function GroupsView({
  nodes,
  sources,
  built,
  user,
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
}: Props) {
  const [opened, setOpened] = useCached<string[]>("connection.groups.opened", []);

  const list = useMemo(
    () => activeFirst(entries(built, user, { sources, nodes }), selected),
    [built, user, sources, nodes, selected],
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
        {list.map((entry) => {
          const open = opened.includes(entry.name);
          return (
            <GroupCard
              key={entry.name}
              entry={entry}
              label={groupLabel(entry, nodes)}
              icon={iconOf(entry, icons)}
              open={open}
              active={selected === entry.name}
              nodes={nodes}
              rates={rates}
              selected={selected}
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
      </List>
    </div>
  );
}
