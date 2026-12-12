import { useMemo, useState } from "react";
import { Button, Checkbox, Select, SlashFilter, Text } from "rootik";
import type { BuiltGroup, Group } from "../api";
import { entries, groupLabel, nodeSearchIndex, plainName } from "../connection/groups";
import NodeDelay from "../connection/NodeDelay";
import { t } from "../i18n";
import Flag from "../shell/Flag";
import { hide } from "../shell/secret";
import type { Choices } from "./groups";

type Props = {
  peers: Group[];
  built: BuiltGroup[];
  choices: Choices;
  picked: string[];
  disabled: boolean;
  onPicked: (picked: string[]) => void;
  hidden?: boolean;
  locked?: string[];
};

export default function NodeTree({
  choices,
  picked,
  disabled,
  onPicked,
  peers,
  built,
  hidden = false,
  locked = [],
}: Props) {
  const [query, filter] = useState("");
  const [group, scope] = useState("");
  const [source, select] = useState("");
  const [only, limit] = useState(false);
  const groups = useMemo(() => entries(built, peers, choices), [built, peers, choices]);
  const chosen = groups.find((g) => g.name === group);
  const names = chosen ? new Set(chosen.members) : null;
  const term = query.trim().toLowerCase();
  const index = useMemo(() => nodeSearchIndex(choices.nodes), [choices.nodes]);
  const selected = new Set(picked);
  const sources = new Map(choices.sources.map((s) => [s.id, hide(s.name, hidden)]));
  const matches = choices.nodes.filter(
    (n) =>
      n.supported &&
      (!source || source === n.source) &&
      (!names || names.has(n.name)) &&
      (!only || selected.has(n.name)) &&
      (!term || index.get(n)?.includes(term)),
  );
  const editable = matches.filter((n) => !locked.includes(n.source));
  const add = editable.filter((n) => !selected.has(n.name));
  const toggle = (items: string[], on: boolean) => {
    const next = new Set(picked);
    for (const name of items)
      if (on) next.add(name);
      else next.delete(name);
    onPicked([...next]);
  };
  if (!choices.sources.length)
    return (
      <Text tone="muted" size="xs">
        {t("No sources, so no nodes. Add a subscription or a link.")}
      </Text>
    );
  return (
    <>
      <div className="um-member-search">
        <Select
          aria-label={t("All sources")}
          value={source}
          onChange={(e) => select(e.target.value)}
        >
          <option value="">{t("All sources")}</option>
          {choices.sources.map((s) => (
            <option key={s.id} value={s.id}>
              {sources.get(s.id)}
            </option>
          ))}
        </Select>
        <Select
          aria-label={t("Copy nodes from group")}
          value={chosen?.name ?? ""}
          onChange={(e) => scope(e.target.value)}
        >
          <option value="">
            {t("All")} · {t("Groups")}
          </option>
          {groups.map((g) => (
            <option key={g.name} value={g.name}>
              {groupLabel(g, choices.nodes)}
            </option>
          ))}
        </Select>
        <Checkbox
          label={`${t("Only selected")} · ${selected.size}`}
          checked={only}
          onCheckedChange={limit}
        />
      </div>
      <div className="flex flex-wrap gap-2 items-center">
        <div className="min-w-0 grow basis-[12em]">
          <SlashFilter
            variant="inline"
            aria-label={t("Search nodes")}
            placeholder={t("Search nodes")}
            value={query}
            onValueChange={filter}
          />
        </div>
        <Button
          variant="soft"
          size="sm"
          disabled={disabled || !add.length}
          onClick={() =>
            toggle(
              add.map((n) => n.name),
              true,
            )
          }
        >
          {t("Add {n} nodes", { n: add.length })}
        </Button>
        <Button
          variant="ghost"
          size="sm"
          disabled={disabled || editable.length === add.length}
          onClick={() =>
            toggle(
              editable.map((n) => n.name),
              false,
            )
          }
        >
          {t("Remove matched")}
        </Button>
      </div>
      <fieldset aria-label={t("Group nodes")} className="um-members">
        {matches.map((n) => (
          <div key={n.name} className="um-member" data-picked={selected.has(n.name)}>
            <Checkbox
              disabled={disabled || locked.includes(n.source)}
              checked={selected.has(n.name)}
              onCheckedChange={(on) => toggle([n.name], on)}
              label={
                <span className="flex min-w-0 items-center gap-2">
                  <Flag country={n.country} />
                  <span className="truncate" title={n.name}>
                    {plainName(n.name)}
                  </span>
                </span>
              }
              description={[sources.get(n.source), n.kind].filter(Boolean).join(" · ")}
            />
            <NodeDelay node={n} />
          </div>
        ))}
        {!matches.length && <Text tone="muted">{t("No matching nodes")}</Text>}
      </fieldset>
    </>
  );
}
