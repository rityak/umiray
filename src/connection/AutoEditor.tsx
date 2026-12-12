import { useState } from "react";
import { Button, SectionHeader, Switch, Text } from "rootik";
import type * as api from "../api";
import NodeTree from "../config/NodeTree";
import { t } from "../i18n";
import { hide } from "../shell/secret";
import { inAuto } from "./groups";

type Props = {
  nodes: api.Node[];
  sources: api.Source[];
  peers: api.Group[];
  built: api.BuiltGroup[];
  hidden: boolean;
  draft: api.Exclude;
  update: (next: api.Exclude | null) => void;
  save: (next: api.Exclude) => Promise<void>;
};
export default function AutoEditor({
  nodes,
  sources,
  peers,
  built,
  hidden,
  draft,
  update,
  save,
}: Props) {
  const [saving, setSaving] = useState(false);
  const live = nodes.filter((n) => n.supported);
  const picked = live.filter((n) => inAuto(n, draft)).map((n) => n.name);
  const commit = async () => {
    setSaving(true);
    try {
      await save(draft);
      update(null);
    } catch {
      // Connection already reports the failure. Keep the draft for retry.
      setSaving(false);
    }
  };
  return (
    <div className="flex flex-col min-h-0 h-full">
      <SectionHeader
        start={<b>AUTO · {t("{n} chosen of {total}", { n: picked.length, total: live.length })}</b>}
        end={
          <div className="flex gap-2">
            <Button disabled={saving} size="sm" variant="ghost" onClick={() => update(null)}>
              {t("Cancel")}
            </Button>
            <Button
              size="sm"
              variant="primary"
              loading={saving}
              disabled={!picked.length}
              onClick={commit}
            >
              {t("Save")}
            </Button>
          </div>
        }
      />
      <div className="flex flex-col gap-3 p-3 min-h-0 overflow-auto">
        {!picked.length && <Text tone="warning">{t("Leave at least one node in AUTO")}</Text>}
        <div className="flex flex-wrap gap-3">
          {sources.map((s) => (
            <Switch
              key={s.id}
              disabled={saving}
              label={hide(s.name, hidden)}
              aria-label={t("{name} in AUTO", { name: hide(s.name, hidden) ?? "" })}
              checked={!draft.sources.includes(s.id)}
              onCheckedChange={(on) =>
                update({
                  ...draft,
                  sources: on
                    ? draft.sources.filter((id) => id !== s.id)
                    : [...draft.sources, s.id],
                })
              }
            />
          ))}
        </div>
        <NodeTree
          choices={{ nodes, sources }}
          peers={peers}
          built={built.filter((g) => g.name !== "AUTO")}
          picked={picked}
          disabled={saving}
          hidden={hidden}
          locked={draft.sources}
          onPicked={(next) => {
            // Keep exclusions for disabled sources and temporarily absent nodes.
            const excluded = new Set(draft.nodes),
              selected = new Set(next);
            for (const n of live)
              if (!draft.sources.includes(n.source)) {
                if (selected.has(n.name)) excluded.delete(n.name);
                else excluded.add(n.name);
              }
            update({ ...draft, nodes: [...excluded] });
          }}
        />
      </div>
    </div>
  );
}
