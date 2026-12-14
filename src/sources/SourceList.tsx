import { Plus, Rss } from "lucide-react";
import { useCallback, useState } from "react";
import { Button, EmptyState, List, Text } from "rootik";
import * as api from "../api";
import type { Drafts } from "../config/draft";
import { useNow } from "../hooks/useNow";
import { t } from "../i18n";
import type * as qd from "../qd/api";
import QdSourceRow from "../qd/QdSourceRow";
import { useAppearance } from "../settings/AppearanceProvider";
import { failure, type Message, notice } from "../shell/Banner";
import AddMenu, { type AddKind } from "./AddMenu";
import SourceCard from "./SourceCard";
import SourceCodeDialog from "./SourceCodeDialog";

type Props = {
  sources: api.Source[];
  nodes: api.Node[];
  hidden: boolean;
  schedule: api.Refresh;
  drafts: Drafts;
  onDraft: (id: string, text: string) => void;
  onDisk: (id: string, text: string) => void;
  onChanged: () => Promise<void>;
  onAdd: (kind: AddKind) => void;
  onMessage: (message: Message) => void;
  qdPresent?: boolean;
  qdStatus?: qd.Status | null;
  qdError?: string | null;
  qdChecking?: boolean;
  qdLabel?: string | null;
  onQdChanged?: () => void;
  onQdResolvePending?: (action: "keep" | "replace" | "retry") => Promise<void>;
};

function nextRefresh(sources: api.Source[], schedule: api.Refresh, now: number): string {
  if (schedule.everyMinutes <= 0) return t("automatic refresh is off");
  const due = sources
    .map((source) => (source.updated ?? 0) + schedule.everyMinutes * 60)
    .sort((a, b) => a - b)[0];
  if (due === undefined) return t("no subscriptions to refresh");
  const left = Math.round((due * 1000 - now) / 60000);
  if (left <= 0) return t("next refresh is due now");
  if (left < 60) return t("next refresh in {n} min", { n: left });
  return t("next refresh in {hours} h {minutes} min", {
    hours: Math.floor(left / 60),
    minutes: left % 60,
  });
}

export default function SourceList({
  sources,
  nodes,
  hidden,
  schedule,
  drafts,
  onDraft,
  onDisk,
  onChanged,
  onAdd,
  onMessage,
  qdPresent = false,
  qdStatus = null,
  qdError = null,
  qdChecking = false,
  qdLabel = null,
  onQdChanged,
  onQdResolvePending,
}: Props) {
  const { value: appearance } = useAppearance();
  const [busy, setBusy] = useState<string | null>(null);
  const [opened, setOpened] = useState<string | null>(null);
  const [coding, setCoding] = useState<string | null>(null);
  const now = useNow(30_000);

  const act = useCallback(
    async (id: string, run: () => Promise<Message | null>) => {
      setBusy(id);
      try {
        const message = await run();
        await onChanged();
        if (message) onMessage(message);
      } catch (e) {
        onMessage(failure(e));
      } finally {
        setBusy(null);
      }
    },
    [onChanged, onMessage],
  );

  const refresh = (id: string) =>
    act(id, async () => {
      const result = await api.sourcesRefresh(id);
      return notice(api.importSummary(result), result.notices);
    });
  const dropNode = (id: string, node: string) =>
    act(id, async () => {
      await api.nodesDelete(id, node);
      return null;
    });
  const remove = (id: string) =>
    act(id, async () => {
      const warning = await api.sourcesDelete(id);
      return warning ? notice(warning) : null;
    });

  const code = sources.find((source) => source.id === coding);

  return (
    <>
      <div className="flex flex-col gap-2 px-3 pb-6">
        <div className="flex shrink-0 flex-wrap items-center gap-2 px-2 pb-1">
          <Text tone="muted" size="xs">
            {nextRefresh(
              sources.filter((source) => source.url !== null),
              schedule,
              now,
            )}
          </Text>
          <span className="flex-1" />
          <AddMenu
            onPick={onAdd}
            trigger={
              <Button size="sm" variant="soft" leadingIcon={<Plus />}>
                {t("Add source")}
              </Button>
            }
          />
        </div>
        {sources.length === 0 && !qdPresent ? (
          <EmptyState
            icon={<Rss />}
            title={t("No sources")}
            action={
              <AddMenu
                onPick={onAdd}
                trigger={<Button variant="primary">{t("Add source")}</Button>}
              />
            }
            description={t("Add a subscription, a file or a custom node.")}
          />
        ) : (
          <List variant="inset">
            {sources.map((item) => (
              <SourceCard
                key={item.id}
                source={item}
                hidden={hidden}
                nodes={nodes.filter((node) => node.source === item.id)}
                open={opened === item.id}
                busy={busy === item.id}
                onToggle={() => setOpened(opened === item.id ? null : item.id)}
                onRefresh={() => refresh(item.id)}
                onRemove={() => remove(item.id)}
                onDropNode={(node) => dropNode(item.id, node)}
                onCode={appearance.developerMode ? () => setCoding(item.id) : undefined}
              />
            ))}
            {qdPresent && (
              <QdSourceRow
                status={qdStatus}
                error={qdError}
                checking={qdChecking}
                label={qdLabel}
                hidden={hidden}
                onChanged={() => {
                  onQdChanged?.();
                  void onChanged();
                }}
                onRetry={onQdChanged}
                onResolvePending={onQdResolvePending}
                onAdd={onAdd}
                onMessage={onMessage}
              />
            )}
          </List>
        )}
      </div>
      {code && (
        <SourceCodeDialog
          source={code}
          hidden={hidden}
          drafts={drafts}
          onDraft={onDraft}
          onDisk={onDisk}
          onChanged={onChanged}
          onMessage={onMessage}
          onClose={() => setCoding(null)}
        />
      )}
    </>
  );
}
