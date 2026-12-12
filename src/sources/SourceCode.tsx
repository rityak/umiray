import { useEffect } from "react";
import { EmptyState, Spinner, Text } from "rootik";
import * as api from "../api";
import type { Draft } from "../config/draft";
import Editor from "../config/Editor";
import { t, tn } from "../i18n";
import { failure, type Message } from "../shell/Banner";

type Props = {
  source: api.Source | undefined;
  hidden: boolean;
  draft: Draft | undefined;
  onDraft: (id: string, text: string) => void;
  onDisk: (id: string, text: string) => void;
  onMessage: (message: Message) => void;
};

/** Raw provider response editor inside SourceCodeDialog (clean single-frame layout). */
export default function SourceCode({ source, hidden, draft, onDraft, onDisk, onMessage }: Props) {
  const id = source?.id;

  useEffect(() => {
    if (id === undefined || hidden) return;
    api.sourcesRead(id).then(
      (disk) => onDisk(id, disk),
      (e) => onMessage(failure(e)),
    );
  }, [hidden, id, onDisk, onMessage]);

  if (source === undefined) {
    return (
      <EmptyState
        title={t("No sources")}
        description={t("Add a subscription or a link — the provider's response will show up here.")}
      />
    );
  }

  if (hidden) {
    return (
      <EmptyState
        title={t("Code hidden")}
        description={t("Turn off private mode to see the source's links and credentials.")}
      />
    );
  }

  if (draft === undefined) {
    return <Spinner label={t("Reading the source")} />;
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2">
      <div className="flex items-center justify-between gap-2 px-1">
        <Text size="xs" tone="secondary" weight="medium">
          {tn(source.nodes, "{n} node", "{n} nodes")}
        </Text>
        <Text size="xs" tone="muted">
          {source.url === null
            ? t("Your links — refreshes never overwrite them.")
            : t("Will be overwritten on the next subscription refresh.")}
        </Text>
      </div>
      <div className="min-h-0 flex-1 overflow-hidden rounded-(--rk-radius-md) border border-(--rk-hairline)">
        <Editor value={draft.text} onChange={(text) => onDraft(source.id, text)} plain />
      </div>
    </div>
  );
}
