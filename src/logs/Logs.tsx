import { ScrollText, SlidersHorizontal } from "lucide-react";
import { useMemo } from "react";
import {
  Button,
  Checkbox,
  CopyButton,
  EmptyState,
  type LogEntry,
  type LogLevel,
  LogView,
  Popover,
  SlashFilter,
} from "rootik";
import * as api from "../api";
import { useCached } from "../hooks/useCached";
import { unchanged, usePoll } from "../hooks/usePoll";
import { t } from "../i18n";
import { type Level, logSource, parseLine } from "./parse";

const LEVEL: Record<Level, LogLevel | undefined> = {
  trace: "trace",
  error: "error",
  warning: "warning",
  info: "info",
  debug: "debug",
  raw: undefined,
};
const LEVELS: LogLevel[] = ["trace", "debug", "info", "warning", "error"];

export default function Logs({ engine, hidden }: { engine: api.Engine; hidden: boolean }) {
  const [raw, setRaw] = useCached<string[]>(`logs.${engine}`, []);
  const [sources, setSources] = useCached<string[]>(`logs.${engine}.sources`, ["umiray", engine]);
  const [levels, setLevels] = useCached<LogLevel[]>(`logs.${engine}.levels.v2`, LEVELS);
  usePoll(() => {
    api.coreLogs(engine).then(unchanged(setRaw), () => {});
  }, !hidden);
  const [query, filter] = useCached<string>(`logs.${engine}.query`, "");

  const parsed = useMemo(
    () =>
      raw.map((text, index) => {
        const line = parseLine(text);
        const { source, message } = logSource(line.text, engine);
        return {
          entry: {
            id: `${index}:${text}`,
            time: line.time ?? undefined,
            message,
            level: LEVEL[line.level],
            source,
          } satisfies LogEntry,
          raw: text,
        };
      }),
    [raw, engine],
  );

  const entries = useMemo(() => parsed.map((item) => item.entry), [parsed]);
  const copyText = () => {
    const term = query.trim().toLowerCase();
    return parsed
      .filter(({ entry }) => {
        if (!sources.includes(entry.source ?? "")) return false;
        if (entry.level ? !levels.includes(entry.level) : !levels.includes("info")) return false;
        if (!term) return true;
        return [entry.message, entry.source, entry.time, entry.level]
          .filter(Boolean)
          .join(" ")
          .toLowerCase()
          .includes(term);
      })
      .map((item) => item.raw)
      .join("\n");
  };

  if (hidden) {
    return (
      <div className="px-5 py-8">
        <EmptyState
          title={t("Log hidden")}
          description={t("Turn off private mode: lines may contain node addresses and names.")}
        />
      </div>
    );
  }
  if (raw.length === 0) {
    return (
      <div className="px-5 py-8">
        <EmptyState
          icon={<ScrollText />}
          title={t("Empty")}
          description={t("The core hasn't run yet.")}
        />
      </div>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex shrink-0 flex-wrap items-center justify-end gap-2 px-5 pb-2 pt-1">
        <div className="min-w-0 grow basis-48">
          <SlashFilter
            variant="subtle"
            value={query}
            onValueChange={filter}
            aria-label={t("Search log")}
            placeholder={t("Search log")}
            clearLabel={t("Clear")}
          />
        </div>
        <Popover
          trigger={(props) => (
            <Button {...props} size="sm" variant="ghost" leadingIcon={<SlidersHorizontal />}>
              {t("Filters")}
            </Button>
          )}
        >
          <div className="flex flex-col gap-2 p-1">
            {["umiray", engine].map((source) => (
              <Checkbox
                key={source}
                label={source === "umiray" ? "Umiray" : engine}
                checked={sources.includes(source)}
                onCheckedChange={(checked) =>
                  setSources((current) =>
                    checked ? [...current, source] : current.filter((item) => item !== source),
                  )
                }
              />
            ))}
            {LEVELS.map((level) => (
              <Checkbox
                key={level}
                label={level}
                checked={levels.includes(level)}
                onCheckedChange={(checked) =>
                  setLevels((current) =>
                    checked ? [...current, level] : current.filter((item) => item !== level),
                  )
                }
              />
            ))}
          </div>
        </Popover>
        <CopyButton
          size="sm"
          variant="ghost"
          value={copyText}
          copiedLabel={t("Copied")}
          errorLabel={t("Copy failed")}
          copyingLabel={t("Copying…")}
        >
          {t("Copy log")}
        </CopyButton>
      </div>
      <div className="um-journal min-h-0 flex-1 px-2">
        <LogView
          entries={entries}
          sources={sources}
          levels={levels}
          query={query}
          maxEntries={500}
          maxHeight="100%"
          collapseLength={220}
          expandLabel={t("Show full message")}
          label={t("Core log")}
          resumeLabel={t("Follow")}
          emptyLabel={t("Empty")}
        />
      </div>
    </div>
  );
}
