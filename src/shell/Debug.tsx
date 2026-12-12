import { RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import {
  Badge,
  DataTable,
  EmptyState,
  Field,
  IconButton,
  KeyValue,
  SectionHeader,
  SegmentedControl,
  Surface,
  Switch,
  Text,
} from "rootik";
import * as api from "../api";
import { PlatformPreview } from "../chrome/platform";
import { t } from "../i18n";

/**
 * Отладка клиента (D-123): что он сделал сам, отдельно от вывода ядра.
 *
 * Хуки жизненного цикла (D-101) пишут по строке на шаг — фаза, шаг, время, исход — и
 * ложатся они в то же кольцо, что и вывод ядра. В «Логах» они тонут среди его строк;
 * здесь остаются только они, разобранные по столбцам.
 *
 * Рядом — состояние, которое клиент держит о себе: то, что видно командам, но не видно
 * в окне. Отдельного сбора данных нет намеренно: показываем то, что уже есть, иначе
 * отладка заводит свою правду и расходится с настоящей.
 */
export default function Debug({
  previewPlatform,
  onPlatform,
}: {
  previewPlatform: PlatformPreview;
  onPlatform: (platform: PlatformPreview) => void;
}) {
  const [steps, setSteps] = useState<Step[]>([]);
  const [state, setState] = useState<Record<string, unknown> | null>(null);
  const [live, setLive] = useState(true);

  const read = useCallback(async () => {
    const [logs, status, nodes, sources] = await Promise.all([
      api.coreLogs("mihomo").catch(() => [] as string[]),
      api.coreStatus().catch(() => null),
      api.nodesList().catch(() => []),
      api.sourcesList().catch(() => []),
    ]);
    setSteps(logs.flatMap(parse));
    setState({
      [t("Core running")]: status?.running ?? "—",
      [t("Mode")]: status?.mode ?? "—",
      [t("Port")]: status?.port ?? "—",
      [t("Restart reason")]: status?.restartReason ?? t("none"),
      [t("Administrator rights")]: status?.elevated ?? "—",
      [t("Sources")]: sources.length,
      [t("Nodes")]: nodes.length,
      [t("Unsupported nodes")]: nodes.filter((node) => !node.supported).length,
      [t("Edited nodes")]: nodes.filter((node) => node.edited).length,
    });
  }, []);

  useEffect(() => {
    read();
    if (!live) return;
    const timer = setInterval(read, 2000);
    return () => clearInterval(timer);
  }, [read, live]);

  const rows = steps.map((step, at) => ({ ...step, at }));
  return (
    <div
      data-dev="view"
      className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto pb-1 [contain:layout]"
    >
      <Surface material="surface" border radius="sm" padding="md">
        <Field
          label={t("Window controls")}
          description={t("Preview the window buttons for another operating system.")}
        >
          <SegmentedControl
            aria-label={t("Window controls preview")}
            value={previewPlatform}
            onValueChange={(value) => onPlatform(PlatformPreview.parse(value))}
            options={[
              { value: "auto", label: t("Auto") },
              { value: "windows", label: "Windows" },
              { value: "linux", label: "Linux" },
              { value: "macos", label: "macOS" },
            ]}
          />
        </Field>
      </Surface>
      <Surface material="surface" border radius="none" padding="sm" className={"um-panel"}>
        <SectionHeader
          start={
            <div className="flex min-w-0 items-center gap-2">
              <div className="min-w-0">
                <span className="font-semibold">{t("Lifecycle hooks")}</span>
                <Text as="div" tone="muted" size="xs">
                  {t("{n} steps", { n: steps.length })}
                </Text>
              </div>
            </div>
          }
          end={
            <>
              <Switch
                label={t("Follow")}
                checked={live}
                onCheckedChange={(checked) => setLive(checked)}
              />
              <IconButton variant="ghost" onClick={read} aria-label={t("Refresh")}>
                {<RefreshCw />}
              </IconButton>
            </>
          }
        />
        <div className="um-panel-body">
          {steps.length === 0 ? (
            <EmptyState
              title={t("No steps yet")}
              description={t("Steps show up when the core starts and stops — connect")}
            />
          ) : (
            <DataTable
              rows={rows}
              rowKey={(row) => String(row.at)}
              columns={[
                { id: "phase", header: t("Phase"), cell: (row) => row.phase },
                {
                  id: "id",
                  header: t("Step"),

                  cell: (row) => <span data-step={row.id}>{row.id}</span>,
                },
                { id: "spent", header: t("Time"), cell: (row) => row.spent },
                {
                  id: "outcome",
                  header: t("Outcome"),
                  cell: (row) => (
                    <Badge size="sm" tone={row.failed ? "danger" : "success"}>
                      {row.outcome}
                    </Badge>
                  ),
                },
              ]}
            />
          )}
        </div>
      </Surface>
      <Surface material="surface" border radius="none" padding="sm" className={"um-panel"}>
        <SectionHeader
          start={
            <div className="flex min-w-0 items-center gap-2">
              <div className="min-w-0">
                <span className="font-semibold">{t("Client state")}</span>
              </div>
            </div>
          }
        />
        <div className="um-panel-body">
          <div className="flex flex-col gap-2">
            {Object.entries(state ?? {})
              .map(([label, value]) => ({
                label,
                value: String(value),
              }))
              .map((item) => (
                <KeyValue key={item.label} label={item.label} value={item.value} />
              ))}
          </div>
        </div>
      </Surface>
    </div>
  );
}

type Step = { phase: string; id: string; spent: string; outcome: string; failed: boolean };

/// Строка хука: `umiray: start · config · 6 мс · ок`. Разбираем по той же разделительной
/// точке, которой её и собрали, — формат один и живёт в `app/lifecycle.rs`.
function parse(line: string): Step[] {
  const at = line.indexOf("umiray: ");
  if (at < 0) return [];
  const parts = line
    .slice(at + "umiray: ".length)
    .split("·")
    .map((part) => part.trim());
  if (parts.length < 4) return [];
  const [head, id, spent, ...rest] = parts;
  // Хвостовая кавычка — от `msg="…"` в строке ядра: строку хука оно заворачивает в свою.
  const outcome = rest.join(" · ").replace(/"\s*$/, "");
  return [
    {
      phase: head.split(/\s+/)[0],
      id,
      spent,
      outcome,
      failed: outcome.startsWith("отказ"),
    },
  ];
}
