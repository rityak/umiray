import { ArrowRight, Code2, RotateCcw, Save } from "lucide-react";
import { lazy, Suspense, useEffect, useMemo, useState } from "react";
import { t } from "./i18n";
import { type Changes, diffManual, type ManualConfig, readManual, setManual, type Scalar } from "./manualDiff";
import { type EngineKind, inspectManual } from "./v2Api";

const CodeMirror = lazy(() => import("./config/CodeMirror"));
export const manualEngines = ["mihomo", "miray", "sing-box"] as const;
export type ManualEngine = (typeof manualEngines)[number];
export type Draft = { config: ManualConfig; text: string };
export type Drafts = Partial<Record<ManualEngine, Draft>>;
type Loaded = Partial<Record<ManualEngine, ManualConfig | string>>;
const names = { mihomo: "Mihomo", miray: "Miray", "sing-box": "sing-box" };
const format = (value: unknown) => value === undefined ? t("none", undefined, "ru") : String(value);

export function useManualConfigs(enabled: boolean, revision: number) {
  const [loaded, setLoaded] = useState<Loaded>({});
  useEffect(() => {
    if (!enabled) return;
    let active = true;
    setLoaded({});
    for (const engine of manualEngines) {
      inspectManual(engine)
        .then(config => {
          if (active) setLoaded(prev => ({ ...prev, [engine]: config }));
        })
        .catch(error => {
          if (active) setLoaded(prev => ({ ...prev, [engine]: String(error) }));
        });
    }
    return () => { active = false; };
  }, [enabled, revision]);
  return loaded;
}

export function ManualSummary({ loaded, open, drafts }: {
  loaded: Loaded;
  open: (engine: ManualEngine) => void;
  drafts: Drafts;
}) {
  return (
    <div className="um-manual-list">
      <strong>{t("Manual overrides", undefined, "ru")}</strong>
      <small>{t("The editor opens configuration from saved settings. Edits apply only to the selected core.", undefined, "ru")}</small>
      {manualEngines.map(engine => {
        const config = loaded[engine];
        const entries = typeof config === "object" ? Object.entries(config.overrides) : [];
        return (
          <button type="button" key={engine} onClick={() => open(engine)}>
            <Code2 size={16} />
            <span>
              <strong>{names[engine]}{drafts[engine] && ` · ${t("draft", undefined, "ru")}`}</strong>
              {typeof config === "object" && entries.length ? entries.map(([path, value]) => (
                <small key={path}>{path} · {readManual(config.base, path) === undefined ? t("manual only", undefined, "ru") : format(readManual(config.base, path))} → {format(value)}</small>
              )) : <small>{!config ? t("Loading…", undefined, "ru") : typeof config === "string" ? t("Preview unavailable", undefined, "ru") : t("From client settings", undefined, "ru")}</small>}
            </span>
            <ArrowRight size={14} />
          </button>
        );
      })}
    </div>
  );
}

export function ManualEditor({ engine, loaded, draft, change, apply, busy, live, revision }: {
  engine: ManualEngine;
  loaded: Loaded;
  draft?: Draft;
  change: (draft?: Draft) => void;
  apply: (config: ManualConfig, changes: Changes) => void;
  busy: boolean;
  live: EngineKind | null;
  revision: number;
}) {
  const current = loaded[engine];
  const config = draft?.config ?? (typeof current === "object" ? current : undefined);
  const original = useMemo(() => JSON.stringify(config?.effective, null, 2), [config]);
  const text = draft?.text ?? original;
  const result = useMemo(() => {
    try {
      return { changes: config && draft ? diffManual(config, text) : {}, error: "" };
    } catch (error) {
      return { changes: {}, error: error instanceof Error ? error.message : String(error) };
    }
  }, [config, draft, text]);
  if (!config) return <p role="status">{typeof current === "string" ? current : t("Preparing configuration…", undefined, "ru")}</p>;
  const stale = config.revision !== revision || (typeof current === "object" && current.revision !== config.revision);
  const count = Object.keys(result.changes).length;
  function edit(value: string) {
    if (!busy && config) change(value === original ? undefined : { config, text: value });
  }
  return (
    <div className="um-editor">
      <div className="um-editor-bar">
        <strong>{names[engine]} · JSON</strong>
        <span>{t("Secrets hidden", undefined, "ru")}</span>
        <button type="button" disabled={!draft || busy} onClick={() => change()}>
          <RotateCcw size={13} /> {t("Discard edits", undefined, "ru")}
        </button>
        <button type="button" disabled={!count || stale || busy} onClick={() => apply(config, result.changes)}>
          <Save size={13} /> {busy ? t("Applying…", undefined, "ru") : live === engine ? t("Verify and apply", undefined, "ru") : t("Save", undefined, "ru")}{count ? ` (${count})` : ""}
        </button>
      </div>
      <div className="um-editor-work">
        <div className="um-code">
          <Suspense fallback={t("Loading editor…", undefined, "ru")}>
            <CodeMirror key={engine} language="json" value={text} readOnly={busy} onChange={edit} />
          </Suspense>
        </div>
        <div className="um-paths um-scroll">
          <strong>{t("Available parameters", undefined, "ru")}</strong>
          {Object.entries(config.allowed).map(([path, values]) => {
            const base = readManual(config.base, path) as Scalar | undefined;
            const saved = readManual(config.effective, path);
            const pinned = Object.hasOwn(config.overrides, path) && saved === base && !Object.hasOwn(result.changes, path);
            const next = Object.hasOwn(result.changes, path) ? result.changes[path] ?? base : saved;
            return (
              <label key={path}>
                <span>{path}{Object.hasOwn(result.changes, path) && " •"}</span>
                <small>{base === undefined ? t("Manual only", undefined, "ru") : t("Client · {value}", { value: format(base) }, "ru")}</small>
                {Object.hasOwn(config.overrides, path) && <small>{t("Manual · {value}", { value: format(saved) }, "ru")}</small>}
                <select aria-label={path} disabled={busy || !!result.error} value={pinned ? "pinned" : next === base ? "" : JSON.stringify(next)}
                  onChange={event => edit(setManual(text, path, event.target.value ? JSON.parse(event.target.value) : pinned ? undefined : base))}>
                  {pinned && <option value="pinned" disabled>{format(saved)} · {t("manual", undefined, "ru")}</option>}
                  <option value="">{t("Same as client", undefined, "ru")}</option>
                  {values.filter(value => value !== base).map(value => (
                    <option key={String(value)} value={JSON.stringify(value)}>{String(value)}</option>
                  ))}
                </select>
              </label>
            );
          })}
        </div>
      </div>
      <small role="status" className={result.error || stale ? "um-invalid" : ""}>
        {result.error || (stale ? t("Profile changed. Copy your edits, discard the draft, and open Network to refresh.", undefined, "ru") :
          live === engine ? t("If startup or the 32 KiB check fails, the service restores the previous configuration.", undefined, "ru") :
          t("Core is not running. Saving only checks configuration generation.", undefined, "ru"))}
      </small>
    </div>
  );
}
