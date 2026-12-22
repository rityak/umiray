import { ArrowRight, Code2, RotateCcw, Save } from "lucide-react";
import { lazy, Suspense, useEffect, useMemo, useState } from "react";
import { type Changes, diffManual, type ManualConfig, readManual, setManual, type Scalar } from "./manualDiff";
import { type EngineKind, inspectManual } from "./v2Api";

const CodeMirror = lazy(() => import("./config/CodeMirror"));
export const manualEngines = ["mihomo", "miray", "sing-box"] as const;
export type ManualEngine = (typeof manualEngines)[number];
export type Draft = { config: ManualConfig; text: string };
export type Drafts = Partial<Record<ManualEngine, Draft>>;
type Loaded = Partial<Record<ManualEngine, ManualConfig | string>>;
const names = { mihomo: "Mihomo", miray: "Miray", "sing-box": "sing-box" };
const format = (value: unknown) => value === undefined ? "нет" : String(value);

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
      <strong>Ручные изменения</strong>
      <small>Редактор открывает конфигурацию из сохранённых настроек. Правки действуют только для выбранного ядра.</small>
      {manualEngines.map(engine => {
        const config = loaded[engine];
        const entries = typeof config === "object" ? Object.entries(config.overrides) : [];
        return (
          <button type="button" key={engine} onClick={() => open(engine)}>
            <Code2 size={16} />
            <span>
              <strong>{names[engine]}{drafts[engine] && " · черновик"}</strong>
              {typeof config === "object" && entries.length ? entries.map(([path, value]) => (
                <small key={path}>{path} · {readManual(config.base, path) === undefined ? "только вручную" : format(readManual(config.base, path))} → {format(value)}</small>
              )) : <small>{!config ? "Загрузка…" : typeof config === "string" ? "Предпросмотр недоступен" : "По настройкам клиента"}</small>}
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
  if (!config) return <p role="status">{typeof current === "string" ? current : "Подготовка конфигурации…"}</p>;
  const stale = config.revision !== revision || (typeof current === "object" && current.revision !== config.revision);
  const count = Object.keys(result.changes).length;
  function edit(value: string) {
    if (!busy && config) change(value === original ? undefined : { config, text: value });
  }
  return (
    <div className="um-editor">
      <div className="um-editor-bar">
        <strong>{names[engine]} · JSON</strong>
        <span>Секреты скрыты</span>
        <button type="button" disabled={!draft || busy} onClick={() => change()}>
          <RotateCcw size={13} /> Отменить правки
        </button>
        <button type="button" disabled={!count || stale || busy} onClick={() => apply(config, result.changes)}>
          <Save size={13} /> {busy ? "Применение…" : live === engine ? "Проверить и применить" : "Сохранить"}{count ? ` (${count})` : ""}
        </button>
      </div>
      <div className="um-editor-work">
        <div className="um-code">
          <Suspense fallback="Загрузка редактора…">
            <CodeMirror key={engine} language="json" value={text} readOnly={busy} onChange={edit} />
          </Suspense>
        </div>
        <div className="um-paths um-scroll">
          <strong>Доступные параметры</strong>
          {Object.entries(config.allowed).map(([path, values]) => {
            const base = readManual(config.base, path) as Scalar | undefined;
            const saved = readManual(config.effective, path);
            const pinned = Object.hasOwn(config.overrides, path) && saved === base && !Object.hasOwn(result.changes, path);
            const next = Object.hasOwn(result.changes, path) ? result.changes[path] ?? base : saved;
            return (
              <label key={path}>
                <span>{path}{Object.hasOwn(result.changes, path) && " •"}</span>
                <small>{base === undefined ? "Только вручную" : `Клиент · ${format(base)}`}</small>
                {Object.hasOwn(config.overrides, path) && <small>Вручную · {format(saved)}</small>}
                <select aria-label={path} disabled={busy || !!result.error} value={pinned ? "pinned" : next === base ? "" : JSON.stringify(next)}
                  onChange={event => edit(setManual(text, path, event.target.value ? JSON.parse(event.target.value) : pinned ? undefined : base))}>
                  {pinned && <option value="pinned" disabled>{format(saved)} · вручную</option>}
                  <option value="">Как в клиенте</option>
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
        {result.error || (stale ? "Профиль изменён. Скопируйте нужные правки, отмените черновик и откройте «Сеть» для обновления." :
          live === engine ? "При ошибке запуска или проверки 32 КиБ служба вернёт предыдущую конфигурацию." :
          "Ядро не запущено. При сохранении проверяется только сборка конфигурации.")}
      </small>
    </div>
  );
}
