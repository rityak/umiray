import { useEffect, useRef, useState } from "react";
import { t } from "./i18n";
import {
  editXrayRoutes,
  readClipboard,
  type XrayRoutesEdit,
  type XrayRoutesSummary,
} from "./v2Api";

export default function AndroidXrayRoutes({ revision, onChanged }: { revision?: number; onChanged?: () => Promise<void> }) {
  const [profiles, setProfiles] = useState<XrayRoutesSummary[]>([]);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState(false);
  const [removing, setRemoving] = useState<number>();
  const pending = useRef(false);

  useEffect(() => {
    let live = true;
    editXrayRoutes({ action: "list" })
      .then((list) => {
        if (live) setProfiles(list);
      })
      .catch(() => {
        if (live) setError(true);
      })
      .finally(() => {
        if (live) setBusy(false);
      });
    return () => {
      live = false;
    };
  }, [revision]);

  async function change(edit: XrayRoutesEdit) {
    if (pending.current) return;
    pending.current = true;
    setBusy(true);
    setRemoving(undefined);
    setError(false);
    try {
      if (edit.action === "add" || edit.action === "refresh") {
        edit.raw = (await readClipboard()).trim();
        if (!edit.raw) throw new Error();
      }
      setProfiles(await editXrayRoutes(edit));
      if (edit.action === "set_profile_rules") await onChanged?.();
    } catch {
      // Neither clipboard data nor bridge errors belong on screen.
      setError(true);
      try {
        setProfiles(await editXrayRoutes({ action: "list" }));
      } catch {}
    } finally {
      pending.current = false;
      setBusy(false);
    }
  }

  return (
    <section aria-busy={busy}>
      <div className="umm-group-label">{t("Xray JSON · routing", undefined, "ru")}</div>
      <div className="umm-setting-block">
        <div className="umm-sr-meta">
          {t(
            "Umiray rules come first, then JSON rules and the default route. Profile changes apply on the next connection. Clipboard drafts are previews.",
            undefined,
            "ru",
          )}
        </div>
        <div className="umm-chip-row">
          <button
            type="button"
            className="umm-chip-btn"
            disabled={busy}
            onClick={() => void change({ action: "add", raw: "" })}
          >
            {t("Save rules from clipboard", undefined, "ru")}
          </button>
        </div>
        {error && (
          <div role="alert" className="umm-sr-meta">
            {t("Could not update rules. Check the Xray JSON and try again.", undefined, "ru")}
          </div>
        )}
      </div>
      {profiles.map(({ id, version, enabled, total, included, balancers, node_id, name }) => (
        <div key={id}>
          <button
            type="button"
            className="umm-setting-row"
            role="switch"
            aria-checked={enabled}
            disabled={busy}
            onClick={() => void change(node_id ? { action: "set_profile_rules", node_id, version, enabled: !enabled } : { action: "toggle", id, version, enabled: !enabled })}
          >
            <div>
              <div className="umm-sr-name">{t("Use JSON rules · profile {id}", { id: name ?? id }, "ru")}</div>
              <div className="umm-sr-meta">
                {t(
                  "Rules included: {included} of {total} · Balancers: {balancers}",
                  { included, total, balancers },
                  "ru",
                )}
              </div>
            </div>
            <span className={enabled ? "umm-pill-state is-on" : "umm-pill-state"}>
              {enabled ? t("On", undefined, "ru") : t("Off", undefined, "ru")}
            </span>
          </button>
          {!node_id && <div className="umm-chip-row">
            {removing === id ? (
              <>
                <button
                  type="button"
                  className="umm-chip-btn"
                  onClick={() => setRemoving(undefined)}
                >
                  {t("Cancel", undefined, "ru")}
                </button>
                <button
                  type="button"
                  className="umm-trash-btn"
                  disabled={busy}
                  onClick={() => void change({ action: "remove", id, version })}
                >
                  {t("Delete saved rules", undefined, "ru")}
                </button>
              </>
            ) : (
              <>
                <button
                  type="button"
                  className="umm-chip-btn"
                  disabled={busy}
                  onClick={() => void change({ action: "refresh", id, version, raw: "" })}
                >
                  {t("Update from clipboard", undefined, "ru")}
                </button>
                <button
                  type="button"
                  className="umm-trash-btn"
                  disabled={busy}
                  onClick={() => setRemoving(id)}
                >
                  {t("Delete", undefined, "ru")}
                </button>
              </>
            )}
          </div>}
        </div>
      ))}
    </section>
  );
}
