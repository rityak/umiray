import { useState } from "react";
import { t } from "./i18n";
import { compareSmartService, type MobileSmartSettings, type ServiceMeasurement } from "./v2Api";
import type { SmartPoolItem } from "./mobileSmartRestore";

const services = [
  ["telegram", "Telegram", "check_telegram"],
  ["youtube", "YouTube", "check_youtube"],
  ["instagram", "Instagram", "check_instagram"],
  ["open-ai", "OpenAI", "check_openai"],
  ["cloudflare", "Cloudflare", "check_cloudflare"],
] as const;

function describe(sample: ServiceMeasurement) {
  return sample.ok
    ? t("response in {ms} ms", { ms: sample.ms }, "ru")
    : t("check failed", undefined, "ru");
}

export function SmartComparison({
  settings,
  active,
  reserve,
}: {
  settings: MobileSmartSettings;
  active: Pick<SmartPoolItem, "id" | "name">;
  reserve: Pick<SmartPoolItem, "id" | "name">;
}) {
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState("");
  async function compare(service: string, label: string) {
    setPending(true);
    setMessage(t("Checking {service}…", { service: label }, "ru"));
    try {
      const result = await compareSmartService(service, active.id, reserve.id);
      setMessage(
        t(
          "{service} · Primary — {primary}. Reserve — {reserve}.",
          {
            service: label,
            primary: describe(result.active),
            reserve: describe(result.reserve),
          },
          "ru",
        ),
      );
    } catch (error) {
      setMessage(
        error === "comparison_denied"
          ? t("Smart is busy or has reached its traffic limit. Try again later.", undefined, "ru")
          : t("Comparison interrupted. Check your connection and try again.", undefined, "ru"),
      );
    } finally {
      setPending(false);
    }
  }
  return (
    <div className="umm-setting-block">
      <div className="umm-sr-name">{t("Compare without switching", undefined, "ru")}</div>
      <div className="umm-sr-meta" style={{ overflowWrap: "anywhere" }}>
        {t(
          "Primary — {primary}. Reserve — {reserve}. Select a service to run one check.",
          {
            primary: active.name,
            reserve: reserve.name,
          },
          "ru",
        )}
      </div>
      <div className="umm-chip-row">
        {services
          .filter(([, , key]) => settings[key])
          .map(([id, label]) => (
            <button
              type="button"
              className="umm-chip-btn"
              disabled={pending}
              key={id}
              aria-label={t("Compare {service}", { service: label }, "ru")}
              onClick={() => void compare(id, label)}
            >
              {label}
            </button>
          ))}
      </div>
      <div role="status" className="umm-sr-meta">
        {message}
      </div>
    </div>
  );
}
