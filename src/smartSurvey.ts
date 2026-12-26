import { t } from "./i18n";
import type { SmartNodeView } from "./v2Api";

export function formatProbeRate(kbps: number): string {
  return kbps < 1000
    ? t("≈ {rate} kbps", { rate: kbps }, "ru")
    : t("≈ {rate} Mbps", { rate: (kbps / 1000).toFixed(1).replace(".", ",") }, "ru");
}

// Считаем только результаты текущего снимка. Допуск определяет Rust.
export function surveySummary(nodes: Pick<SmartNodeView, "admitted" | "last_outcome">[]) {
  const checked = nodes.filter((n) => n.last_outcome !== null).length;
  return { checked, total: nodes.length, admitted: nodes.filter((n) => n.admitted).length };
}
