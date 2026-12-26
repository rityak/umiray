import { t } from "../i18n";

export const MAX_AUTO_CLIPBOARD_BYTES = 512 * 1024;

const uriRe = /^(vless|vmess|trojan|ss|hysteria2|hy2|tuic|wg):\/\//i;

export function stripLeadingFlag(text: string): string {
  return text.replace(/^[\s\u{1F1E6}-\u{1F1FF}]+/u, "").trim() || text;
}

export function detectSubscriptionInput(raw: string): {
  kind: "empty" | "url" | "uri" | "uris" | "raw";
  badge: string;
  suggestedName: string;
} {
  const trimmed = raw.trim();
  if (!trimmed) return { kind: "empty", badge: "", suggestedName: "" };
  const lines = trimmed
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length === 1 && /^https?:\/\//i.test(lines[0])) {
    let host = t("Subscription", undefined, "ru");
    try {
      host = new URL(lines[0]).hostname.replace(/^www\./, "") || t("Subscription", undefined, "ru");
    } catch {
      host = t("Subscription", undefined, "ru");
    }
    return { kind: "url", badge: t("Subscription · URL", undefined, "ru"), suggestedName: host };
  }
  const uriLines = lines.filter((l) => uriRe.test(l));
  if (uriLines.length > 0 && uriLines.length === lines.length) {
    if (uriLines.length === 1) {
      const m = uriLines[0].match(uriRe);
      const proto = (m?.[1] ?? "VPN").toUpperCase().replace("HY2", "HYSTERIA2");
      let suggested = proto;
      const hashIdx = uriLines[0].lastIndexOf("#");
      if (hashIdx > 0 && hashIdx + 1 < uriLines[0].length) {
        try {
          const decoded = stripLeadingFlag(
            decodeURIComponent(uriLines[0].slice(hashIdx + 1)).trim(),
          );
          if (decoded) suggested = decoded;
        } catch {
          // keep proto fallback
        }
      }
      return {
        kind: "uri",
        badge: t("{protocol} · link", { protocol: proto }, "ru"),
        suggestedName: suggested,
      };
    }
    return {
      kind: "uris",
      badge: t("Links: {count}", { count: uriLines.length }, "ru"),
      suggestedName: t("Imported links", undefined, "ru"),
    };
  }
  return {
    kind: "raw",
    badge: t("Configuration / list", undefined, "ru"),
    suggestedName: t("Subscription", undefined, "ru"),
  };
}

type ClipboardPayload = ReturnType<typeof detectSubscriptionInput>;

export function detectClipboardPayload(raw: string): ClipboardPayload | null {
  if (
    raw.length > MAX_AUTO_CLIPBOARD_BYTES ||
    new TextEncoder().encode(raw).byteLength > MAX_AUTO_CLIPBOARD_BYTES
  )
    return null;
  const text = raw.trim();
  const detected = detectSubscriptionInput(text);
  switch (detected.kind) {
    case "empty":
      return null;
    case "url":
      try {
        return /\s/.test(text) || !new URL(text).hostname ? null : detected;
      } catch {
        return null;
      }
    case "uri":
    case "uris":
      return detected;
    case "raw": {
      if (/^\s*proxies\s*:/m.test(text)) return detected;
      if (text.startsWith("{")) {
        try {
          const value = JSON.parse(text);
          return Array.isArray(value?.outbounds) || Array.isArray(value?.endpoints) ||
            (value?.protocol === "wireguard" && typeof value?.settings === "object")
            ? detected
            : null;
        } catch {
          return null;
        }
      }
      const base64 = text.replace(/\s/g, "");
      if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(base64)) return null;
      try {
        const decoded = atob(base64.replace(/-/g, "+").replace(/_/g, "/"));
        const lines = decoded
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean);
        return lines.length > 0 && lines.every((line) => uriRe.test(line)) ? detected : null;
      } catch {
        return null;
      }
    }
  }
}

export async function clipboardPayloadHash(raw: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}
