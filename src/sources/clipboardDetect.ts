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

type ClipboardPayload = ReturnType<typeof detectSubscriptionInput> & { configType?: string };

function uriListType(lines: string[]): string {
  const protocols = new Set(lines.map((line) =>
    line.match(uriRe)?.[1].toUpperCase().replace(/^HY2$/, "HYSTERIA2"),
  ));
  const [protocol] = protocols;
  return protocols.size === 1 && protocol ? protocol : t("VPN links", undefined, "ru");
}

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
      return { ...detected, configType: uriListType(text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean)) };
    case "raw": {
      if (/^[ \t]*proxies[ \t]*:/m.test(text)) return { ...detected, configType: "Clash YAML" };
      if (text.startsWith("{")) {
        try {
          const value = JSON.parse(text);
          if (value?.protocol === "wireguard" && typeof value?.settings === "object") {
            return { ...detected, configType: "WIREGUARD" };
          }
          return Array.isArray(value?.outbounds) || Array.isArray(value?.endpoints)
            ? { ...detected, configType: "JSON" }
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
        return lines.length > 0 && lines.every((line) => uriRe.test(line))
          ? { ...detected, configType: uriListType(lines) }
          : null;
      } catch {
        return null;
      }
    }
  }
}

export async function clipboardPayloadHash(raw: string): Promise<string> {
  const bytes = new TextEncoder().encode(raw);
  if (typeof globalThis.crypto?.subtle?.digest === "function") {
    try {
      const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
      return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
    } catch {
      // jsdom and restricted WebViews can expose subtle without a usable digest.
    }
  }
  return sha256Hex(bytes);
}

// SHA-256 compression and padding as defined in FIPS 180-4.
const sha256Constants = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotateRight(word: number, bits: number): number {
  return (word >>> bits) | (word << (32 - bits));
}

function sha256Hex(bytes: Uint8Array): string {
  const padded = new Uint8Array(Math.ceil((bytes.length + 9) / 64) * 64);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const blocks = new DataView(padded.buffer);
  const bitLength = bytes.length * 8;
  blocks.setUint32(padded.length - 8, Math.floor(bitLength / 0x100000000));
  blocks.setUint32(padded.length - 4, bitLength);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const words = new Uint32Array(64);
  for (let offset = 0; offset < padded.length; offset += 64) {
    for (let i = 0; i < 16; i++) words[i] = blocks.getUint32(offset + i * 4);
    for (let i = 16; i < 64; i++) {
      const first = words[i - 15];
      const second = words[i - 2];
      const sigma0 = rotateRight(first, 7) ^ rotateRight(first, 18) ^ (first >>> 3);
      const sigma1 = rotateRight(second, 17) ^ rotateRight(second, 19) ^ (second >>> 10);
      words[i] = words[i - 16] + sigma0 + words[i - 7] + sigma1;
    }

    let a = h0, b = h1, c = h2, d = h3;
    let e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const sum0 = rotateRight(a, 2) ^ rotateRight(a, 13) ^ rotateRight(a, 22);
      const sum1 = rotateRight(e, 6) ^ rotateRight(e, 11) ^ rotateRight(e, 25);
      const choice = (e & f) ^ (~e & g);
      const majority = (a & b) ^ (a & c) ^ (b & c);
      const temp = h + sum1 + choice + sha256Constants[i] + words[i];
      h = g;
      g = f;
      f = e;
      e = (d + temp) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp + sum0 + majority) >>> 0;
    }
    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map((word) => word.toString(16).padStart(8, "0")).join("");
}
