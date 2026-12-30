import { describe, expect, it, vi } from "vitest";
import {
  clipboardPayloadHash,
  detectClipboardPayload,
  MAX_AUTO_CLIPBOARD_BYTES,
} from "./clipboardDetect";

describe("Clipboard payload detection", () => {
  it.each(["http", "https"])("detects %s URLs with surrounding whitespace", (scheme) => {
    expect(detectClipboardPayload(` ${scheme}://www.example.org/sub?a=b \n`)).toMatchObject({
      kind: "url",
      suggestedName: "example.org",
    });
  });

  it.each(["vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic", "wg"])(
    "recognizes %s URI candidates",
    (scheme) => {
      expect(detectClipboardPayload(`${scheme}://example.org#My%20Server`)).toMatchObject({
        kind: "uri",
        suggestedName: "My Server",
      });
    },
  );

  it("detects a node list and its Base64 representation", () => {
    const list = "vless://example.org\r\n\r\nss://example.net";
    expect(detectClipboardPayload(list)?.kind).toBe("uris");
    const base64 = btoa(list).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
    expect(detectClipboardPayload(base64)?.kind).toBe("raw");
  });

  it.each([
    "proxies:\n  - name: test",
    '{"outbounds":[{"type":"vless"}]}',
    '{"endpoints":[{"type":"wireguard","peers":[]}]}',
    '{"protocol":"wireguard","settings":{"peers":[]}}',
  ])("recognizes configuration fragments", (fragment) =>
    expect(detectClipboardPayload(fragment)?.kind).toBe("raw"),
  );

  it.each([
    "",
    "Plain text",
    "https://",
    "https://example.org https://example.net",
    "https://example.org\nhttps://example.net",
    "vless://example.org\nplain text",
    '{"other":[]}',
    btoa("ordinary content"),
  ])("ignores unsupported text", (raw) => {
    expect(detectClipboardPayload(raw)).toBeNull();
  });

  it("enforces the UTF-8 byte limit before detection", () => {
    const prefix = "https://example.org/";
    const body = "é".repeat((MAX_AUTO_CLIPBOARD_BYTES - prefix.length) / 2);
    expect(detectClipboardPayload(prefix + body)?.kind).toBe("url");
    expect(detectClipboardPayload(prefix + body + "é")).toBeNull();
    expect(detectClipboardPayload(" ".repeat(MAX_AUTO_CLIPBOARD_BYTES) + prefix)).toBeNull();
  });

  it("scans YAML keys within each line", () => {
    expect(detectClipboardPayload("name: sample\n  proxies :\n  - name: test")).toMatchObject({
      kind: "raw", configType: "Clash YAML",
    });
    expect(detectClipboardPayload("name: sample\nproxies\n: value")).toBeNull();
    expect(detectClipboardPayload("name: sample\n" + "  \n".repeat(100_000))).toBeNull();
  });

  it.each([
    ["", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
    ["abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"],
    ["🧪é", "a19eea55cd25cc33a9fbf6e28ca015e9199202daee7f03b4e76fe6b0f0868710"],
    ["a".repeat(56), "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"],
    ["a".repeat(1000), "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"],
  ])("returns identical SHA-256 with and without Web Crypto", async (raw, expected) => {
    expect(await clipboardPayloadHash(raw)).toBe(expected);
    vi.stubGlobal("crypto", undefined);
    try {
      expect(await clipboardPayloadHash(raw)).toBe(expected);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("falls back to SHA-256 if the Web Crypto digest rejects", async () => {
    const digest = vi.fn().mockRejectedValue(new Error("digest unavailable"));
    vi.stubGlobal("crypto", { subtle: { digest } });
    try {
      expect(await clipboardPayloadHash("abc")).toBe(
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
      );
      expect(digest).toHaveBeenCalledExactlyOnceWith("SHA-256", new TextEncoder().encode("abc"));
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
