import { describe, expect, it } from "vitest";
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

  it("hashes the original text with SHA-256", async () => {
    expect(await clipboardPayloadHash("abc")).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
  });
});
