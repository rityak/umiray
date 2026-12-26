import { invoke } from "@tauri-apps/api/core";
import { describe, expect, it, vi } from "vitest";
import { importClipboardNodes, previewClipboardImport, readClipboard, toCompatibilityReport } from "./v2Api";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));

describe("Отчёт совместимости из Tauri", () => {
  const payload = {
    target_engine: "sing-box" as const,
    can_activate: true,
    compatible_node_ids: ["a", "b"],
    incompatible_nodes: [{ node_id: "c", display_name: "Тест", reason: "Нет транспорта" }],
    degraded_groups: [{ group_id: "g", group_name: "Группа", original: "fallback", effective: "url-test" }],
    empty_group_ids: [],
    skipped_engine_scoped_rule_ids: ["r"],
    blocking_errors: [],
  };

  it("передаёт React числа и текст, различает группы и узлы", () => {
    const report = toCompatibilityReport(payload);
    expect(report).toMatchObject({
      compatible: true, compatible_nodes: 2, incompatible_nodes: 1, degraded_groups_count: 1,
    });
    expect(report.warnings).toEqual([
      "Группа: fallback → url-test", "Пропущено правил для других ядер: 1", "Тест: Нет транспорта",
    ]);
  });

  it("учитывает запрет активации даже при пустом списке несовместимых узлов", () => {
    const report = toCompatibilityReport({
      ...payload, can_activate: false, incompatible_nodes: [], blocking_errors: ["Пустая группа"],
    });
    expect(report.compatible).toBe(false);
    expect(report.incompatible_nodes).toBe(0);
    expect(report.warnings).toContain("Пустая группа");
  });
});

describe("Android clipboard API contracts", () => {
  it("передаёт preview payload без преобразования", async () => {
    vi.stubGlobal("window", { __TAURI_INTERNALS__: {} });
    vi.mocked(invoke).mockResolvedValueOnce({ kind: "nodes", added: 2, existing: 1 });
    await expect(previewClipboardImport("vless://secret")).resolves.toEqual({
      kind: "nodes", added: 2, existing: 1,
    });
    expect(invoke).toHaveBeenLastCalledWith("preview_clipboard_import", { rawPayload: "vless://secret" });
  });

  it("передаёт импорт с camelCase Tauri полями и поддерживает automatic read", async () => {
    vi.stubGlobal("window", { __TAURI_INTERNALS__: {} });
    vi.mocked(invoke).mockResolvedValueOnce({ snapshot: {}, added: 1, existing: 0 });
    const params = { expectedRevision: 7, sourceId: "clipboard", sourceName: "Буфер", rawPayload: "vless://secret" };
    await importClipboardNodes(params);
    expect(invoke).toHaveBeenLastCalledWith("import_clipboard_nodes", {
      expectedRevision: 7, sourceId: "clipboard", sourceName: "Буфер", rawPayload: "vless://secret",
    });
    vi.mocked(invoke).mockResolvedValueOnce("safe text");
    await expect(readClipboard({ automatic: true })).resolves.toBe("safe text");
    expect(invoke).toHaveBeenLastCalledWith("read_clipboard", { automatic: true });
  });
});
