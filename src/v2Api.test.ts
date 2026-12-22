import { describe, expect, it } from "vitest";
import { toCompatibilityReport } from "./v2Api";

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
