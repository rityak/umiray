import { expect, it } from "vitest";
import { diffSnapshots } from "./snapshotSync";
import { initialSnapshot } from "./v2Api";

it("распознаёт одинаковую ревизию после сериализации IPC", async () => {
  const s = { ...await initialSnapshot(), revision: 5 };
  expect(diffSnapshots(s, { ...structuredClone(s), revision: { 0: 5 } }).changed).toBe(false);
  expect(diffSnapshots(s, { ...s, revision: 6 }).revision).toBe(true);
});

it("замечает изменения без записи в профиль", async () => {
  const s = await initialSnapshot();
  expect(diffSnapshots(s, { ...s, mcp_enabled: !s.mcp_enabled }).mcp).toBe(true);
  expect(diffSnapshots(s, { ...s, connection: { state: "error", message: "test" } }).connection).toBe(true);
  expect(diffSnapshots(s, { ...s, active_target: { kind: "node", node_id: "external" } }).target).toBe(true);
});
