import { expect, it } from "vitest";
import { formatProbeRate, surveySummary } from "./smartSurvey";

it("различает проверенные, допущенные и ещё не проверенные узлы", () => {
  const ready = { admitted: true, last_outcome: "ready" } as const;
  const nodes = Array.from({ length: 24 }, () => ready);
  expect(surveySummary(nodes)).toEqual({ checked: 24, total: 24, admitted: 24 });
  expect(surveySummary([...nodes.slice(0, 3), { admitted: false, last_outcome: "incomplete" },
    { admitted: false, last_outcome: null }])).toEqual({ checked: 4, total: 5, admitted: 3 });
});

it("не округляет медленную передачу до нуля", () => {
  expect(formatProbeRate(18)).toBe("≈ 18 кбит/с");
  expect(formatProbeRate(131072)).toBe("≈ 131,1 Мбит/с");
});
