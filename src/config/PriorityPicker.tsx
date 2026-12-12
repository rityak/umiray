import { Select } from "rootik";
import type * as api from "../api";
import { t, tk } from "../i18n";

type Props = {
  /// Absent is medium — the document does not spell out the default (D-158).
  value: api.Priority | undefined;
  label: string;
  onChange: (priority: api.Priority | undefined) => void;
};

const LEVELS: { value: api.Priority; label: string; hint: string }[] = [
  { value: "high", label: tk("High"), hint: tk("checked right after your rules") },
  { value: "medium", label: tk("Medium"), hint: tk("checked after high") },
  { value: "low", label: tk("Low"), hint: tk("checked last, before MATCH") },
];

/**
 * Where a rule set or a ready-made set stands in the route (D-158). Your own rules are
 * always above all three levels; within a level, rule sets go before ready-made sets.
 */
export default function PriorityPicker({ value, label, onChange }: Props) {
  return (
    <Select
      aria-label={label}
      value={value ?? "medium"}
      onChange={(event) =>
        ((next) => onChange(next === "medium" ? undefined : (next as api.Priority)))(
          event.currentTarget.value,
        )
      }
    >
      {LEVELS.map((level) => ({
        value: level.value,
        label: t(level.label),
        hint: t(level.hint),
      })).map((option) => (
        <option
          key={option.value}
          value={option.value}
          title={"hint" in option ? String(option.hint ?? "") : undefined}
        >
          {option.label}
        </option>
      ))}
    </Select>
  );
}
