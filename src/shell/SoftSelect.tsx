import { Select } from "rootik";

export type SelectItem = {
  value: string;
  label: string;
  disabled?: boolean;
};

type Props = {
  value: string;
  options: readonly SelectItem[];
  onValueChange: (value: string) => void;
  ariaLabel: string;
  disabled?: boolean;
  size?: "xs" | "sm";
  className?: string;
};

/// Combines context and visible selected value so custom select triggers satisfy
/// WCAG 2.5.3 (label-in-name) for both screen readers and voice control (T-199 #18).
export function selectAccessibleName(ariaLabel: string, selectedLabel?: string): string {
  if (!selectedLabel) return ariaLabel;
  if (ariaLabel.toLowerCase().includes(selectedLabel.toLowerCase())) return ariaLabel;
  return `${ariaLabel}: ${selectedLabel}`;
}

/** Compact soft `<Select>` helper delegating to Rootik 2.2's custom themed select popup. */
export default function SoftSelect({
  value,
  options,
  onValueChange,
  ariaLabel,
  disabled,
  className,
}: Props) {
  const selected = options.find((item) => item.value === value)?.label;
  return (
    <Select
      variant="soft"
      fitContent
      size="sm"
      disabled={disabled}
      aria-label={selectAccessibleName(ariaLabel, selected)}
      value={value}
      onChange={(event) => onValueChange(event.currentTarget.value)}
      wrapperClassName={className}
    >
      {options.map((item) => (
        <option key={item.value} value={item.value} disabled={item.disabled}>
          {item.label}
        </option>
      ))}
    </Select>
  );
}
