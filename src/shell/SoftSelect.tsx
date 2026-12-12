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

/** Compact soft `<Select>` helper delegating to Rootik 2.2's custom themed select popup. */
export default function SoftSelect({
  value,
  options,
  onValueChange,
  ariaLabel,
  disabled,
  className,
}: Props) {
  return (
    <Select
      variant="soft"
      fitContent
      size="sm"
      disabled={disabled}
      aria-label={ariaLabel}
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
