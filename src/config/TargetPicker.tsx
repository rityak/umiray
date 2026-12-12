import { Select } from "rootik";
import { groupName } from "../connection/groups";
import { lostLook, targetLook } from "./kinds";

type Props = {
  value: string;
  /// Groups and route ends: what a rule usually targets.
  groups: string[];
  /// Nodes the core will actually bring up (D-082).
  nodes: string[];
  label: string;
  /// Names nothing answers to (D-156): the build sends them to `umiray`.
  lost: (target: string) => boolean;
  onChange: (target: string) => void;
};

/**
 * "Where to" — one list: groups and route ends first, then nodes (D-082). An item's icon
 * and hint say what it is: through VPN, bypass, block, group or server. The current value
 * is always in the list — otherwise the field would show emptiness where the document
 * says something.
 */
export default function TargetPicker({ value, groups, nodes, label, lost, onChange }: Props) {
  const all = [...new Set([value, ...groups, ...nodes])];
  const options = all.map((target) => {
    const look = lost(target) ? lostLook() : targetLook(target, nodes);
    return {
      value: target,
      label: groupName(target),
      hint: look.word,
      // The icon goes straight into the kit's slot: rootik sets size (1em) and stroke, no
      // wrapper of our own. Only outcomes are coloured, and the colour comes from the icon.
      icon: <look.Icon className="um-tone" data-tone={look.tone} />,
    };
  });
  return (
    <Select
      aria-label={label}
      value={value}
      onChange={(event) => onChange(event.currentTarget.value)}
    >
      {options.map((option) => (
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
