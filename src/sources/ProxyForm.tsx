import type { ReactNode } from "react";
import {
  Checkbox,
  Fieldset,
  Input,
  Field as KitField,
  PasswordInput,
  Select,
  Surface,
  Textarea,
} from "rootik";
import { t } from "../i18n";
import type { Field, Values } from "./proxy";
import { PROTOCOLS, protocol, shown } from "./proxy";

type Props = {
  kind: string;
  values: Values;
  /// Absent — the type cannot change: for an existing node that would be another node, not an edit.
  onKind?: (kind: string) => void;
  onChange: (key: string, value: string) => void;
  /// Fields shown but not editable (an existing node's name, D-121; a subscription node's
  /// address, D-036): field key → why, shown as a caption under it.
  locked?: Record<string, string>;
};

/**
 * Node fields from the protocol model (D-121). One form for two dialogs: "Manually" and the
 * node editor. A new protocol is one entry in `proxy.ts` and shows up here by itself.
 */
export default function ProxyForm({ kind, values, onKind, onChange, locked = {} }: Props) {
  const here = new Set(shown(kind, values).map((field) => field.key));
  const visible = (field: Field) => here.has(field.key);

  /// A field, and under it the fields that hang off its checkbox (D-131).
  const rows = (fields: Field[], parent?: string): ReactNode[] =>
    fields
      .filter((field) => field.under === parent && visible(field))
      .map((field) => {
        const inner = rows(fields, field.key);
        return (
          <div key={field.key} className="flex flex-col gap-2">
            <Row
              field={field}
              value={values[field.key] ?? ""}
              locked={field.key in locked}
              why={locked[field.key]}
              onChange={(next) => onChange(field.key, next)}
            />
            {inner.length > 0 && (
              <Surface material="recessed" padding="sm" border="left">
                <div className="flex flex-col gap-2">{inner}</div>
              </Surface>
            )}
          </div>
        );
      });

  return (
    <div className="flex flex-col gap-3">
      <KitField label={t("Type")}>
        {(field) => (
          <Select
            {...field}
            value={kind}
            disabled={onKind === undefined}
            onChange={(event) => ((value) => onKind?.(value))(event.currentTarget.value)}
          >
            {PROTOCOLS.map((item) => ({ value: item.id, label: item.label })).map((option) => (
              <option
                key={option.value}
                value={option.value}
                title={"hint" in option ? String(option.hint ?? "") : undefined}
              >
                {option.label}
              </option>
            ))}
          </Select>
        )}
      </KitField>
      <div className="grid gap-x-4 gap-y-3 min-[680px]:grid-cols-2">
        {protocol(kind)
          .parts.filter((part) => part.fields.some(visible))
          .map((part) => (
            <Fieldset key={part.title} legend={t(part.title)}>
              {rows(part.fields)}
            </Fieldset>
          ))}
      </div>
    </div>
  );
}

/// The control comes from the field description, not the value: when adding there is nothing to infer from.
function Row({
  field,
  value,
  locked,
  why,
  onChange,
}: {
  field: Field;
  value: string;
  locked?: boolean;
  why?: string;
  onChange: (value: string) => void;
}) {
  const hint = why ?? (field.hint === undefined ? undefined : t(field.hint));
  if (field.kind === "bool") {
    return (
      <Checkbox
        label={t(field.label)}
        description={hint}
        disabled={locked}
        checked={value === "true"}
        onChange={(event) => onChange(event.target.checked ? "true" : "")}
      />
    );
  }
  return (
    <KitField label={t(field.label)} description={hint} required={field.need}>
      {(binding) =>
        field.kind === "select" || field.kind === "yesno" ? (
          <Select
            {...binding}
            value={(value === "" ? null : value) ?? ""}
            disabled={locked}
            onChange={(event) => ((next) => onChange(next ?? ""))(event.currentTarget.value)}
          >
            <option value="">{"—"}</option>
            {(field.options ?? [])
              .map((option) => ({ value: option, label: option }))
              .map((option) => (
                <option
                  key={option.value}
                  value={option.value}
                  title={"hint" in option ? String(option.hint ?? "") : undefined}
                >
                  {option.label}
                </option>
              ))}
          </Select>
        ) : field.kind === "pem" ? (
          <Textarea
            {...binding}
            mono
            rows={3}
            value={value}
            disabled={locked}
            spellCheck={false}
            placeholder="-----BEGIN …-----"
            onChange={(event) => onChange(event.target.value)}
          />
        ) : field.kind === "secret" ? (
          <PasswordInput
            {...binding}
            value={value}
            disabled={locked}
            spellCheck={false}
            onChange={(event) => onChange(event.target.value)}
          />
        ) : (
          <Input
            {...binding}
            type={field.kind === "number" ? "number" : "text"}
            value={value}
            disabled={locked}
            mono={field.kind !== "text"}
            placeholder={
              field.kind === "multi"
                ? (field.options ?? []).join(", ")
                : field.placeholder && t(field.placeholder)
            }
            spellCheck={false}
            onChange={(event) => onChange(event.target.value)}
          />
        )
      }
    </KitField>
  );
}
