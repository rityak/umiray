import { useState } from "react";
import { Field, SectionHeader, Surface, TableOfContents, Text } from "rootik";
import { t } from "../i18n";
import Scroll from "../shell/Scroll";

export type Setting = {
  id: string;
  label?: string;
  hint?: React.ReactNode;
  inline?: boolean;
  control: React.ReactNode;
  nested?: Setting[];
};
export type Part = { id: string; label: string; hint?: string; settings: Setting[] };
export type Group = { id: string; label: string; parts: Part[] };
type Props = { groups: Group[]; bar: React.ReactNode };

/** A local scrolling workspace; the contents follow the settings pane, never the window. */
export default function Page({ groups, bar }: Props) {
  const [root, setRoot] = useState<HTMLElement | null>(null);
  return (
    <div className="um-settings-page flex min-h-0 flex-1 flex-col">
      {bar}
      <div className="um-settings-columns grid min-h-0 flex-1 gap-px bg-(--rk-hairline)">
        <Surface material="workspace" padding="sm" className="um-settings-contents overflow-y-auto">
          <TableOfContents
            label={t("Settings sections")}
            scrollContainer={root}
            offset={120}
            items={groups.flatMap((group) => [
              { id: group.id, label: group.label },
              ...group.parts.map((part) => ({ id: part.id, label: part.label, level: 2 })),
            ])}
          />
        </Surface>
        <Scroll ref={setRoot} className="um-main-pane p-4">
          {groups.map((group) => (
            <div key={group.id} id={group.id} className="flex scroll-mt-2 flex-col gap-4">
              {group.parts.map((part, index) => (
                <Surface
                  key={part.id}
                  id={part.id}
                  data-anchor={part.id}
                  material="surface"
                  padding="none"
                  border
                  radius="sm"
                  className="scroll-mt-2"
                >
                  <SectionHeader
                    start={
                      <Text weight="semibold">
                        {index === 0 ? `${group.label} · ${part.label}` : part.label}
                      </Text>
                    }
                  />
                  <div style={{ padding: "var(--rk-space-4)" }}>
                    {part.hint && (
                      <Text as="p" size="xs" tone="muted" className="mb-3">
                        {part.hint}
                      </Text>
                    )}
                    <Rows items={part.settings} />
                  </div>
                </Surface>
              ))}
            </div>
          ))}
        </Scroll>
      </div>
    </div>
  );
}

export function Rows({ items }: { items: Setting[] }) {
  return (
    <>
      {items.map((setting) => (
        <Row key={setting.id} setting={setting} />
      ))}
    </>
  );
}

function Row({ setting }: { setting: Setting }) {
  const { label, hint, control, inline, nested } = setting;
  return (
    <div
      data-setting={setting.id}
      className="flex flex-col gap-3 border-b border-(--rk-hairline-subtle) py-3 first:pt-0 last:border-b-0 last:pb-0"
    >
      {inline && label ? (
        <div className="flex items-center justify-between gap-4">
          <div className="min-w-0 flex-1">
            <Text as="div">{label}</Text>
            {hint && (
              <Text as="div" tone="muted" size="xs">
                {hint}
              </Text>
            )}
          </div>
          {control}
        </div>
      ) : label ? (
        <Field label={label} description={hint}>
          {control}
        </Field>
      ) : (
        <>
          {hint && (
            <Text as="div" tone="muted" size="xs">
              {hint}
            </Text>
          )}
          {control}
        </>
      )}
      {nested && nested.length > 0 && (
        <Surface material="recessed" padding="md" radius="sm" border="left" className="ml-1">
          <Rows items={nested} />
        </Surface>
      )}
    </div>
  );
}
