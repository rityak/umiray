import { Code2, Plus } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Button, Callout, IconButton, PageHeader, Spinner, StatusDot, Switch, Text } from "rootik";
import * as api from "../api";
import { t } from "../i18n";
import { useAppearance } from "../settings/AppearanceProvider";
import { failure, type Message, notice } from "../shell/Banner";
import SaveActions from "../shell/SaveActions";
import Scroll from "../shell/Scroll";
import SoftSelect from "../shell/SoftSelect";
import type { ClientProps } from "./ClientForm";
import { type Drafts, dirty as isDirty } from "./draft";
import MinimalRulesView from "./MinimalRulesView";

type Props = {
  section: api.ConfigSection;
  processRule?: { name: string; target: string } | null;
  onRuleConsumed: (rule: null) => void;
  drafts: Drafts;
  onDraft: (id: string, text: string) => void;
  onDisk: (id: string, text: string) => void;
  onSections: () => void;
  onMessage: (message: Message | null) => void;
  client: ClientProps;
  onOpenAdvancedYaml: () => void;
};

function savedText(doc: api.ConfigDoc, running: boolean): string {
  if (!doc.applied) {
    return t("Saved to preset «{name}». Another preset is in use; press Use to switch.", {
      name: doc.label,
    });
  }
  return running
    ? t("Saved and applied to the running core.")
    : t("Saved. Applies when you connect.");
}

/**
 * Minimalist «Маршруты» screen (Variant A): clean centered layout matching Settings,
 * soft custom-popup selects (no native GTK dropdowns), and "+ Rule" directly in header.
 */
export default function RoutingView({
  section,
  processRule,
  onRuleConsumed,
  drafts,
  onDraft,
  onDisk,
  onSections,
  onMessage,
  client,
  onOpenAdvancedYaml,
}: Props) {
  const { value: appearance } = useAppearance();
  const [docId, setDocId] = useState(
    () =>
      (processRule ? section.docs.find((item) => item.applied) : undefined)?.id ??
      section.docs.find((item) => item.applied)?.id ??
      section.docs[0]?.id ??
      "",
  );
  const [rendering, setRendering] = useState(false);
  const [addRuleSignal, setAddRuleSignal] = useState(0);

  const doc = section.docs.find((item) => item.id === docId) ?? section.docs[0];
  const draft = doc ? drafts[doc.id] : undefined;
  const dirty = isDirty(draft);

  const reload = useCallback(() => {
    if (!doc) return;
    api.configRead(doc.id).then(
      (text) => onDisk(doc.id, text),
      (e) => onMessage(failure(e)),
    );
  }, [doc, onDisk, onMessage]);

  useEffect(reload, [reload]);

  if (!doc) return null;

  const save = async () => {
    if (draft === undefined) return;
    onMessage(null);
    try {
      const status = await api.configWrite(doc.id, draft.text);
      client.onStatus(status);
      onDisk(doc.id, draft.text);
      onMessage(notice(savedText(doc, status.running)));
    } catch (e) {
      onMessage(failure(e));
      return;
    }
    api.listsEnsure().catch((e) => onMessage(failure(e)));
  };

  const switchPreset = async (nextId: string) => {
    setDocId(nextId);
    const targetDoc = section.docs.find((item) => item.id === nextId);
    if (!targetDoc || targetDoc.applied) return;
    const preset = nextId.split("/")[1];
    onMessage(null);
    try {
      await api.presetsSelect(preset);
      onSections();
      onMessage(
        notice(
          client.status.running
            ? t("Now using preset «{name}». The core was restarted.", { name: targetDoc.label })
            : t("Preset «{name}» selected; it applies when you connect.", {
                name: targetDoc.label,
              }),
        ),
      );
    } catch (e) {
      onMessage(failure(e));
    }
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <Scroll className="px-5 pb-8 pt-4">
        <div className="mx-auto flex w-full max-w-2xl flex-col gap-5">
          <PageHeader
            bordered={false}
            title={t("Routing")}
            badge={
              <Switch
                aria-label={t("Routing")}
                checked={client.settings.routing}
                disabled={client.busy}
                onCheckedChange={(checked) => client.onRouting(checked)}
              />
            }
            actions={
              <div className="flex flex-wrap items-center gap-2">
                {section.presets && section.docs.length > 1 && (
                  <SoftSelect
                    size="sm"
                    ariaLabel={t("Routing preset")}
                    value={doc.id}
                    options={section.docs.map((item) => ({
                      value: item.id,
                      label: `${item.label}${isDirty(drafts[item.id]) ? " •" : ""}`,
                    }))}
                    onValueChange={switchPreset}
                  />
                )}
                <Button
                  size="sm"
                  variant="soft"
                  leadingIcon={<Plus />}
                  disabled={draft === undefined}
                  onClick={() => setAddRuleSignal((n) => n + 1)}
                >
                  {t("Rule")}
                </Button>
                {appearance.developerMode && (
                  <IconButton
                    size="sm"
                    variant="ghost"
                    onClick={onOpenAdvancedYaml}
                    aria-label={t("Open YAML in Advanced mode")}
                    title={t("Open YAML in Advanced mode")}
                  >
                    <Code2 />
                  </IconButton>
                )}
              </div>
            }
          />

          {dirty && draft !== undefined && (
            <div className="sticky top-2 z-10 flex items-center justify-between gap-3 rounded-(--rk-radius-md) border border-(--rk-hairline-subtle) bg-(--rk-bg-elevated) px-3.5 py-2">
              <span className="flex items-center gap-2">
                <StatusDot tone="accent" label={t("Unsaved changes")} />
                <Text size="xs" tone="secondary">
                  {t("Unsaved changes")}
                </Text>
              </span>
              <div className="flex items-center gap-1.5">
                <SaveActions
                  dirty={dirty}
                  busy={rendering}
                  onUndo={() => onDraft(doc.id, draft.saved)}
                  onSave={save}
                />
              </div>
            </div>
          )}

          {!client.settings.routing && (
            <Callout tone="info">
              {t("Routing is off: all traffic goes to the exit chosen in Connection.")}
            </Callout>
          )}

          {draft === undefined ? (
            <Spinner label={t("Loading")} />
          ) : (
            <MinimalRulesView
              processRule={processRule}
              onRuleConsumed={onRuleConsumed}
              addRuleSignal={addRuleSignal}
              text={draft.text}
              onDraft={(text) => onDraft(doc.id, text)}
              onMessage={onMessage}
              onPending={setRendering}
            />
          )}
        </div>
      </Scroll>
    </div>
  );
}
