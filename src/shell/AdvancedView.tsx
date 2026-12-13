import { ArrowLeft, WandSparkles } from "lucide-react";
import { useState } from "react";
import { Button, PageHeader, Tab, TabList, Tabs } from "rootik";
import type * as api from "../api";
import type { PlatformPreview } from "../chrome/platform";
import type { ClientProps } from "../config/ClientForm";
import ConfigEditor from "../config/ConfigEditor";
import type { Drafts } from "../config/draft";
import { QD_SETTINGS } from "../engines";
import { t } from "../i18n";
import QdSettings from "../qd/QdSettings";
import type { Message } from "./Banner";
import Debug from "./Debug";

export type AdvancedTab = "client" | "groups" | "rules" | "debug";

type Props = {
  initialTab?: AdvancedTab;
  engine: api.Engine;
  qdLive: boolean;
  qdActive: boolean;
  onQdInstall: () => Promise<boolean>;
  sections: api.ConfigSection[];
  drafts: Drafts;
  onDraft: (id: string, text: string) => void;
  onDisk: (id: string, text: string) => void;
  onSections: () => void;
  onMessage: (message: Message | null) => void;
  client: ClientProps;
  onSetup: () => void;
  onClose: () => void;
  previewPlatform: PlatformPreview;
  onPlatform: (platform: PlatformPreview) => void;
};

/**
 * Advanced / developer mode: full core & client configuration, YAML editors, setup wizard,
 * maintenance, and dev diagnostics — kept out of the minimalist primary UI.
 */
export default function AdvancedView({
  initialTab = "client",
  engine,
  qdLive,
  qdActive,
  onQdInstall,
  sections,
  drafts,
  onDraft,
  onDisk,
  onSections,
  onMessage,
  client,
  onSetup,
  onClose,
  previewPlatform,
  onPlatform,
}: Props) {
  const [tab, setTab] = useState<AdvancedTab>(initialTab);
  const advancedSection = sections.find((s) => s.id === "advanced");
  const groupsSection = sections.find((s) => s.id === "groups");
  const rulesSection = sections.find((s) => s.id === "rules");

  const activeSection =
    tab === "groups" ? groupsSection : tab === "rules" ? rulesSection : advancedSection;

  const qdOwn =
    engine === "qd" && activeSection?.id === "advanced"
      ? {
          id: QD_SETTINGS,
          render: (start: React.ReactNode) => (
            <QdSettings
              live={qdLive}
              active={qdActive}
              start={start}
              onInstall={onQdInstall}
              onMessage={onMessage}
            />
          ),
        }
      : undefined;

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <PageHeader
        bordered={false}
        className="px-5 pb-2 pt-4"
        title={t("Advanced mode")}
        description={t("Core settings, raw YAML configs, maintenance and diagnostics")}
        actions={
          <div className="flex items-center gap-2">
            <Button size="sm" variant="soft" leadingIcon={<WandSparkles />} onClick={onSetup}>
              {t("Setup wizard")}
            </Button>
            <Button size="sm" variant="ghost" leadingIcon={<ArrowLeft />} onClick={onClose}>
              {t("Back")}
            </Button>
          </div>
        }
      />
      <div className="px-5">
        <Tabs value={tab} onValueChange={(next) => setTab(next as AdvancedTab)} variant="line">
          <TabList bordered>
            <Tab value="client">{t("Client and core")}</Tab>
            {engine === "mihomo" && groupsSection && <Tab value="groups">{t("Groups")}</Tab>}
            {engine === "mihomo" && rulesSection && <Tab value="rules">{t("Routing")}</Tab>}
            {import.meta.env.DEV && <Tab value="debug">{t("Diagnostics")}</Tab>}
          </TabList>
        </Tabs>
      </div>
      <div className="flex min-h-0 flex-1 flex-col">
        {tab === "debug" && import.meta.env.DEV ? (
          <Debug previewPlatform={previewPlatform} onPlatform={onPlatform} />
        ) : activeSection ? (
          <ConfigEditor
            key={`${engine}:${activeSection.id}`}
            onRuleConsumed={() => {}}
            section={activeSection}
            own={qdOwn}
            drafts={drafts}
            onDraft={onDraft}
            onDisk={onDisk}
            onSections={onSections}
            onMessage={onMessage}
            client={client}
          />
        ) : null}
      </div>
    </div>
  );
}
