import { Activity, Globe, Route, SlidersHorizontal } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import {
  type AmbientTint,
  AppShell,
  Backdrop,
  BottomBar,
  Button,
  Callout,
  Modal,
  NavItem,
  StatusDot,
  useConfirm,
} from "rootik";
import * as api from "./api";
import { detectWindowPlatform, type PlatformPreview } from "./chrome/platform";
import ResizeHandles from "./chrome/ResizeHandles";
import TitleBar from "./chrome/TitleBar";
import ClientUpdate from "./config/ClientUpdate";
import ConfigEditor from "./config/ConfigEditor";
import { requestEditGroup, requestNewGroup } from "./config/GroupsForm";
import RoutingView from "./config/RoutingView";
import Connection from "./connection/Connection";
import MonitorView from "./connection/MonitorView";
import { useAdding } from "./controllers/useAdding";
import { useConnectionActions } from "./controllers/useConnectionActions";
import { useDrafts } from "./controllers/useDrafts";
import { useJob } from "./controllers/useJob";
import { useSections } from "./controllers/useSections";
import { useSettings } from "./controllers/useSettings";
import { useSources } from "./controllers/useSources";
import { useStatus } from "./controllers/useStatus";
import { useSystemActions } from "./controllers/useSystemActions";
import { useUpdates } from "./controllers/useUpdates";
import { ENGINES, headline } from "./engines";
import { has } from "./features";
import { saveLanguagePreference, t } from "./i18n";
import * as lifecycle from "./lifecycle";
import QdConnection from "./qd/QdConnection";
import QdRouting from "./qd/QdRouting";
import { useQd } from "./qd/useQd";
import { useAppearance } from "./settings/AppearanceProvider";
import MinimalSettings from "./settings/MinimalSettings";
import Setup from "./setup/Setup";
import AdminOffer from "./shell/AdminOffer";
import AdvancedView, { type AdvancedTab } from "./shell/AdvancedView";
import Banner, { failure, type Message, notice } from "./shell/Banner";
import SectionGuard from "./shell/SectionGuard";
import LinkDialog from "./sources/LinkDialog";
import NodeDialog from "./sources/NodeDialog";
import WarpDialog from "./sources/WarpDialog";

type MainTab = "network" | "routing" | "monitor" | "settings";

/**
 * Minimalist single-window shell (Variant A):
 * unified AppShell, top-wash ambient Backdrop, quiet TitleBar (+ and Developer/Advanced),
 * grounded 4-item BottomBar (Сеть / Маршруты / Монитор / Настройки).
 */
export default function App() {
  const { value: appearance, setAmbient } = useAppearance();
  const { confirm } = useConfirm();
  const [previewPlatform, setPreviewPlatform] = useState<PlatformPreview>("auto");
  const [environment, setEnvironment] = useState<api.SystemEnvironment | null>(null);
  // Windows DWM clips the native window. A second rounded frame leaves a visible inner rim.
  const hostPlatform = detectWindowPlatform(navigator.platform);
  const preferred =
    appearance.windowStyle === "none" && !environment?.niri ? "auto" : appearance.windowStyle;
  const platform =
    previewPlatform !== "auto" ? previewPlatform : preferred !== "auto" ? preferred : hostPlatform;
  const [message, setMessage] = useState<Message | null>(null);
  const [tab, setTab] = useState<MainTab>("network");
  const [groupEditor, editGroups] = useState(false);
  const [processRule, requestRule] = useState<{ name: string; target: string } | null>(null);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [advancedTab, setAdvancedTab] = useState<AdvancedTab>("client");
  const opener = useRef<HTMLElement | null>(null);

  const { status, setStatus } = useStatus(setMessage);
  const { settings, setSettings, update } = useSettings(setMessage);
  const { sources, setSources, reload: reloadSources } = useSources();
  const {
    sections,
    setSections,
    reload: reloadSections,
  } = useSections(advancedOpen ? "advanced" : tab === "routing" ? "rules" : "connection");
  const drafts = useDrafts();
  const { job, setJob, busy } = useJob();
  const [formDirty, setFormDirty] = useState(false);
  const updates = useUpdates({
    job,
    setJob,
    unsaved: () => formDirty || drafts.unsaved,
    report: setMessage,
    setStatus,
  });

  const viewed: api.Engine = status.qdPresent ? settings.engine : "mihomo";
  const engine = ENGINES[viewed];
  const qd = useQd(viewed === "qd" || status.active === "qd");
  const connection = useConnectionActions({
    status,
    setStatus,
    setSettings,
    engine: viewed,
    setJob,
    report: setMessage,
    afterPower: qd.reload,
  });

  const { clear: clearDrafts } = drafts;
  const afterReset = useCallback(async () => {
    clearDrafts();
    await reloadSources();
  }, [clearDrafts, reloadSources]);

  const { reload: reloadQd } = qd;
  const afterAdd = useCallback(async () => {
    await reloadSources();
    setStatus(await api.coreStatus());
    reloadQd();
  }, [reloadSources, setStatus, reloadQd]);
  const adding = useAdding({ report: setMessage, onAdded: afterAdd });

  const [setupOpen, setSetupOpen] = useState(false);
  const system = useSystemActions({
    setStatus,
    setSettings,
    setJob,
    report: setMessage,
    afterReset,
  });

  useEffect(() => {
    let cancelled = false;
    let raf1 = 0;
    let raf2 = 0;
    raf1 = requestAnimationFrame(() => {
      raf2 = requestAnimationFrame(() => {
        if (!cancelled) void api.systemWebviewReady().catch(() => {});
      });
    });
    api
      .systemEnvironment()
      .then((env) => {
        if (!cancelled) setEnvironment(env);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      cancelAnimationFrame(raf1);
      cancelAnimationFrame(raf2);
    };
  }, []);

  const { setInfo: setUpdateInfo } = updates;
  useEffect(() => {
    lifecycle.boot({
      settings: setSettings,
      sections: setSections,
      sources: setSources,
      status: setStatus,
      message: setMessage,
      updates: setUpdateInfo,
      setup: () => setSetupOpen(true),
    });
  }, [setSettings, setSections, setSources, setStatus, setUpdateInfo]);

  const setupDone = useCallback(
    async (next: api.Engine) => {
      await update({ setup: true, engine: next });
      setSetupOpen(false);
    },
    [update],
  );

  const chooseEngine = useCallback(
    (next: api.Engine) => {
      const swap = () => {
        editGroups(false);
        requestRule(null);
        void update({ engine: next });
      };
      if (
        document.startViewTransition &&
        appearance.clarity === "rich" &&
        !matchMedia("(prefers-reduced-motion: reduce), (prefers-reduced-transparency: reduce)")
          .matches
      ) {
        document.startViewTransition(() => flushSync(swap));
      } else {
        swap();
      }
    },
    [update, appearance.clarity],
  );

  const qdInstall = useCallback(async () => {
    setMessage(null);
    try {
      const version = await api.coreInstall("qd");
      setMessage(notice(t("{engine} {version} downloaded", { engine: "qd", version })));
    } catch (e) {
      setMessage(failure(e));
    } finally {
      qd.reload();
    }
  }, [qd]);

  const header = headline({ status, qd: qd.status, powering: job === "power" });

  // Drive RootikProvider ambient top-wash gradient from live connection status.
  const ambientTint: AmbientTint =
    header.tone === "on"
      ? "success"
      : header.tone === "connecting"
        ? "warning"
        : header.tone === "error"
          ? "danger"
          : "neutral";
  useEffect(() => {
    setAmbient(ambientTint);
  }, [ambientTint, setAmbient]);

  const banner: Message | null =
    message ??
    (status.trouble
      ? {
          tone: "error" as const,
          text: status.trouble.text,
          details: [],
          kind: status.trouble.restart ? "restartNeeded" : undefined,
        }
      : null) ??
    (status.restartReason
      ? {
          tone: "info",
          text: status.restartReason,
          details: [],
          kind: "restartNeeded",
        }
      : null);

  const shownSections = engine.sections(sections);
  const rulesSection = shownSections.find((s) => s.id === "rules");
  const groupsSection = shownSections.find((s) => s.id === "groups");
  const rulesDirty = Boolean(
    rulesSection?.docs.some(
      (doc) =>
        drafts.configs[doc.id] !== undefined &&
        drafts.configs[doc.id].text !== drafts.configs[doc.id].saved,
    ),
  );

  const navigate = (next: MainTab) => {
    setAdvancedOpen(false);
    editGroups(false);
    requestRule(null);
    setTab(next);
    setMessage((current) => (current?.details.length ? current : null));
  };

  const openAdvanced = (initial: AdvancedTab = "client") => {
    opener.current = document.activeElement as HTMLElement | null;
    setAdvancedTab(initial);
    setAdvancedOpen(true);
  };

  const closeAdvanced = () => {
    setAdvancedOpen(false);
    opener.current?.focus();
  };

  useEffect(() => {
    if (!appearance.developerMode && advancedOpen) setAdvancedOpen(false);
  }, [appearance.developerMode, advancedOpen]);

  const onLanguageChange = async (language: Parameters<typeof saveLanguagePreference>[0]) => {
    const hasUnsaved = Object.values(drafts.configs).some((draft) => draft.text !== draft.saved);
    if (hasUnsaved) {
      const ok = await confirm({
        title: t("Unsaved changes"),
        description: t(
          "Changing the language reloads the window and discards unsaved edits in your configs.",
        ),
        confirmLabel: t("Discard and switch"),
        cancelLabel: t("Cancel"),
        tone: "danger",
      });
      if (!ok) return;
      drafts.clear();
    }
    try {
      saveLanguagePreference(language);
      window.location.reload();
    } catch (error) {
      setMessage(failure(error));
    }
  };

  const clientProps = {
    settings,
    status,
    busy,
    installing: job === "install",
    updateInfo: updates.info,
    checkingUpdate: updates.checking,
    updateProgress: updates.progress,
    onCheckUpdate: updates.check,
    onClientUpdate: updates.install,
    onUnsavedChange: setFormDirty,
    onChange: update,
    onInstall: connection.install,
    onBuild: connection.build,
    onAutostart: system.autostart,
    onAlwaysAdmin: system.alwaysAdmin,
    onKillSwitch: system.killSwitch,
    onReset: system.reset,
    onQd: connection.qdSwitch,
    onRouting: connection.routing,
    onSetup: () => setSetupOpen(true),
    onExport: system.exportSettings,
    onStatus: setStatus,
    onLanguageChange,
  };

  const navItems: { value: MainTab; label: string; icon: React.ReactNode; badge?: boolean }[] = [
    { value: "network", label: t("Network"), icon: <Globe /> },
    { value: "routing", label: t("Routes"), icon: <Route />, badge: rulesDirty },
    { value: "monitor", label: t("Monitor"), icon: <Activity /> },
    { value: "settings", label: t("Settings"), icon: <SlidersHorizontal /> },
  ];

  const renderMainContent = () => {
    if (advancedOpen) {
      return (
        <AdvancedView
          key={advancedTab}
          initialTab={advancedTab}
          engine={viewed}
          qdLive={Boolean(qd.status?.state)}
          onQdInstall={qdInstall}
          sections={shownSections}
          drafts={drafts.configs}
          onDraft={drafts.onDraft}
          onDisk={drafts.onDisk}
          onSections={reloadSections}
          onMessage={setMessage}
          client={clientProps}
          onSetup={() => setSetupOpen(true)}
          onClose={closeAdvanced}
          previewPlatform={previewPlatform}
          onPlatform={setPreviewPlatform}
        />
      );
    }

    if (tab === "settings") {
      return (
        <MinimalSettings
          settings={settings}
          status={status}
          environment={environment}
          busy={busy}
          updateVersion={updates.info?.version ?? null}
          onOpenUpdate={() => updates.setOpen(true)}
          onChange={update}
          onAutostart={system.autostart}
          onAlwaysAdmin={system.alwaysAdmin}
          onKillSwitch={system.killSwitch}
          onLanguageChange={onLanguageChange}
          onSetup={() => setSetupOpen(true)}
          onOpenAdvanced={() => openAdvanced("client")}
        />
      );
    }

    if (tab === "monitor") {
      return (
        <MonitorView
          engine={viewed}
          running={viewed === "qd" ? Boolean(qd.status?.state?.connected) : status.running}
          hidden={settings.private}
          onRule={(name, target) => {
            navigate("routing");
            requestRule({ name, target });
          }}
        />
      );
    }

    if (tab === "routing") {
      if (viewed === "qd") {
        return <QdRouting live={Boolean(qd.status?.state)} onMessage={setMessage} />;
      }
      if (!rulesSection) return null;
      return (
        <RoutingView
          section={rulesSection}
          processRule={processRule}
          onRuleConsumed={requestRule}
          drafts={drafts.configs}
          onDraft={drafts.onDraft}
          onDisk={drafts.onDisk}
          onSections={reloadSections}
          onMessage={setMessage}
          client={clientProps}
          onOpenAdvancedYaml={() => openAdvanced("rules")}
        />
      );
    }

    // tab === "network"
    if (viewed === "qd") {
      return (
        <QdConnection
          status={qd.status}
          started={status.active === "qd" ? status.started : null}
          other={
            status.active && status.active !== "qd" ? ENGINES[status.active].carrier(status) : null
          }
          powering={job === "power"}
          onPower={connection.power}
          onChanged={qd.reload}
          onElevate={system.elevate}
          onAdd={adding.pick}
          hidden={settings.private}
          onHidden={() => update({ private: !settings.private })}
          onMessage={setMessage}
        />
      );
    }

    return (
      <Connection
        savedGroups={drafts.configs.groups?.saved}
        groupEditor={groupEditor}
        onEditGroup={(name) => {
          if (name) requestEditGroup(name);
          editGroups(true);
        }}
        onCreateGroup={() => {
          requestNewGroup();
          editGroups(true);
        }}
        onCloseGroupEditor={() => editGroups(false)}
        groupEditorContent={
          groupsSection ? (
            <ConfigEditor
              onRuleConsumed={() => {}}
              section={groupsSection}
              drafts={drafts.configs}
              onDraft={drafts.onDraft}
              onDisk={drafts.onDisk}
              onSections={reloadSections}
              onMessage={setMessage}
              client={clientProps}
            />
          ) : null
        }
        status={status}
        mode={connection.mode}
        busy={busy}
        powering={job === "power"}
        onMode={connection.choose}
        onPower={connection.power}
        sources={sources}
        hidden={settings.private}
        onHidden={() => update({ private: !settings.private })}
        onStatus={setStatus}
        onAdd={adding.pick}
        onMessage={setMessage}
        schedule={settings.refresh}
        drafts={drafts.sources}
        onDraft={drafts.onSourceDraft}
        onDisk={drafts.onSourceDisk}
        onSourcesChanged={reloadSources}
        icons={settings.groupIcons}
        onIcons={(groupIcons) => update({ groupIcons })}
      />
    );
  };

  return (
    <>
      <ResizeHandles />
      <AppShell
        className="um-shell"
        chrome="unified"
        windowFrame={hostPlatform !== "windows"}
        backdrop={
          appearance.clarity === "rich" ? <Backdrop mode="static" placement="top" /> : undefined
        }
        topBar={
          <TitleBar
            platform={platform}
            headline={header}
            showStatus={tab !== "network" || advancedOpen}
            engine={viewed}
            engines={status.qdPresent ? ["mihomo", "qd"] : ["mihomo"]}
            onEngine={chooseEngine}
            onAdd={adding.pick}
            adds={engine.adds}
            showAdvanced={appearance.developerMode}
            advanced={advancedOpen}
            onAdvanced={() => (advancedOpen ? closeAdvanced() : openAdvanced("client"))}
          />
        }
        bottomBar={
          <BottomBar layout="inline" align="center" mobileOnly={false} aria-label={t("Sections")}>
            {navItems.map((item) => {
              const active = !advancedOpen && tab === item.value;
              return (
                <NavItem
                  key={item.value}
                  id={`tab-${item.value}`}
                  icon={item.icon}
                  label={item.label}
                  active={active}
                  badge={
                    item.badge ? (
                      <StatusDot tone="accent" label={t("unsaved changes")} />
                    ) : undefined
                  }
                  onClick={() => navigate(item.value)}
                />
              );
            })}
          </BottomBar>
        }
      >
        {adding.open === "link" && (
          <LinkDialog onSubmit={adding.submit} onClose={adding.close} qdOnly={viewed === "qd"} />
        )}
        {adding.open === "warp" && <WarpDialog onDone={adding.done} onClose={adding.close} />}
        {adding.open === "node" && <NodeDialog onDone={adding.done} onClose={adding.close} />}
        {setupOpen && (
          <Setup
            again={settings.setup}
            status={status}
            sources={sources}
            mode={connection.mode}
            onLink={adding.link}
            onFile={adding.file}
            onElevate={system.elevate}
            onMode={async (mode) => {
              const refused = await connection.choose(mode);
              if (refused) throw refused;
            }}
            onStatus={setStatus}
            onDone={setupDone}
            onConnect={async () => {
              if (status.active === null) await connection.power();
            }}
            onClose={() => {
              setSetupOpen(false);
              update({ setup: true });
            }}
          />
        )}
        {(updates.open || updates.progress) && (
          <Modal
            title={t("Client updates")}
            onOpenChange={(open) => {
              if (!open && !updates.progress) updates.setOpen(false);
            }}
            open
            hideCloseButton={updates.progress !== null}
            closeOnBackdropClick={!updates.progress}
            onCancel={(event) => {
              if (updates.progress) event.preventDefault();
            }}
            closeLabel={t("Close")}
          >
            <ClientUpdate
              info={updates.info}
              checking={updates.checking}
              progress={updates.progress}
              busy={busy}
              onCheck={updates.check}
              onInstall={updates.install}
            />
          </Modal>
        )}

        <div className="um-content flex min-h-0 flex-1 flex-col">
          {has("alwaysAdmin") &&
            status.elevated &&
            !status.alwaysAdmin &&
            settings.adminOffer &&
            !setupOpen && (
              <div className="px-5 pt-2">
                <AdminOffer
                  onAccept={() => system.alwaysAdmin(true)}
                  onDismiss={() => update({ adminOffer: false })}
                />
              </div>
            )}
          <Banner
            message={banner}
            onInstall={connection.install}
            onElevate={system.elevate}
            onRestart={connection.restart}
            onDismiss={message ? () => setMessage(null) : undefined}
          />
          {updates.info?.version && job !== "update" && tab !== "settings" && (
            <div className="px-5 pt-2">
              <Callout
                tone="info"
                title={t("umiray {version} is available", { version: updates.info.version })}
              >
                <Button size="sm" variant="soft" onClick={() => updates.setOpen(true)}>
                  {t("Client updates")}
                </Button>
              </Callout>
            </div>
          )}
          <section
            key={advancedOpen ? "advanced" : tab}
            id="section-panel"
            aria-label={
              advancedOpen ? t("Advanced mode") : navItems.find((item) => item.value === tab)?.label
            }
            className="um-section flex min-h-0 min-w-0 flex-1 flex-col"
          >
            <SectionGuard>{renderMainContent()}</SectionGuard>
          </section>
        </div>
      </AppShell>
    </>
  );
}
