import { useCallback } from "react";
import { useConfirm } from "rootik";
import * as api from "../api";
import { has } from "../features";
import { t } from "../i18n";
import { failure, type Message, notice } from "../shell/Banner";
import type { Job } from "./useJob";

type Deps = {
  os?: "windows" | "linux" | "macos";
  status: api.Status;
  settings: api.Settings;
  setStatus: (status: api.Status) => void;
  setSettings: (settings: api.Settings) => void;
  setJob: (job: Job | null) => void;
  report: (message: Message | null) => void;
  /// Сброс стирает источники и черновики — окно перечитывает всё.
  afterReset: () => Promise<void>;
};

/// ОС вокруг клиента как действие человека: автозапуск, постоянные права,
/// постоянный kill switch, сброс, перезапуск с правами.
export function useSystemActions({
  os,
  status,
  settings,
  setStatus,
  setSettings,
  setJob,
  report,
  afterReset,
}: Deps) {
  const { confirm } = useConfirm();

  const autostart = useCallback(
    async (on: boolean) => {
      report(null);
      try {
        setStatus(await api.systemAutostartSet(on));
      } catch (e) {
        report(failure(e));
      }
    },
    [report, setStatus],
  );

  /// «Всегда от администратора» — заведение или снятие задачи в планировщике (D-087).
  const alwaysAdmin = useCallback(
    async (on: boolean) => {
      report(null);
      try {
        setStatus(await api.systemAlwaysAdminSet(on));
        setSettings(await api.settingsUpdate({ adminOffer: false }));
        if (os === "linux") {
          report(
            notice(
              on
                ? t("Permanent polkit access enabled for this local user.")
                : t("Permanent polkit rule removed. The privileged session has ended."),
            ),
          );
        } else if (on) {
          report(
            notice(
              t(
                "The client will start as administrator with no UAC prompt. The task is called umiray in Task Scheduler.",
              ),
            ),
          );
        }
      } catch (e) {
        report(failure(e));
        setStatus(await api.coreStatus());
      }
    },
    [os, report, setStatus, setSettings],
  );

  /// Постоянный Kill Switch (D-073, D-207): включение всегда объясняет последствия
  /// и при необходимости предлагает переключиться в TUN перед установкой правил.
  const killSwitch = useCallback(
    async (on: boolean) => {
      report(null);
      if (!on) {
        try {
          setStatus(await api.systemKillSwitchSet(false));
          setSettings(await api.settingsGet());
        } catch (e) {
          report(failure(e));
          await api.coreStatus().then(setStatus, () => undefined);
          await api.settingsGet().then(setSettings, () => undefined);
        }
        return;
      }

      const targetEngine = status.active ?? settings.engine;
      if (targetEngine === "qd" && !has("qdKillSwitch")) {
        report({
          tone: "error",
          text: t(
            "Kill Switch blocks traffic during switches between cores, but cannot stay active while QD runs on Windows (WinDivert).",
          ),
          details: [],
        });
        return;
      }

      const needsTun = targetEngine === "mihomo" && status.desiredMode !== "tun";
      const isMac = os === "macos";
      const ok = await confirm({
        title: needsTun ? t("Kill Switch requires TUN mode") : t("Enable permanent Kill Switch?"),
        description: needsTun
          ? isMac
            ? t(
                "Switch to TUN mode and enable permanent Kill Switch. Internet stays blocked whenever VPN is disconnected and after exiting umiray until you turn Kill Switch off.",
              )
            : t(
                "Switch to TUN mode and enable permanent Kill Switch. Internet stays blocked whenever VPN is disconnected, after exiting umiray, and after rebooting until you turn Kill Switch off.",
              )
          : isMac
            ? t(
                "Internet stays blocked whenever VPN is disconnected and after exiting umiray until you turn Kill Switch off.",
              )
            : t(
                "Internet stays blocked whenever VPN is disconnected, after exiting umiray, and after rebooting until you turn Kill Switch off.",
              ),
        confirmLabel: needsTun ? t("Switch to TUN and enable") : t("Enable permanent Kill Switch"),
        cancelLabel: t("Cancel"),
      });
      if (!ok) return;

      try {
        if (needsTun) {
          setStatus(await api.modeSet("tun"));
        }
        setStatus(await api.systemKillSwitchSet(true));
        setSettings(await api.settingsGet());
      } catch (e) {
        report(failure(e));
        await api.coreStatus().then(setStatus, () => undefined);
        await api.settingsGet().then(setSettings, () => undefined);
      }
    },
    [
      os,
      status.active,
      status.desiredMode,
      settings.engine,
      confirm,
      report,
      setStatus,
      setSettings,
    ],
  );

  const killSwitchOptions = useCallback(
    async (allowLan: boolean, allowQdNodes: boolean, allowServiceTraffic: boolean) => {
      report(null);
      try {
        setStatus(
          await api.systemKillSwitchOptionsSet(allowLan, allowQdNodes, allowServiceTraffic),
        );
        setSettings(await api.settingsGet());
      } catch (e) {
        report(failure(e));
        await api.coreStatus().then(setStatus, () => undefined);
        await api.settingsGet().then(setSettings, () => undefined);
      }
    },
    [report, setStatus, setSettings],
  );

  const verifyKillSwitch = useCallback(async () => {
    report(null);
    try {
      setStatus(await api.systemKillSwitchVerify());
    } catch (e) {
      report(failure(e));
    }
  }, [report, setStatus]);

  /// Сброс останавливает ядра и стирает источники, поэтому после него перечитываем всё.
  const reset = useCallback(async () => {
    setJob("reset");
    report(null);
    try {
      setStatus(await api.systemReset());
      setSettings(await api.settingsGet());
      await afterReset();
      report(notice(t("Settings reset. Cores, device ID, and the qd database were kept.")));
    } catch (e) {
      report(failure(e));
    } finally {
      setJob(null);
    }
  }, [setJob, report, setStatus, setSettings, afterReset]);

  const elevate = useCallback(async () => {
    report(null);
    try {
      await api.systemRelaunchElevated();
    } catch (e) {
      report(failure(e));
    }
  }, [report]);

  const exportSettings = useCallback(async () => {
    report(null);
    try {
      const path = await api.systemExport();
      if (path) report(notice(t("Settings saved to {path}", { path })));
    } catch (e) {
      report(failure(e));
    }
  }, [report]);

  return {
    autostart,
    alwaysAdmin,
    killSwitch,
    killSwitchOptions,
    verifyKillSwitch,
    reset,
    elevate,
    exportSettings,
  };
}
