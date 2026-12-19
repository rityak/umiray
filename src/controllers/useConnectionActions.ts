import { useCallback, useState } from "react";
import { useConfirm, useToast } from "rootik";
import * as api from "../api";
import { has } from "../features";
import { t } from "../i18n";
import * as qd from "../qd/api";
import { failure, type Message, notice } from "../shell/Banner";
import { installCore } from "./installCore";
import type { Job } from "./useJob";

type Deps = {
  status: api.Status;
  setStatus: (status: api.Status) => void;
  /// Удалённый qd возвращает вид к mihomo на диске (D-161) — настройки перечитываются.
  setSettings: (settings: api.Settings) => void;
  /// Ядро, которое показывают разделы и поднимет кнопка (D-154).
  engine: api.Engine;
  killSwitch?: boolean;
  setJob: (job: Job | null) => void;
  report: (message: Message | null) => void;
  /// После питания состояние qd тоже меняется — его опрос живёт отдельно.
  afterPower: () => void;
};

/// Подключение как действие человека (D-060, D-154): питание, перезапуск, режим перехвата,
/// установка ядра.
export function useConnectionActions({
  status,
  setStatus,
  setSettings,
  engine,
  killSwitch = false,
  setJob,
  report,
  afterPower,
}: Deps) {
  /// Куда пользователь целится, пока идёт запись. Без этого переключатель на мгновение
  /// отскакивал бы обратно: статус ещё прежний, а нажатие уже произошло.
  const { toast, dismiss } = useToast();
  const { confirm } = useConfirm();
  const [pending, setPending] = useState<api.Choice | null>(null);

  /// Подтверждённое переключение работающего ядра на `target` под замком перехода.
  const switchEngine = useCallback(
    async (target: api.Engine, beforeSwitch?: () => Promise<boolean>): Promise<boolean> => {
      const fromLabel = status.active === "mihomo" ? status.coreInUse : "QD";
      const toLabel = target === "mihomo" ? status.coreInUse : "QD";
      const disableFirst = killSwitch && target === "qd" && !has("qdKillSwitch");
      const ok = await confirm({
        title: t("Switch to {next}?", { next: toLabel }),
        description: killSwitch
          ? disableFirst
            ? t(
                "Continuous Kill Switch is unavailable while QD runs on Windows (WinDivert). Turn off Kill Switch to switch from {engine} to {next}?",
                { engine: fromLabel, next: toLabel },
              )
            : t(
                "{engine} will be disconnected and {next} will connect. Kill Switch will keep internet blocked during the switch so your real IP does not leak.",
                { engine: fromLabel, next: toLabel },
              )
          : t("{engine} will be disconnected and {next} will connect.", {
              engine: fromLabel,
              next: toLabel,
            }),
        confirmLabel: disableFirst ? t("Disable Kill Switch and switch") : t("Switch"),
        cancelLabel: t("Cancel"),
        ...(disableFirst ? { tone: "danger" as const } : {}),
      });
      if (!ok) return false;
      setJob("power");
      report(null);
      const touchesQd = target === "qd" || engine === "qd" || status.active === "qd";
      try {
        if (disableFirst) {
          setStatus(await api.systemKillSwitchSet(false));
          setSettings(await api.settingsGet());
        }
        if (beforeSwitch) {
          const prepared = await beforeSwitch();
          if (!prepared) return false;
        }
        setStatus(await api.coreSwitch(target));
        return true;
      } catch (e) {
        report(failure(e));
        return false;
      } finally {
        await api.coreStatus().then(setStatus, () => undefined);
        await api.settingsGet().then(setSettings, () => undefined);
        if (touchesQd) afterPower();
        setJob(null);
      }
    },
    [
      status.active,
      status.coreInUse,
      killSwitch,
      confirm,
      engine,
      afterPower,
      setJob,
      report,
      setStatus,
      setSettings,
    ],
  );

  /// Питание. Одна кнопка на оба направления: она же индикатор состояния (D-060).
  /// Переключение на другое работающее ядро идёт через подтверждение и `switchEngine`.
  const shownOn = status.active === engine;
  const power = useCallback(async () => {
    if (!shownOn && status.active !== null) {
      await switchEngine(engine);
      return;
    }
    const disableFirst = !shownOn && engine === "qd" && killSwitch && !has("qdKillSwitch");
    if (disableFirst) {
      const ok = await confirm({
        title: t("Kill Switch requires supported core"),
        description: t(
          "Continuous Kill Switch is unavailable while QD runs on Windows (WinDivert). Turn off Kill Switch to connect via QD?",
        ),
        confirmLabel: t("Disable Kill Switch and connect"),
        cancelLabel: t("Cancel"),
        tone: "danger",
      });
      if (!ok) return;
    }
    setJob("power");
    report(null);
    const touchesQd = engine === "qd" || status.active === "qd";
    try {
      if (disableFirst) {
        setStatus(await api.systemKillSwitchSet(false));
        setSettings(await api.settingsGet());
      }
      setStatus(shownOn ? await api.coreStop() : await api.coreStart());
    } catch (e) {
      report(failure(e));
    } finally {
      await api.coreStatus().then(setStatus, () => undefined);
      if (touchesQd) afterPower();
      setJob(null);
    }
  }, [
    shownOn,
    status.active,
    engine,
    killSwitch,
    confirm,
    switchEngine,
    afterPower,
    setJob,
    report,
    setStatus,
    setSettings,
  ]);

  /// Явная остановка активного ядра независимо от выбранного вида (D-206).
  const stop = useCallback(async () => {
    setJob("power");
    report(null);
    const touchesQd = engine === "qd" || status.active === "qd";
    try {
      setStatus(await api.coreStop());
    } catch (e) {
      report(failure(e));
    } finally {
      await api.coreStatus().then(setStatus, () => undefined);
      if (touchesQd) afterPower();
      setJob(null);
    }
  }, [engine, status.active, afterPower, setJob, report, setStatus]);

  /// Перезапуск: то, что ядро читает на старте, доезжает только так (D-010).
  const restart = useCallback(async () => {
    setJob("power");
    report(null);
    try {
      setStatus(await api.coreRestart());
    } catch (e) {
      report(failure(e));
      await api.coreStatus().then(setStatus, () => undefined);
    } finally {
      setJob(null);
    }
  }, [setJob, report, setStatus]);

  /// Режим перехвата (D-060). Работающее ядро бэкенд доводит до него сам: TUN —
  /// перезапуском, System и Proxy — реестром; открытые соединения рвутся (D-143).
  /// Отдаёт отказ (или `null`): мастеру его надо показать у себя — баннер лежит
  /// под модальным окном, а шаг без этого шёл дальше, будто режим встал.
  const choose = useCallback(
    async (choice: api.Choice): Promise<unknown> => {
      if (choice !== "tun" && killSwitch) {
        const ok = await confirm({
          title: t("Kill Switch requires TUN mode"),
          description: t(
            "System and local proxy modes cannot guarantee blocking traffic outside the VPN.",
          ),
          confirmLabel: t("Disable Kill Switch and switch"),
          cancelLabel: t("Stay in TUN"),
          tone: "danger",
        });
        if (!ok) return null;
        setJob("mode");
        setPending(choice);
        report(null);
        try {
          setStatus(await api.systemKillSwitchSet(false));
          setSettings(await api.settingsGet());
        } catch (e) {
          report(failure(e));
          await api.coreStatus().then(setStatus, () => undefined);
          await api.settingsGet().then(setSettings, () => undefined);
          setJob(null);
          setPending(null);
          return e;
        }
      } else {
        setJob("mode");
        setPending(choice);
        report(null);
      }
      try {
        const next = await api.modeSet(choice);
        setStatus(next);
        // Про системный прокси молчать нельзя ни в одну сторону (D-047): не прописался —
        // «Подключён» ещё не значит, что трафик идёт; заменили чужой — это чужой VPN,
        // и его поломка выглядела бы нашей виной.
        if (choice === "system" && next.running && !next.systemProxy) {
          report(notice(t("Couldn't set the system proxy — enter the address in your browser.")));
        } else if (choice === "system" && status.foreignProxy !== null) {
          report(
            notice(
              t("System proxy was {proxy} — it's replaced while connected and restored after.", {
                proxy: status.foreignProxy,
              }),
            ),
          );
        }
        return null;
      } catch (e) {
        report(failure(e));
        await api.coreStatus().then(setStatus, () => undefined);
        return e;
      } finally {
        setJob(null);
        setPending(null);
      }
    },
    [killSwitch, confirm, status.foreignProxy, setJob, report, setStatus, setSettings],
  );

  /// Скачать выбранную сборку mihomo — из баннера «ядра нет» и из формы клиента.
  const install = useCallback(async () => {
    setJob("install");
    report(null);
    try {
      const done = await installCore();
      report(done.message);
      setStatus(done.status);
    } catch (e) {
      report(failure(e));
    } finally {
      setJob(null);
    }
  }, [setJob, report, setStatus]);

  /// Сменить сборку mihomo (D-194): нет её — скачается, работает ядро — перезапустится.
  const build = useCallback(
    async (next: api.CoreBuild) => {
      setJob("install");
      report(null);
      try {
        setStatus(await api.coreBuildSet(next));
      } catch (e) {
        report(failure(e));
        await api.coreStatus().then(setStatus, () => undefined);
      } finally {
        setJob(null);
      }
    },
    [setJob, report, setStatus],
  );

  /// Тумблер «qd» (D-161): включить — скачать, выключить — удалить бинарь. Загрузка —
  /// секунды, о которых говорит тост.
  const qdSwitch = useCallback(
    async (on: boolean) => {
      setJob("install");
      report(null);
      const id = on ? toast({ title: t("Downloading qd…"), duration: 0 }) : undefined;
      try {
        if (on) {
          const version = await api.coreInstall("qd");
          toast({
            title: t("{engine} {version} downloaded", { engine: "qd", version }),
            tone: "success",
            id,
          });
        } else {
          await qd.remove();
        }
      } catch (e) {
        if (id) dismiss(id);
        report(failure(e));
      } finally {
        await api.coreStatus().then(setStatus, () => undefined);
        setSettings(await api.settingsGet());
        setJob(null);
      }
    },
    [setJob, report, setStatus, setSettings, toast, dismiss],
  );

  /// Тумблер маршрутизации (D-166): сборка меняется целиком и доезжает до ядра сразу,
  /// поэтому перечитываем и статус, и настройки, где лежит галка.
  const routing = useCallback(
    async (on: boolean) => {
      report(null);
      try {
        setStatus(await api.routingSet(on));
      } catch (e) {
        report(failure(e));
      } finally {
        setSettings(await api.settingsGet());
      }
    },
    [report, setStatus, setSettings],
  );

  /// Явно подключиться через выбранное ядро `target` (P2 #8): если уже работает другое ядро,
  /// идёт через подтверждённый `switchEngine` (замок перехода + Kill Switch + откат).
  const connectEngine = useCallback(
    async (target: api.Engine): Promise<boolean> => {
      if (status.active === target) return true;
      if (status.active !== null) {
        return switchEngine(target);
      }
      const disableFirst = killSwitch && target === "qd" && !has("qdKillSwitch");
      if (disableFirst) {
        const ok = await confirm({
          title: t("Kill Switch requires supported core"),
          description: t(
            "Continuous Kill Switch is unavailable while QD runs on Windows (WinDivert). Turn off Kill Switch to connect via QD?",
          ),
          confirmLabel: t("Disable Kill Switch and connect"),
          cancelLabel: t("Cancel"),
          tone: "danger",
        });
        if (!ok) return false;
      }
      setJob("power");
      report(null);
      try {
        if (disableFirst) {
          setStatus(await api.systemKillSwitchSet(false));
          setSettings(await api.settingsGet());
        }
        const nextSettings = await api.settingsUpdate({ engine: target });
        setSettings(nextSettings);
        setStatus(await api.coreStart());
        return true;
      } catch (e) {
        report(failure(e));
        return false;
      } finally {
        await api.coreStatus().then(setStatus, () => undefined);
        await api.settingsGet().then(setSettings, () => undefined);
        if (target === "qd") afterPower();
        setJob(null);
      }
    },
    [
      status.active,
      killSwitch,
      confirm,
      switchEngine,
      afterPower,
      setJob,
      report,
      setStatus,
      setSettings,
    ],
  );

  /// Режим, который показывает переключатель: целевой, пока идёт запись, иначе выбранный.
  const mode: api.Choice = pending ?? status.desiredMode;

  return {
    power,
    stop,
    switchEngine,
    connectEngine,
    restart,
    choose,
    install,
    build,
    qdSwitch,
    routing,
    mode,
  };
}
