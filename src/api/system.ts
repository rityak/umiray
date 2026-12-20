/// Система вокруг клиента: права, автозапуск, kill switch, сброс.

import { z } from "zod";
import { Features } from "../features";
import { call, done } from "./call";
import { Status } from "./core";

/// Что эта ОС умеет хорошо (D-174).
export const systemFeatures = () => call(Features, "system_features");

export const systemRelaunchElevated = () => call(done, "system_relaunch_elevated");
/// Сброс всего, кроме скачанного ядра и идентификатора устройства. Ядро останавливает сам.
export const systemReset = () => call(Status, "system_reset");
export const systemAutostartSet = (on: boolean) => call(Status, "system_autostart_set", { on });

/// «Всегда от администратора» (D-087). Отдельная команда, а не поле настроек: это задача
/// в планировщике, и завести её можно только с правами — отказ приезжает как ошибка
/// с кнопкой, а не как молча не сохранившийся тумблер.
export const systemAlwaysAdminSet = (on: boolean) =>
  call(Status, "system_always_admin_set", { on });

/// Отдельная команда, а не поле в `settingsUpdate`: тумблер меняет состояние машины
/// и обязан сработать сейчас, а не при следующем подключении (D-073).
export const systemKillSwitchSet = (on: boolean) => call(Status, "system_kill_switch_set", { on });
export const systemKillSwitchOptionsSet = (
  allowLan: boolean,
  allowQdNodes: boolean,
  allowServiceTraffic: boolean,
) =>
  call(Status, "system_kill_switch_options_set", {
    allowLan,
    allowQdNodes,
    allowServiceTraffic,
  });
export const systemKillSwitchVerify = () => call(Status, "system_kill_switch_verify");
export const systemQuit = (disableKillSwitch: boolean) =>
  call(done, "system_quit", { disableKillSwitch });
/// Идентификатор устройства — справочно, в настройках. Отдельным запросом, а не полем
/// статуса: он не меняется никогда, а статус опрашивается каждую секунду.
export const systemDevice = () => call(z.string(), "system_device");
/// Настройки копией базы через окно сохранения (D-163). Путь к файлу; `null` — окно закрыли.
export const systemExport = () => call(z.string().nullable(), "system_export");
export const systemLanguage = () => call(z.enum(["en", "ru"]), "system_language");
/// Страница на GitHub в браузере по умолчанию. Другие адреса бэкенд не откроет.
export const systemOpenGithub = (url: string) => call(done, "system_open_github", { url });

/// Интерфейс отрисовал первый кадр: снимаем маркер самопроверки GPU.
export const systemWebviewReady = () => call(done, "system_webview_ready");

/// Платформенное сворачивание окна: штатная минимизация или скрытие в трей в тайлинге (T-213).
export const systemWindowMinimize = () => call(done, "system_window_minimize");

export const SystemEnvironment = z.object({
  os: z.enum(["windows", "linux", "macos"]),
  niri: z.boolean().default(false),
  windowPlacement: z.boolean().default(false),
  gpuFallback: z.boolean(),
});
export type SystemEnvironment = z.infer<typeof SystemEnvironment>;

export const systemEnvironment = () => call(SystemEnvironment, "system_environment");
