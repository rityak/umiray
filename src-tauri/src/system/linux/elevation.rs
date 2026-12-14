//! Права на TUN под Linux (D-173): не у клиента, а у ядра, и на один его запуск.
//!
//! Клиент работает от пользователя всегда. Ядро в TUN запускает помощник через pkexec:
//! он отдаёт ему `CAP_NET_ADMIN` от имени того же пользователя (`helper::run_core`).
//! «Есть права» поэтому значит «есть чем их получить»: pkexec на месте или клиент сам root.

use std::ffi::OsStr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::error::{AppError, Result};
use crate::system::helper::Helper;

pub struct Elevation;

impl Elevation {
    pub fn client_is_root() -> bool {
        crate::system::helper::is_root()
    }
    pub fn is_elevated() -> bool {
        Helper::available()
    }

    /// Перезапуска с правами на Linux нет: права даются ядру, а не клиенту. Сюда приходят,
    /// только когда их не дать нечем.
    pub fn relaunch_as_admin() -> Result<()> {
        Err(AppError::NeedsElevation {
            message: Elevation::missing(),
        })
    }

    /// Почему TUN не поднять, если прав нет.
    pub fn missing() -> String {
        "Для TUN нужен pkexec (пакет polkit) — установите его и подключитесь снова".into()
    }

    /// Почему qd не поднять, если прав нет.
    pub fn qd_missing() -> String {
        "Для qd нужен pkexec (пакет polkit) — установите его и подключитесь снова".into()
    }

    /// Ядро с правами завершилось этим кодом — не отказал ли в правах pkexec.
    pub fn refused(status: std::process::ExitStatus) -> Option<String> {
        Helper::refused(status.code()).map(str::to_string)
    }

    /// Команда, которая запустит ядро с правами на адаптер `device`. Аргументы ядра
    /// дописывает вызывающий.
    pub fn privileged(binary: &Path, device: &str) -> Command {
        Helper::command(&[OsStr::new("core"), OsStr::new(device), binary.as_os_str()])
    }

    /// Команда запуска встроенного qd с правами root (TUN `qd0` + `nftables`).
    pub fn privileged_qd(binary: &Path, state_path: &Path) -> Command {
        Helper::command(&[OsStr::new("qd"), binary.as_os_str(), state_path.as_os_str()])
    }

    /// Может ли qd работать от обычного пользователя ради API (чтение подписки и маршрутов
    /// без поднятия туннеля и без запроса пароля на старте).
    pub fn can_run_qd_unprivileged() -> bool {
        true
    }

    /// Команда запуска встроенного qd от обычного пользователя (только API, без туннеля).
    ///
    /// - `DBUS_SYSTEM_BUS_ADDRESS=unix:path=/dev/null` и пустой `PATH` отсекают вызовы
    ///   `resolvectl flush-caches` (на systemd 256+ он ходит в `systemd-resolved` через
    ///   Varlink `/run/systemd/resolve/io.systemd.Resolve` в обход D-Bus) и `nft`, которые
    ///   без прав плодят ошибки в логах и окна пароля polkit (`org.freedesktop.resolve1.flush-caches`).
    /// - Отдельный `XDG_RUNTIME_DIR` под `<runtime>/<APP_NAME>` не даёт release- и dev-процессам
    ///   делить один файл блокировки `/run/user/<uid>/qd-client.lock`.
    pub fn unprivileged_qd(binary: &Path, state_path: &Path) -> Command {
        let mut command = Command::new(binary);
        command
            .arg("-embedded")
            .arg("-ui-port")
            .arg("0")
            .arg("-state")
            .arg(state_path)
            .env("PATH", "")
            .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/dev/null");
        if let Some(runtime_dir) = isolated_qd_runtime_dir() {
            command.env("XDG_RUNTIME_DIR", runtime_dir);
        }
        command
    }

    /// Уточнение ошибки, когда qd сообщает `another qd client is already running`.
    pub fn qd_already_running_hint() -> String {
        let service_active = crate::system::helper::tool("systemctl").is_some_and(|systemctl| {
            Command::new(systemctl)
                .args(["is-active", "--quiet", "qd-client.service"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        });
        if service_active {
            "На компьютере уже запущена служба qd-client.service — остановите её (sudo systemctl disable --now qd-client), чтобы подключаться через umiray.".into()
        } else {
            "На компьютере уже запущен другой клиент qd — закройте его перед подключением.".into()
        }
    }

    /// При автозапуске на Wayland-композиторах клиент стартует раньше агента polkit:
    /// если постоянное правило не включено, даём сеансу время поднять графический агент.
    pub fn autoconnect_delay() -> Option<Duration> {
        (crate::system::autostart::Autostart::by_system() && !Helper::passwordless_enabled())
            .then_some(Duration::from_secs(4))
    }

    /// Убрать осиротевший root-процесс qd на Linux, если он всё ещё жив после обычной уборки.
    /// Проверяем `/proc` до вызова `pkexec`, чтобы на чистом запуске вообще не трогать polkit.
    pub fn sweep_qd(binary: &Path) {
        if binary.file_name() != Some(OsStr::new(crate::paths::QD_NAME)) {
            return;
        }
        let Ok(canonical) = std::fs::canonicalize(crate::system::helper::trusted_qd_binary_path())
        else {
            return;
        };
        if !has_running_cmdline(&canonical) {
            return;
        }
        let Some(path_str) = binary.to_str() else {
            return;
        };
        let _ = Helper::run(&["qd-sweep", path_str]);
    }

    pub fn takeover_external_qd(_own_binary: &Path) -> bool {
        false
    }

    pub fn sweep_own_qd(_own_binary: &Path) {}

    /// Быстрое обнаружение стороннего (нативного) клиента qd на Linux по `/proc` без
    /// порождения подпроцессов. Отличает нативный qd от встроенного по отсутствию `-embedded`.
    pub fn detect_external_qd(
        _own_binary: &Path,
        own_pid: Option<u32>,
    ) -> Option<crate::system::process::ExternalQd> {
        let found = find_external_qd_linux(own_pid);
        if found.is_empty() {
            return None;
        }
        let service = found.iter().any(|item| item.service);
        Some(crate::system::process::ExternalQd { service })
    }

    /// Закрыть сторонний (нативный) клиент qd на Linux: процессы текущего пользователя
    /// гасим напрямую без polkit, а `qd-client.service` и root-процессы — через помощник.
    pub fn stop_external_qd(_own_binary: &Path, own_pid: Option<u32>) -> Result<bool> {
        let found = find_external_qd_linux(own_pid);
        if found.is_empty() {
            return Ok(false);
        }
        // SAFETY: чтение реального uid клиента.
        let my_uid = unsafe { libc::getuid() };
        let mut need_helper = false;
        let mut user_pids = Vec::new();
        for item in &found {
            if item.service || item.uid != my_uid {
                need_helper = true;
            } else {
                user_pids.push(item.pid);
            }
        }
        if !user_pids.is_empty() {
            for &pid in &user_pids {
                // SAFETY: посылаем SIGTERM процессу текущего пользователя.
                unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
            }
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while std::time::Instant::now() < deadline {
                if user_pids
                    .iter()
                    .all(|&pid| !Path::new("/proc").join(pid.to_string()).exists())
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            for &pid in &user_pids {
                if Path::new("/proc").join(pid.to_string()).exists() {
                    // SAFETY: добиваем не завершившийся процесс текущего пользователя.
                    unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
                }
            }
        }
        if need_helper || !find_external_qd_linux(own_pid).is_empty() {
            Helper::run(&["qd-stop-external"])?;
        }
        Ok(true)
    }

    pub fn record_privileged(_pid: u32) {}

    pub fn clear_privileged(_pid: u32) {}

    /// Пока пользователь вводит пароль в окне polkit, сам `pkexec` уже запущен, но ещё
    /// не породил ядро (`mihomo`/`miray` с нашим `CORE_NAME`/`MIRAY_NAME`) или брокер.
    pub fn waiting_for_auth(pid: u32) -> bool {
        if crate::system::broker::is_waiting_for_auth() {
            return true;
        }
        let root = Path::new("/proc").join(pid.to_string());
        let Ok(comm) = std::fs::read_to_string(root.join("comm")) else {
            return false;
        };
        if comm.trim() != "pkexec" {
            return false;
        }
        let Ok(children) = std::fs::read_to_string(root.join(format!("task/{pid}/children")))
        else {
            return true;
        };
        !children.split_whitespace().any(|child| {
            let exe = std::fs::read_link(format!("/proc/{child}/exe")).ok();
            exe.as_deref()
                .and_then(Path::file_name)
                .and_then(OsStr::to_str)
                .is_some_and(|name| {
                    let clean = name.strip_suffix(" (deleted)").unwrap_or(name);
                    clean == crate::paths::CORE_NAME
                        || clean == crate::paths::MIRAY_NAME
                        || clean == crate::paths::QD_NAME
                })
        })
    }
}

fn has_running_cmdline(wanted: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return false;
    };
    let me = std::process::id();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == me {
            continue;
        }
        let Ok(line) = std::fs::read(Path::new("/proc").join(pid.to_string()).join("cmdline"))
        else {
            continue;
        };
        let Some(first) = line.split(|&byte| byte == 0).next() else {
            continue;
        };
        // SAFETY: чтение реального uid клиента.
        if first.is_empty()
            || !crate::system::helper::cmdline_targets_user_state(&line, unsafe { libc::getuid() })
        {
            continue;
        }
        let candidate = std::path::PathBuf::from(String::from_utf8_lossy(first).into_owned());
        if candidate == wanted || std::fs::canonicalize(&candidate).ok().as_deref() == Some(wanted)
        {
            return true;
        }
    }
    false
}

fn isolated_qd_runtime_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .filter(|dir| dir.is_dir())?;
    let isolated = base.join(crate::paths::APP_NAME);
    let _ = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&isolated);
    isolated.is_dir().then_some(isolated)
}

struct LinuxExternalQd {
    pid: u32,
    uid: u32,
    service: bool,
}

fn find_external_qd_linux(own_pid: Option<u32>) -> Vec<LinuxExternalQd> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let me = std::process::id();
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == me || pid <= 1 || Some(pid) == own_pid {
            continue;
        }
        let proc_dir = Path::new("/proc").join(pid.to_string());
        let Ok(cmdline) = std::fs::read(proc_dir.join("cmdline")) else {
            continue;
        };
        if !crate::system::process::ProcessTable::is_external_qd_cmdline(&cmdline) {
            continue;
        }
        let uid = std::fs::metadata(&proc_dir)
            .map(|meta| meta.uid())
            .unwrap_or(0);
        let service = std::fs::read_to_string(proc_dir.join("cgroup"))
            .map(|cg| cg.contains("qd-client.service"))
            .unwrap_or(false);
        found.push(LinuxExternalQd { pid, uid, service });
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unprivileged_qd_blocks_varlink_and_dbus_prompts() {
        let cmd = Elevation::unprivileged_qd(Path::new("/tmp/qd-dev"), Path::new("/tmp/client.db"));
        let envs: std::collections::HashMap<_, _> = cmd
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_str()?.to_string(), v?.to_str()?.to_string())))
            .collect();
        assert_eq!(envs.get("PATH").map(String::as_str), Some(""));
        assert_eq!(
            envs.get("DBUS_SYSTEM_BUS_ADDRESS").map(String::as_str),
            Some("unix:path=/dev/null")
        );
    }
}
