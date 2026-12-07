//! Права на TUN под Linux (D-173): не у клиента, а у ядра, и на один его запуск.
//!
//! Клиент работает от пользователя всегда. Ядро в TUN запускает помощник через pkexec:
//! он отдаёт ему `CAP_NET_ADMIN` от имени того же пользователя (`helper::run_core`).
//! «Есть права» поэтому значит «есть чем их получить»: pkexec на месте или клиент сам root.

use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;

use crate::error::{AppError, Result};
use crate::system::helper::Helper;

pub struct Elevation;

impl Elevation {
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

    /// Ядро с правами завершилось этим кодом — не отказал ли в правах pkexec.
    pub fn refused(status: std::process::ExitStatus) -> Option<String> {
        Helper::refused(status.code()).map(str::to_string)
    }

    /// Команда, которая запустит ядро с правами на адаптер `device`. Аргументы ядра
    /// дописывает вызывающий.
    pub fn privileged(binary: &Path, device: &str) -> Command {
        Helper::command(&[OsStr::new("core"), OsStr::new(device), binary.as_os_str()])
    }

    pub fn record_privileged(_pid: u32) {}

    pub fn clear_privileged(_pid: u32) {}

    /// Пока пользователь вводит пароль в окне polkit, сам `pkexec` уже запущен, но ещё
    /// не породил ядро (`mihomo`/`miray` с нашим `CORE_NAME`/`MIRAY_NAME`).
    pub fn waiting_for_auth(pid: u32) -> bool {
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
                    clean == crate::paths::CORE_NAME || clean == crate::paths::MIRAY_NAME
                })
        })
    }
}
