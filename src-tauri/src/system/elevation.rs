//! Права администратора: есть ли они у нас и как перезапуститься с ними.
//!
//! Нужны только для TUN: настройка виртуального адаптера без них падает с «Access is denied».
//! Режим local proxy работает от обычного пользователя, поэтому поднимать права по умолчанию
//! нельзя — это разовое действие по явной команде.

use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::sync::OnceLock;

use crate::error::{AppError, Result};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// ShellExecuteW отдаёт код <= 32, если запустить не удалось.
const SHELL_EXECUTE_MIN_SUCCESS: isize = 32;

pub struct Elevation;

impl Elevation {
    /// Права процесса не меняются на ходу, поэтому считаем один раз: статус опрашивается часто.
    pub fn is_elevated() -> bool {
        static CACHED: OnceLock<bool> = OnceLock::new();
        *CACHED.get_or_init(query_elevation)
    }

    /// Запускает вторую копию приложения через UAC и оставляет вызывающему решение о выходе.
    ///
    /// Права нельзя добавить работающему процессу — можно только стартовать новый с нужным токеном.
    pub fn relaunch_as_admin() -> Result<()> {
        let exe = std::env::current_exe()?;

        let verb = wide("runas");
        let file = wide(&exe.to_string_lossy());
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };

        if (result as isize) <= SHELL_EXECUTE_MIN_SUCCESS {
            return Err(AppError::NeedsElevation {
                message: "Запуск с правами администратора отклонён".into(),
            });
        }
        Ok(())
    }

    /// Почему TUN не поднять, если прав нет.
    pub fn missing() -> String {
        "Для режима TUN нужны права администратора — перезапустите приложение".into()
    }

    /// Почему qd не поднять, если прав нет.
    pub fn qd_missing() -> String {
        "qd перехватывает трафик через WinDivert — нужен запуск с правами администратора".into()
    }

    /// Права у всего клиента: отказать в них при запуске ядра некому.
    pub fn refused(_status: std::process::ExitStatus) -> Option<String> {
        None
    }

    /// Команда запуска ядра в TUN. На Windows права у всего процесса клиента, и ядро
    /// наследует их само; адаптер ему называет конфиг.
    pub fn privileged(binary: &std::path::Path, _device: &str) -> std::process::Command {
        std::process::Command::new(binary)
    }

    /// Команда запуска встроенного qd. На Windows права уже у клиента.
    pub fn privileged_qd(
        binary: &std::path::Path,
        state_path: &std::path::Path,
    ) -> std::process::Command {
        let mut command = std::process::Command::new(binary);
        command
            .arg("-embedded")
            .arg("-ui-port")
            .arg("0")
            .arg("-state")
            .arg(state_path);
        command
    }

    pub fn can_run_qd_unprivileged() -> bool {
        false
    }

    pub fn unprivileged_qd(
        binary: &std::path::Path,
        state_path: &std::path::Path,
    ) -> std::process::Command {
        Self::privileged_qd(binary, state_path)
    }

    pub fn sweep_qd(_binary: &std::path::Path) {}

    pub fn record_privileged(_pid: u32) {}

    pub fn clear_privileged(_pid: u32) {}

    pub fn waiting_for_auth(_pid: u32) -> bool {
        false
    }
}

fn query_elevation() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }

        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        CloseHandle(token);

        ok != 0 && elevation.TokenIsElevated != 0
    }
}

fn wide(text: &str) -> Vec<u16> {
    OsStr::new(text)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}
