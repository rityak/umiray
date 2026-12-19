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

    /// Убрать только собственный осиротевший бинарь qd, не трогая сторонний клиент qd (P1 #4).
    pub fn sweep_own_qd(own_binary: &std::path::Path) {
        crate::system::process::ProcessTable::kill_by_path(own_binary);
    }

    /// Перед запуском embedded QD проверяем мьютекс `Global\qdClient`: если он занят
    /// самостоятельным клиентом QD или осиротевшим процессом, мягко просим его выйти через
    /// `Global\qdClientQuit`, а при необходимости завершаем известные процессы QD.
    pub fn takeover_external_qd(own_binary: &std::path::Path) -> bool {
        if !qd_mutex_exists() {
            crate::system::process::ProcessTable::kill_by_path(own_binary);
            return false;
        }
        if signal_qd_quit() {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
            while std::time::Instant::now() < deadline {
                if !qd_mutex_exists() {
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
        for pass in 0..2 {
            if pass > 0 {
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            crate::system::process::ProcessTable::terminate_external_qd(own_binary);
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            if !qd_mutex_exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        true
    }

    pub fn detect_external_qd(
        own_binary: &std::path::Path,
        own_pid: Option<u32>,
    ) -> Option<crate::system::process::ExternalQd> {
        let detected =
            crate::system::process::ProcessTable::has_external_qd_process(own_binary, own_pid)
                || (own_pid.is_none() && qd_mutex_exists());
        detected.then_some(crate::system::process::ExternalQd { service: false })
    }

    /// Принять владение нативным QD на Windows (D-207): завершить сторонний процесс и
    /// дождаться освобождения всех известных глобальных объектов синхронизации QD.
    pub fn acquire_native_qd(
        _session_id: &str,
        own_binary: &std::path::Path,
    ) -> Result<(bool, bool)> {
        if Self::detect_external_qd(own_binary, None).is_none() && !qd_any_kernel_object_exists() {
            return Ok((false, false));
        }
        let _ = Self::takeover_external_qd(own_binary);
        if qd_mutex_exists() || qd_named_object_exists(r"Global\qdClientCarrying") {
            if !Self::is_elevated() {
                return Err(AppError::NeedsElevation {
                    message: "Сторонний клиент qd запущен от администратора — перезапустите umiray от администратора, чтобы закрыть его.".into(),
                });
            }
            return Err(AppError::io(
                "Не удалось дождаться освобождения объектов нативного QD",
            ));
        }
        Ok((true, false))
    }

    /// Проверить, что после выхода из umiray объекты синхронизации QD свободны (D-207).
    pub fn release_native_qd(_session_id: &str) -> Result<()> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            if !qd_mutex_exists() && !qd_named_object_exists(r"Global\qdClientCarrying") {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        Err(AppError::io(
            "Объекты синхронизации встроенного QD всё ещё заняты после выхода",
        ))
    }

    pub fn record_privileged(_pid: u32) {}

    pub fn clear_privileged(_pid: u32) {}

    pub fn waiting_for_auth(_pid: u32) -> bool {
        false
    }

    pub fn qd_already_running_hint() -> String {
        "На компьютере уже запущен другой клиент qd — закройте его перед подключением.".into()
    }

    pub fn autoconnect_delay() -> Option<std::time::Duration> {
        None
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

fn qd_named_object_exists(object_name: &str) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND};
    use windows_sys::Win32::System::Threading::{OpenEventW, SYNCHRONIZATION_SYNCHRONIZE};

    let name = wide(object_name);
    let handle = unsafe { OpenEventW(SYNCHRONIZATION_SYNCHRONIZE, 0, name.as_ptr()) };
    if !handle.is_null() {
        unsafe { CloseHandle(handle) };
        return true;
    }
    unsafe { GetLastError() != ERROR_FILE_NOT_FOUND }
}

fn qd_any_kernel_object_exists() -> bool {
    qd_mutex_exists()
        || qd_named_object_exists(r"Global\qdClientAlive")
        || qd_named_object_exists(r"Global\qdClientCarrying")
}

fn qd_mutex_exists() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND};
    use windows_sys::Win32::System::Threading::{OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE};

    let name = wide(r"Global\qdClient");
    let handle = unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, name.as_ptr()) };
    if !handle.is_null() {
        unsafe { CloseHandle(handle) };
        return true;
    }
    unsafe { GetLastError() != ERROR_FILE_NOT_FOUND }
}

fn signal_qd_quit() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenEventW, SetEvent, EVENT_MODIFY_STATE};

    let name = wide(r"Global\qdClientQuit");
    let handle = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr()) };
    if handle.is_null() {
        return false;
    }
    let ok = unsafe { SetEvent(handle) } != 0;
    unsafe { CloseHandle(handle) };
    ok
}
