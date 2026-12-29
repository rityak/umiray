//! Изолированные пути и имена ресурсов приложения для `dev` (`debug_assertions`) и `release` (D-015, D-150).
//!
//! В отладочной сборке (`cargo run` / `tauri dev`) клиент, служба, помощник и процессы ядер
//! автоматически работают в изолированном контуре `umiray-dev` (`umiray-dev-service.sock`,
//! `mihomo-dev`, `sing-box-dev` и т.д.), чтобы не затрагивать боевой Umiray на той же машине.

use crate::domain::EngineKind;
use std::path::PathBuf;

/// Признак отладочной (`/dev`) сборки по профилю компиляции Rust.
pub const IS_DEV: bool = cfg!(debug_assertions);

/// Локальный mixed-port по умолчанию: 17890 в dev (не конфликтует с боевым 7890), 7890 в release.
pub const DEFAULT_MIXED_PORT: u16 = if cfg!(debug_assertions) {
    17890
} else {
    7890
};

/// Имя каталога данных/состояния приложения (`umiray-dev` в debug, `umiray` в release).
pub const APP_NAME: &str = if cfg!(debug_assertions) {
    "umiray-dev"
} else {
    "umiray"
};

/// Имя Unix-сокета `umiray-service`.
pub const SERVICE_SOCKET_NAME: &str = if cfg!(debug_assertions) {
    "umiray-dev-service.sock"
} else {
    "umiray-service.sock"
};

/// Имя Windows Named Pipe для `umiray-service`.
pub const SERVICE_PIPE_NAME: &str = if cfg!(debug_assertions) {
    r"\\.\pipe\umiray-dev-service-v1"
} else {
    r"\\.\pipe\umiray-service-v1"
};

/// Имя Unix-сокета `umiray-helper` в dev-режиме (в release — `/run/umiray/helper.sock`).
pub const HELPER_DEV_SOCKET_NAME: &str = "umiray-dev-helper.sock";

/// Имя Windows Named Pipe для `umiray-helper`.
pub const HELPER_PIPE_NAME: &str = if cfg!(debug_assertions) {
    r"\\.\pipe\umiray-dev-helper-v1"
} else {
    r"\\.\pipe\umiray-helper-v1"
};

/// Имя исполняемого процесса ядра с суффиксом `-dev` в отладочной сборке.
pub fn core_binary_name(engine: EngineKind) -> &'static str {
    match (engine, cfg!(debug_assertions), cfg!(windows)) {
        (EngineKind::Mihomo, true, true) => "mihomo-dev.exe",
        (EngineKind::Mihomo, true, false) => "mihomo-dev",
        (EngineKind::Mihomo, false, true) => "mihomo.exe",
        (EngineKind::Mihomo, false, false) => "mihomo",

        (EngineKind::Miray, true, true) => "miray-dev.exe",
        (EngineKind::Miray, true, false) => "miray-dev",
        (EngineKind::Miray, false, true) => "miray.exe",
        (EngineKind::Miray, false, false) => "miray",

        (EngineKind::SingBox, true, true) => "sing-box-dev.exe",
        (EngineKind::SingBox, true, false) => "sing-box-dev",
        (EngineKind::SingBox, false, true) => "sing-box.exe",
        (EngineKind::SingBox, false, false) => "sing-box",

        (EngineKind::Xray, _, _) => "libgojni.so",
        (EngineKind::Qd, true, true) => "qd-client-dev.exe",
        (EngineKind::Qd, true, false) => "qd-client-dev",
        (EngineKind::Qd, false, true) => "qd-client.exe",
        (EngineKind::Qd, false, false) => "qd-client",
    }
}

/// Каталог состояния службы (`profile.db`, `local.key`, `service.lock`, `runtime/`).
pub fn default_state_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(local).join(APP_NAME);
        }
        return std::env::temp_dir().join(APP_NAME);
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join(APP_NAME);
        }
        return std::env::temp_dir().join(APP_NAME);
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(xdg).join(APP_NAME);
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home).join(".local").join("state").join(APP_NAME);
        }
        std::env::temp_dir().join(APP_NAME)
    }
}

/// Файл с адресом и случайным токеном loopback-IPC службы на Windows (работает без прав Admin).
pub fn default_windows_endpoint_file() -> PathBuf {
    default_state_dir().join("service.endpoint.json")
}

/// Единый путь Unix-сокета `umiray-service` для службы, CLI, MCP и GUI.
pub fn default_service_socket_path() -> PathBuf {
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(runtime).join(SERVICE_SOCKET_NAME);
    }
    default_state_dir().join(SERVICE_SOCKET_NAME)
}

/// Путь Unix-сокета `umiray-helper` (в dev-сборке изолирован в `XDG_RUNTIME_DIR`, не трогает `/run/umiray/helper.sock`).
pub fn default_helper_socket_path() -> PathBuf {
    if cfg!(debug_assertions) {
        if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
            return PathBuf::from(runtime).join(HELPER_DEV_SOCKET_NAME);
        }
        return std::env::temp_dir().join(HELPER_DEV_SOCKET_NAME);
    }
    PathBuf::from("/run/umiray/helper.sock")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_build_uses_isolated_dev_names() {
        if cfg!(debug_assertions) {
            assert!(IS_DEV);
            assert_eq!(APP_NAME, "umiray-dev");
            assert!(SERVICE_SOCKET_NAME.contains("dev"));
            assert!(core_binary_name(EngineKind::Mihomo).starts_with("mihomo-dev"));
            assert!(core_binary_name(EngineKind::SingBox).starts_with("sing-box-dev"));
            assert!(default_state_dir().ends_with("umiray-dev"));
            assert!(default_helper_socket_path()
                .to_string_lossy()
                .contains("umiray-dev-helper.sock"));
        }
    }
}
