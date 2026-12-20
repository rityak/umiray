//! Привилегированный системный помощник Umiray 2.0 (`umiray-helper`, D-014, D-015).
//!
//! Устанавливается разово (Windows Service / Linux polkit-helper / macOS LaunchDaemon)
//! и общается с `umiray-service` по версионированному локальному IPC.

use serde::{Deserialize, Serialize};
use umiray_core::domain::{KillSwitchMode, ProtectionPolicy};

/// Версия протокола `umiray-service ↔ umiray-helper` (проверяется при автообновлении без UAC/root).
pub const HELPER_PROTOCOL_VERSION: u32 = 1;

/// Платформенный бэкенд Kill Switch и разовой авторизации.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlatformBackend {
    WindowsWfpService,
    LinuxNftablesPolkit,
    MacOsPfLaunchDaemon,
}

impl PlatformBackend {
    pub fn current() -> Option<Self> {
        #[cfg(target_os = "windows")]
        {
            Some(Self::WindowsWfpService)
        }
        #[cfg(target_os = "linux")]
        {
            Some(Self::LinuxNftablesPolkit)
        }
        #[cfg(target_os = "macos")]
        {
            Some(Self::MacOsPfLaunchDaemon)
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
        {
            None
        }
    }
}

/// Статус совместимости версий `Service ↔ Helper`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HelperCompatibility {
    Compatible,
    HelperUpgradeRequired,
    ServiceUpgradeRequired,
}

pub fn check_protocol_compatibility(
    service_version: u32,
    helper_version: u32,
) -> HelperCompatibility {
    if service_version == helper_version {
        HelperCompatibility::Compatible
    } else if helper_version < service_version {
        HelperCompatibility::HelperUpgradeRequired
    } else {
        HelperCompatibility::ServiceUpgradeRequired
    }
}

/// Команды, которые `umiray-service` или автономный CLI передают помощнику.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum HelperRequest {
    Ping { service_protocol: u32 },
    ApplyProtection { policy: ProtectionPolicy },
    EmergencyKillSwitchOff,
}

/// Ответы помощника с фактическим подтверждённым состоянием.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum HelperResponse {
    Pong {
        helper_protocol: u32,
        compatibility: HelperCompatibility,
        backend: Option<PlatformBackend>,
    },
    ProtectionApplied {
        kill_switch_active: bool,
        mode: KillSwitchMode,
    },
    EmergencyReleased,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_version_check_detects_helper_or_service_mismatch() {
        assert_eq!(
            check_protocol_compatibility(1, 1),
            HelperCompatibility::Compatible
        );
        assert_eq!(
            check_protocol_compatibility(2, 1),
            HelperCompatibility::HelperUpgradeRequired
        );
        assert_eq!(
            check_protocol_compatibility(1, 2),
            HelperCompatibility::ServiceUpgradeRequired
        );
    }
}
