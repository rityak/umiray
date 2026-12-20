//! Привилегированный системный помощник Umiray 2.0 (`umiray-helper`, D-014, D-015, T-006).
//!
//! Устанавливается разово (Windows Service / Linux polkit-helper / macOS LaunchDaemon)
//! и общается с `umiray-service` по версионированному локальному IPC без повторных запросов пароля.

pub mod firewall;
pub mod ipc;

use crate::firewall::{
    build_windows_wfp_plan, render_linux_nftables, render_macos_pf_anchor, FirewallContext,
    KillSwitchState, WindowsWfpPlan,
};
use serde::{Deserialize, Serialize};
use umiray_core::domain::{EngineKind, KillSwitchMode, ProtectionPolicy};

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

    /// План разовой установки системного помощника для текущей ОС (D-015).
    pub fn one_time_elevation_plan(self) -> OneTimeElevationPlan {
        match self {
            Self::LinuxNftablesPolkit => OneTimeElevationPlan {
                backend: self,
                mechanism: "polkit + systemd helper unit".to_string(),
                artifact_hint: "/usr/share/polkit-1/actions/com.umiray.client.policy".to_string(),
                requires_repeated_prompts: false,
            },
            Self::WindowsWfpService => OneTimeElevationPlan {
                backend: self,
                mechanism: "Windows Service (LocalSystem, разовый UAC)".to_string(),
                artifact_hint: "UmirayHelper (\\\\.\\pipe\\umiray-helper-v1)".to_string(),
                requires_repeated_prompts: false,
            },
            Self::MacOsPfLaunchDaemon => OneTimeElevationPlan {
                backend: self,
                mechanism: "LaunchDaemon (разовый пароль / Touch ID)".to_string(),
                artifact_hint: "/Library/LaunchDaemons/com.umiray.helper.plist".to_string(),
                requires_repeated_prompts: false,
            },
        }
    }
}

/// Описание механизма разовой установки прав для конкретной ПК-ОС.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneTimeElevationPlan {
    pub backend: PlatformBackend,
    pub mechanism: String,
    pub artifact_hint: String,
    pub requires_repeated_prompts: bool,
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
    Ping {
        service_protocol: u32,
    },
    Status,
    ApplyProtection {
        policy: ProtectionPolicy,
        owner_tag: String,
    },
    EmergencyKillSwitchOff,
    StartTun {
        engine: EngineKind,
        config_sha256: String,
        owner_tag: String,
    },
    StopTun {
        owner_tag: String,
    },
    PreviewFirewall {
        policy: ProtectionPolicy,
        context: FirewallContext,
    },
}

/// Предпросмотр сгенерированных правил Kill Switch для текущей или всех ПК-ОС.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallPreview {
    pub linux_nftables: String,
    pub macos_pf: String,
    pub windows_wfp: WindowsWfpPlan,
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
    Status {
        helper_protocol: u32,
        backend: Option<PlatformBackend>,
        kill_switch_active: bool,
        kill_switch_state: KillSwitchState,
        mode: KillSwitchMode,
        tun_running: bool,
        tun_owner: Option<String>,
    },
    ProtectionApplied {
        kill_switch_active: bool,
        kill_switch_state: KillSwitchState,
        mode: KillSwitchMode,
    },
    EmergencyReleased,
    TunState {
        running: bool,
        engine: Option<EngineKind>,
        owner_tag: Option<String>,
    },
    FirewallPreview {
        preview: FirewallPreview,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Внутреннее состояние привилегированного помощника.
///
/// Владеет глобальными ресурсами (Kill Switch и TUN), не зависит от пользовательской БД
/// и отклоняет попытки второго владельца перехватить активный TUN без освобождения (Q-003).
#[derive(Debug, Clone)]
pub struct HelperRuntime {
    pub protocol_version: u32,
    pub backend: Option<PlatformBackend>,
    pub protection: ProtectionPolicy,
    pub kill_switch_state: KillSwitchState,
    pub protection_owner: Option<String>,
    pub tun_engine: Option<EngineKind>,
    pub tun_owner: Option<String>,
}

impl Default for HelperRuntime {
    fn default() -> Self {
        Self {
            protocol_version: HELPER_PROTOCOL_VERSION,
            backend: PlatformBackend::current(),
            protection: ProtectionPolicy::default(),
            kill_switch_state: KillSwitchState::Disabled,
            protection_owner: None,
            tun_engine: None,
            tun_owner: None,
        }
    }
}

impl HelperRuntime {
    pub fn handle(&mut self, req: HelperRequest) -> HelperResponse {
        match req {
            HelperRequest::Ping { service_protocol } => HelperResponse::Pong {
                helper_protocol: self.protocol_version,
                compatibility: check_protocol_compatibility(
                    service_protocol,
                    self.protocol_version,
                ),
                backend: self.backend,
            },
            HelperRequest::Status => HelperResponse::Status {
                helper_protocol: self.protocol_version,
                backend: self.backend,
                kill_switch_active: self.protection.kill_switch_enabled,
                kill_switch_state: self.kill_switch_state.clone(),
                mode: self.protection.mode,
                tun_running: self.tun_engine.is_some(),
                tun_owner: self.tun_owner.clone(),
            },
            HelperRequest::ApplyProtection { policy, owner_tag } => {
                if let Some(current_owner) = &self.protection_owner {
                    if current_owner != &owner_tag && self.protection.kill_switch_enabled {
                        return HelperResponse::Error {
                            code: "resource_owner_conflict".to_string(),
                            message: format!(
                                "Kill Switch занят владельцем «{current_owner}»; отказ для «{owner_tag}» без изменения сети"
                            ),
                        };
                    }
                }
                self.protection = policy.clone();
                self.protection_owner = if policy.kill_switch_enabled {
                    Some(owner_tag)
                } else {
                    None
                };
                self.kill_switch_state = if !policy.kill_switch_enabled {
                    KillSwitchState::Disabled
                } else if self.tun_engine.is_some() {
                    KillSwitchState::Protected
                } else {
                    KillSwitchState::Blocked
                };
                HelperResponse::ProtectionApplied {
                    kill_switch_active: self.protection.kill_switch_enabled,
                    kill_switch_state: self.kill_switch_state.clone(),
                    mode: self.protection.mode,
                }
            }
            HelperRequest::EmergencyKillSwitchOff => {
                self.protection.kill_switch_enabled = false;
                self.protection_owner = None;
                self.kill_switch_state = KillSwitchState::Disabled;
                HelperResponse::EmergencyReleased
            }
            HelperRequest::StartTun {
                engine,
                config_sha256,
                owner_tag,
            } => {
                if config_sha256.trim().len() != 64 {
                    return HelperResponse::Error {
                        code: "invalid_config_hash".to_string(),
                        message: "ожидался 64-символьный SHA-256 хэш конфигурации TUN".to_string(),
                    };
                }
                if let Some(current_owner) = &self.tun_owner {
                    if current_owner != &owner_tag {
                        return HelperResponse::Error {
                            code: "tun_owner_conflict".to_string(),
                            message: format!(
                                "TUN уже занят сеансом «{current_owner}»; второй владелец «{owner_tag}» отклонён"
                            ),
                        };
                    }
                }
                self.tun_engine = Some(engine);
                self.tun_owner = Some(owner_tag.clone());
                if self.protection.kill_switch_enabled {
                    self.kill_switch_state = KillSwitchState::Protected;
                }
                HelperResponse::TunState {
                    running: true,
                    engine: Some(engine),
                    owner_tag: Some(owner_tag),
                }
            }
            HelperRequest::StopTun { owner_tag } => {
                if let Some(current_owner) = &self.tun_owner {
                    if current_owner != &owner_tag {
                        return HelperResponse::Error {
                            code: "tun_owner_conflict".to_string(),
                            message: format!(
                                "нельзя остановить TUN чужого владельца «{current_owner}»"
                            ),
                        };
                    }
                }
                self.tun_engine = None;
                self.tun_owner = None;
                if self.protection.kill_switch_enabled {
                    // При остановке или падении туннеля Kill Switch возвращается в Blocked (не открывая сеть)
                    self.kill_switch_state = KillSwitchState::Blocked;
                }
                HelperResponse::TunState {
                    running: false,
                    engine: None,
                    owner_tag: None,
                }
            }
            HelperRequest::PreviewFirewall { policy, context } => HelperResponse::FirewallPreview {
                preview: FirewallPreview {
                    linux_nftables: render_linux_nftables(&policy, &context),
                    macos_pf: render_macos_pf_anchor(&policy, &context),
                    windows_wfp: build_windows_wfp_plan(&policy, &context),
                },
            },
        }
    }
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

    #[test]
    fn helper_enforces_tun_owner_and_allows_emergency_killswitch_release() {
        let mut rt = HelperRuntime::default();
        let hash = "a".repeat(64);
        assert!(matches!(
            rt.handle(HelperRequest::StartTun {
                engine: EngineKind::Mihomo,
                config_sha256: hash.clone(),
                owner_tag: "uid:1000".to_string(),
            }),
            HelperResponse::TunState { running: true, .. }
        ));

        // Второй пользователь не может перехватить TUN
        assert!(matches!(
            rt.handle(HelperRequest::StartTun {
                engine: EngineKind::SingBox,
                config_sha256: hash,
                owner_tag: "uid:1001".to_string(),
            }),
            HelperResponse::Error { ref code, .. } if code == "tun_owner_conflict"
        ));

        // Аварийное снятие Kill Switch срабатывает безусловно
        let mut policy = ProtectionPolicy::default();
        policy.kill_switch_enabled = true;
        assert!(matches!(
            rt.handle(HelperRequest::ApplyProtection {
                policy,
                owner_tag: "uid:1000".to_string(),
            }),
            HelperResponse::ProtectionApplied {
                kill_switch_active: true,
                ..
            }
        ));
        assert_eq!(
            rt.handle(HelperRequest::EmergencyKillSwitchOff),
            HelperResponse::EmergencyReleased
        );
        assert!(!rt.protection.kill_switch_enabled);
    }

    #[cfg(unix)]
    #[test]
    fn unix_ipc_roundtrip_ping_and_emergency_release() {
        use crate::ipc::{spawn_helper_server, HelperClient, HelperEndpoint};
        use std::sync::{Arc, Mutex};

        let sock = std::env::temp_dir().join(format!(
            "umiray-helper-test-{}.sock",
            std::process::id()
        ));
        let runtime = Arc::new(Mutex::new(HelperRuntime::default()));
        let server = spawn_helper_server(&sock, runtime).expect("spawn helper server");
        let client = HelperClient::new(HelperEndpoint::unix(&sock));

        let pong = client
            .send(&HelperRequest::Ping {
                service_protocol: HELPER_PROTOCOL_VERSION,
            })
            .expect("ping helper");
        assert!(matches!(
            pong,
            HelperResponse::Pong {
                compatibility: HelperCompatibility::Compatible,
                ..
            }
        ));

        let released = client
            .send(&HelperRequest::EmergencyKillSwitchOff)
            .expect("emergency off");
        assert_eq!(released, HelperResponse::EmergencyReleased);

        server.shutdown();
    }
}
