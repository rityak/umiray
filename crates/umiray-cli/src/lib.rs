//! CLI, адаптер `umiray mcp` (stdio) и автономный `umiray --killswitch-off` (D-003, D-014, D-016, T-006, T-010).

pub mod engines;
pub mod mcp;

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use umiray_core::domain::EngineKind;
use umiray_helper::ipc::{HelperClient, HelperEndpoint};
use umiray_helper::{HelperRequest, HelperResponse};
use umiray_service::ipc::{
    is_mcp_enabled_in_guard, ServiceClient, ServiceEndpoint, ServiceOp, ServiceResponseEnvelope,
};
use umiray_service::{ClientActor, ServiceSnapshot};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Status {
        json: bool,
        socket: Option<PathBuf>,
    },
    Nodes {
        json: bool,
        socket: Option<PathBuf>,
    },
    HelperStatus {
        json: bool,
        socket: Option<PathBuf>,
    },
    Preview {
        engine: Option<EngineKind>,
        json: bool,
        socket: Option<PathBuf>,
    },
    Diagnostics {
        domain: Option<String>,
        limit: Option<usize>,
        json: bool,
        socket: Option<PathBuf>,
    },
    EnginesList {
        json: bool,
    },
    EnginesInstall {
        engine: EngineKind,
        cores_dir: Option<PathBuf>,
        json: bool,
    },
    EnginesAnalyze {
        engine: EngineKind,
        json: bool,
        socket: Option<PathBuf>,
    },
    SettingsGet {
        json: bool,
        socket: Option<PathBuf>,
    },
    Connect {
        no_tun: bool,
        verify: bool,
        json: bool,
        socket: Option<PathBuf>,
    },
    Disconnect {
        json: bool,
        socket: Option<PathBuf>,
    },
    MigrateInspect {
        db_path: Option<String>,
        json: bool,
        socket: Option<PathBuf>,
    },
    MigrateImport {
        db_path: Option<String>,
        json: bool,
        socket: Option<PathBuf>,
    },
    KillSwitchOff {
        helper_socket: Option<PathBuf>,
    },
    Mcp {
        socket: Option<PathBuf>,
        mcp_guard: Option<PathBuf>,
        stdio: bool,
    },
    Help,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpRefusal {
    pub error: String,
    pub reason: String,
}

fn extract_flag_str(items: &[String], flag: &str) -> Option<String> {
    items
        .windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

fn extract_flag_path(items: &[String], flag: &str) -> Option<PathBuf> {
    extract_flag_str(items, flag).map(PathBuf::from)
}

/// Разбирает аргументы CLI без обращения к пользовательской БД (критично для `--killswitch-off`).
pub fn parse_args<I, S>(args: I) -> CliCommand
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    if items.iter().any(|arg| arg == "--killswitch-off") {
        return CliCommand::KillSwitchOff {
            helper_socket: extract_flag_path(&items, "--helper-socket"),
        };
    }

    let json = items.iter().any(|arg| arg == "--json");
    let socket = extract_flag_path(&items, "--socket");
    let mcp_guard = extract_flag_path(&items, "--mcp-guard");

    match items.first().map(String::as_str) {
        Some("status") => CliCommand::Status { json, socket },
        Some("nodes") => CliCommand::Nodes { json, socket },
        Some("helper-status") => CliCommand::HelperStatus { json, socket },
        Some("preview") => {
            let engine = extract_flag_str(&items, "--engine").and_then(|e| match e.as_str() {
                "mihomo" => Some(EngineKind::Mihomo),
                "miray" => Some(EngineKind::Miray),
                "sing-box" | "singbox" => Some(EngineKind::SingBox),
                "qd" => Some(EngineKind::Qd),
                _ => None,
            });
            CliCommand::Preview {
                engine,
                json,
                socket,
            }
        }
        Some("diagnostics") => CliCommand::Diagnostics {
            domain: extract_flag_str(&items, "--domain"),
            limit: extract_flag_str(&items, "--limit").and_then(|v| v.parse().ok()),
            json,
            socket,
        },
        Some("engines") => match items.get(1).map(String::as_str) {
            Some("install") => {
                let engine = items
                    .get(2)
                    .and_then(|e| match e.as_str() {
                        "mihomo" => Some(EngineKind::Mihomo),
                        "miray" => Some(EngineKind::Miray),
                        "sing-box" | "singbox" => Some(EngineKind::SingBox),
                        "qd" => Some(EngineKind::Qd),
                        _ => None,
                    });
                match engine {
                    Some(engine) => CliCommand::EnginesInstall {
                        engine,
                        cores_dir: extract_flag_path(&items, "--cores-dir"),
                        json,
                    },
                    None => CliCommand::Help,
                }
            }
            Some("analyze") => {
                let engine = items.get(2).and_then(|e| match e.as_str() {
                    "mihomo" => Some(EngineKind::Mihomo),
                    "miray" => Some(EngineKind::Miray),
                    "sing-box" | "singbox" => Some(EngineKind::SingBox),
                    "qd" => Some(EngineKind::Qd),
                    _ => None,
                });
                match engine {
                    Some(engine) => CliCommand::EnginesAnalyze {
                        engine,
                        json,
                        socket,
                    },
                    None => CliCommand::Help,
                }
            }
            _ => CliCommand::EnginesList { json },
        },
        Some("settings") => CliCommand::SettingsGet { json, socket },
        Some("connect") => CliCommand::Connect {
            no_tun: items.iter().any(|a| a == "--no-tun"),
            verify: items.iter().any(|a| a == "--verify"),
            json,
            socket,
        },
        Some("disconnect") => CliCommand::Disconnect { json, socket },
        Some("migrate") => {
            let db_path = extract_flag_str(&items, "--db");
            match items.get(1).map(|s| s.as_str()) {
                Some("import") => CliCommand::MigrateImport {
                    db_path,
                    json,
                    socket,
                },
                _ => CliCommand::MigrateInspect {
                    db_path,
                    json,
                    socket,
                },
            }
        }
        Some("mcp") => CliCommand::Mcp {
            socket,
            mcp_guard,
            stdio: items.iter().any(|arg| arg == "--stdio"),
        },
        _ => CliCommand::Help,
    }
}

/// Проверяет, разрешён ли запуск `umiray mcp`; при выключенном флаге отказывает без старта службы (D-016).
pub fn guard_mcp_launch(snapshot: &ServiceSnapshot) -> Result<(), McpRefusal> {
    if !snapshot.mcp_enabled {
        return Err(McpRefusal {
            error: "mcp_disabled".to_string(),
            reason: "Локальный MCP выключен в настройках Umiray; служба не запускалась.".to_string(),
        });
    }
    Ok(())
}

/// Проверяет локальный guard-файл MCP до подключения к службе (не открывает SQLite и не поднимает процесс).
pub fn guard_mcp_file(path: &Path) -> Result<(), McpRefusal> {
    if !is_mcp_enabled_in_guard(path) {
        return Err(McpRefusal {
            error: "mcp_disabled".to_string(),
            reason: "Локальный MCP выключен в настройках Umiray; служба не запускалась.".to_string(),
        });
    }
    Ok(())
}

/// Выполняет автономное аварийное снятие Kill Switch напрямую через `umiray-helper` (без БД и службы).
pub fn execute_emergency_killswitch_off(
    helper_socket: Option<&Path>,
) -> Result<HelperResponse, String> {
    let endpoint = helper_socket
        .map(HelperEndpoint::unix)
        .unwrap_or_else(HelperEndpoint::default_platform);
    let client = HelperClient::new(endpoint);
    client
        .send(&HelperRequest::EmergencyKillSwitchOff)
        .map_err(|e| e.to_string())
}

/// Запрашивает снимок состояния у запущенной службы по локальному IPC.
pub fn fetch_service_snapshot(socket: Option<&Path>) -> Result<ServiceSnapshot, String> {
    let endpoint = socket
        .map(ServiceEndpoint::unix)
        .unwrap_or_else(ServiceEndpoint::default_platform);
    let client = ServiceClient::new(endpoint, ClientActor::Cli);
    match client.send(ServiceOp::GetSnapshot, None) {
        Ok(ServiceResponseEnvelope::Snapshot { snapshot, .. }) => Ok(snapshot),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_emergency_killswitch_flag_with_highest_priority() {
        assert_eq!(
            parse_args(["--killswitch-off"]),
            CliCommand::KillSwitchOff {
                helper_socket: None
            }
        );
        assert_eq!(
            parse_args(["status", "--killswitch-off", "--helper-socket", "/tmp/h.sock"]),
            CliCommand::KillSwitchOff {
                helper_socket: Some(PathBuf::from("/tmp/h.sock"))
            }
        );
        assert_eq!(
            parse_args(["status", "--json", "--socket", "/tmp/s.sock"]),
            CliCommand::Status {
                json: true,
                socket: Some(PathBuf::from("/tmp/s.sock"))
            }
        );
        assert_eq!(
            parse_args(["mcp", "--mcp-guard", "/tmp/guard.json"]),
            CliCommand::Mcp {
                socket: None,
                mcp_guard: Some(PathBuf::from("/tmp/guard.json")),
                stdio: false,
            }
        );
        assert_eq!(
            parse_args(["engines", "analyze", "sing-box", "--json", "--socket", "/tmp/s.sock"]),
            CliCommand::EnginesAnalyze {
                engine: EngineKind::SingBox,
                json: true,
                socket: Some(PathBuf::from("/tmp/s.sock")),
            }
        );
        assert_eq!(
            parse_args(["connect", "--no-tun", "--verify", "--json"]),
            CliCommand::Connect {
                no_tun: true,
                verify: true,
                json: true,
                socket: None,
            }
        );
        assert_eq!(
            parse_args(["disconnect", "--socket", "/tmp/s.sock"]),
            CliCommand::Disconnect {
                json: false,
                socket: Some(PathBuf::from("/tmp/s.sock")),
            }
        );
    }

    #[test]
    fn mcp_guard_refuses_when_disabled_in_snapshot_or_guard_file() {
        let mut snapshot = ServiceSnapshot::default();
        assert!(guard_mcp_launch(&snapshot).is_err());

        snapshot.mcp_enabled = true;
        assert!(guard_mcp_launch(&snapshot).is_ok());

        let missing = std::env::temp_dir().join("umiray-nonexistent-guard-12345.json");
        assert!(guard_mcp_file(&missing).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn killswitch_off_talks_directly_to_helper_without_service_or_db() {
        use std::sync::{Arc, Mutex};
        use umiray_core::domain::ProtectionPolicy;
        use umiray_helper::ipc::spawn_helper_server;
        use umiray_helper::HelperRuntime;

        let sock = std::env::temp_dir().join(format!(
            "umiray-cli-ks-{}.sock",
            std::process::id()
        ));
        let mut rt = HelperRuntime::default();
        rt.protection = ProtectionPolicy {
            kill_switch_enabled: true,
            ..ProtectionPolicy::default()
        };
        let shared = Arc::new(Mutex::new(rt));
        let server = spawn_helper_server(&sock, Arc::clone(&shared)).expect("spawn helper");

        let resp = execute_emergency_killswitch_off(Some(&sock)).expect("emergency off");
        assert_eq!(resp, HelperResponse::EmergencyReleased);
        assert!(!shared.lock().unwrap().protection.kill_switch_enabled);

        server.shutdown();
    }
}
