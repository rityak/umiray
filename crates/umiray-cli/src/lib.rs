//! CLI, адаптер `umiray mcp` (stdio) и автономный `umiray --killswitch-off` (D-003, D-014, D-016).

use serde::{Deserialize, Serialize};
use umiray_service::ServiceSnapshot;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Status { json: bool },
    KillSwitchOff,
    Mcp,
    Help,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpRefusal {
    pub error: String,
    pub reason: String,
}

/// Разбирает аргументы CLI без обращения к пользовательской БД (критично для `--killswitch-off`).
pub fn parse_args<I, S>(args: I) -> CliCommand
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    if items.iter().any(|arg| arg == "--killswitch-off") {
        return CliCommand::KillSwitchOff;
    }
    match items.first().map(String::as_str) {
        Some("status") => CliCommand::Status {
            json: items.iter().any(|arg| arg == "--json"),
        },
        Some("mcp") => CliCommand::Mcp,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_emergency_killswitch_flag_with_highest_priority() {
        assert_eq!(parse_args(["--killswitch-off"]), CliCommand::KillSwitchOff);
        assert_eq!(
            parse_args(["status", "--killswitch-off"]),
            CliCommand::KillSwitchOff
        );
        assert_eq!(
            parse_args(["status", "--json"]),
            CliCommand::Status { json: true }
        );
        assert_eq!(parse_args(["mcp"]), CliCommand::Mcp);
    }

    #[test]
    fn mcp_guard_refuses_when_disabled_in_snapshot() {
        let mut snapshot = ServiceSnapshot::default();
        assert!(guard_mcp_launch(&snapshot).is_err());

        snapshot.mcp_enabled = true;
        assert!(guard_mcp_launch(&snapshot).is_ok());
    }
}
