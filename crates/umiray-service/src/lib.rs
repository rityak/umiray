//! Пользовательская фоновая служба ПК (`umiray-service`, D-003, D-015, D-016).
//!
//! Владеет профилем, ревизиями, состоянием подключения и общей проверкой команд
//! для GUI, CLI и локального MCP.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use umiray_core::domain::{DnsAuthority, EngineKind, ProtectionPolicy, Revision};
use umiray_helper::{check_protocol_compatibility, HelperCompatibility, HELPER_PROTOCOL_VERSION};

pub const SERVICE_IPC_VERSION: u32 = 1;

/// Кто инициировал операцию через локальный API службы.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClientActor {
    Gui,
    Cli,
    Mcp,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ServiceError {
    #[error("конфликт ревизий: ожидалась {expected:?}, актуальная {actual:?}")]
    RevisionConflict { expected: Revision, actual: Revision },
    #[error("MCP отключён в настройках службы")]
    McpDisabled,
    #[error("агенту MCP запрещено отключать Kill Switch")]
    McpProtectionForbidden,
}

/// Снимок состояния службы для GUI, CLI и MCP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceSnapshot {
    pub revision: Revision,
    pub active_engine: EngineKind,
    pub dns_authority: DnsAuthority,
    pub protection: ProtectionPolicy,
    pub mcp_enabled: bool,
}

impl Default for ServiceSnapshot {
    fn default() -> Self {
        Self {
            revision: Revision(1),
            active_engine: EngineKind::Mihomo,
            dns_authority: DnsAuthority::EngineManaged,
            protection: ProtectionPolicy::default(),
            mcp_enabled: false,
        }
    }
}

/// Внутреннее состояние службы в памяти (каркас для T-006 и T-009).
#[derive(Debug, Default)]
pub struct ServiceState {
    snapshot: ServiceSnapshot,
}

impl ServiceState {
    pub fn snapshot(&self) -> ServiceSnapshot {
        self.snapshot.clone()
    }

    pub fn helper_compatibility(&self, helper_protocol: u32) -> HelperCompatibility {
        check_protocol_compatibility(HELPER_PROTOCOL_VERSION, helper_protocol)
    }

    pub fn set_mcp_enabled(
        &mut self,
        actor: ClientActor,
        expected: Revision,
        enabled: bool,
    ) -> Result<Revision, ServiceError> {
        if matches!(actor, ClientActor::Mcp) {
            return Err(ServiceError::McpProtectionForbidden);
        }
        self.check_revision(expected)?;
        self.snapshot.mcp_enabled = enabled;
        self.snapshot.revision = self.snapshot.revision.next();
        Ok(self.snapshot.revision)
    }

    pub fn update_protection(
        &mut self,
        actor: ClientActor,
        expected: Revision,
        policy: ProtectionPolicy,
    ) -> Result<Revision, ServiceError> {
        if matches!(actor, ClientActor::Mcp) {
            return Err(ServiceError::McpProtectionForbidden);
        }
        self.check_revision(expected)?;
        self.snapshot.protection = policy;
        self.snapshot.revision = self.snapshot.revision.next();
        Ok(self.snapshot.revision)
    }

    pub fn switch_engine(
        &mut self,
        actor: ClientActor,
        expected: Revision,
        engine: EngineKind,
    ) -> Result<Revision, ServiceError> {
        if matches!(actor, ClientActor::Mcp) && !self.snapshot.mcp_enabled {
            return Err(ServiceError::McpDisabled);
        }
        self.check_revision(expected)?;
        self.snapshot.active_engine = engine;
        self.snapshot.revision = self.snapshot.revision.next();
        Ok(self.snapshot.revision)
    }

    fn check_revision(&self, expected: Revision) -> Result<(), ServiceError> {
        if self.snapshot.revision != expected {
            return Err(ServiceError::RevisionConflict {
                expected,
                actual: self.snapshot.revision,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_disabled_by_default_and_cannot_modify_protection() {
        let mut state = ServiceState::default();
        let rev = state.snapshot().revision;

        assert_eq!(
            state.switch_engine(ClientActor::Mcp, rev, EngineKind::SingBox),
            Err(ServiceError::McpDisabled)
        );

        let rev = state
            .set_mcp_enabled(ClientActor::Gui, rev, true)
            .expect("gui enables mcp");

        assert_eq!(
            state.update_protection(ClientActor::Mcp, rev, ProtectionPolicy::default()),
            Err(ServiceError::McpProtectionForbidden)
        );

        let rev2 = state
            .switch_engine(ClientActor::Mcp, rev, EngineKind::SingBox)
            .expect("mcp switches engine when enabled");
        assert_eq!(rev2, rev.next());
    }

    #[test]
    fn concurrent_write_on_stale_revision_returns_conflict() {
        let mut state = ServiceState::default();
        let rev = state.snapshot().revision;

        let next = state
            .switch_engine(ClientActor::Gui, rev, EngineKind::SingBox)
            .expect("first write succeeds");
        assert_eq!(
            state.switch_engine(ClientActor::Cli, rev, EngineKind::Mihomo),
            Err(ServiceError::RevisionConflict {
                expected: rev,
                actual: next,
            })
        );
    }

    #[test]
    fn service_checks_helper_protocol_version() {
        let state = ServiceState::default();
        assert_eq!(
            state.helper_compatibility(HELPER_PROTOCOL_VERSION),
            HelperCompatibility::Compatible
        );
        assert_eq!(
            state.helper_compatibility(0),
            HelperCompatibility::HelperUpgradeRequired
        );
    }
}
