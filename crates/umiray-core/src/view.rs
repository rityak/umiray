//! Общие обезличенные представления состояния для ПК (`umiray-service`) и Android (`umiray-mobile-ffi`).
//!
//! Гарантирует единый JSON-контракт UI (`v2Api.ts`), CLI и мобильного слоя без рассинхрона.

use crate::domain::{
    DnsAuthority, EngineKind, ProfileDocument, ProtectionPolicy, Revision, RuleAction, SourceKind,
};
use crate::redaction::RedactedProtocolConfig;
use serde::{Deserialize, Serialize};

/// Текущее состояние живого подключения ядра (`umiray-service` на ПК или `libXray` на Android).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum ConnectionState {
    #[default]
    Disconnected,
    Connected {
        engine: EngineKind,
        pid: u32,
        mixed_port: u16,
        config_sha256: String,
        rulesets_materialized: bool,
    },
    QdPrepared {
        state_db_path: String,
        args: Vec<String>,
        manage_external_service: bool,
    },
    Error {
        message: String,
    },
}

/// Снимок состояния клиента для GUI, CLI, MCP и Android (без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceSnapshot {
    pub revision: Revision,
    pub active_engine: EngineKind,
    pub dns_authority: DnsAuthority,
    pub protection: ProtectionPolicy,
    pub mcp_enabled: bool,
    #[serde(default)]
    pub sources_count: usize,
    #[serde(default)]
    pub nodes_count: usize,
    #[serde(default)]
    pub active_target: Option<RuleAction>,
    #[serde(default)]
    pub connection: ConnectionState,
}

impl Default for ServiceSnapshot {
    fn default() -> Self {
        Self {
            revision: Revision(1),
            active_engine: EngineKind::Mihomo,
            dns_authority: DnsAuthority::EngineManaged,
            protection: ProtectionPolicy::default(),
            mcp_enabled: false,
            sources_count: 0,
            nodes_count: 0,
            active_target: None,
            connection: ConnectionState::Disconnected,
        }
    }
}

impl ServiceSnapshot {
    pub fn from_profile(doc: &ProfileDocument) -> Self {
        Self::from_profile_with_connection(doc, ConnectionState::Disconnected)
    }

    pub fn from_profile_with_connection(
        doc: &ProfileDocument,
        connection: ConnectionState,
    ) -> Self {
        let active_engine = doc
            .active_connection()
            .map(|c| c.engine)
            .unwrap_or(EngineKind::Mihomo);
        let active_target = doc
            .active_connection()
            .and_then(|c| c.active_target.clone());
        let dns_authority = doc
            .active_route_profile()
            .map(|r| r.dns_authority.clone())
            .unwrap_or(DnsAuthority::EngineManaged);
        Self {
            revision: doc.revision,
            active_engine,
            dns_authority,
            protection: doc.protection.clone(),
            mcp_enabled: doc.mcp_enabled,
            sources_count: doc.sources.len(),
            nodes_count: doc.nodes.len(),
            active_target,
            connection,
        }
    }
}

/// Обезличенное представление узла (секреты и хост скрыты).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedNodeView {
    pub id: String,
    pub source_id: String,
    pub display_name: String,
    pub favorite: bool,
    pub protocol: RedactedProtocolConfig,
}

/// Обезличенное представление источника подписки (без раскрытия сырого URL).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedSourceView {
    pub id: String,
    pub name: String,
    pub kind: SourceKind,
    pub has_url: bool,
    pub nodes_count: usize,
    pub updated_at: Option<u64>,
    pub etag: Option<String>,
    pub enabled: bool,
    #[serde(flatten)]
    pub subscription: crate::domain::SourceSubscriptionMetadata,
}

/// Результат замера задержки отдельного узла.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodePingResult {
    pub node_id: String,
    pub latency_ms: Option<u32>,
    pub error: Option<String>,
}
