//! Пользовательская фоновая служба ПК (`umiray-service`, D-003, D-015, D-016, T-006).
//!
//! Владеет профилем в зашифрованной SQLite, ревизиями, журналом событий, идемпотентностью
//! команд, взаимодействием с `umiray-helper` и единой проверкой прав для GUI, CLI и MCP.

pub mod ipc;
pub mod lock;

use crate::ipc::{
    write_mcp_guard, ServiceOp, ServiceRequestEnvelope, ServiceResponseEnvelope,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use thiserror::Error;
use umiray_core::domain::{
    DnsAuthority, EngineKind, ProfileDocument, ProtectionPolicy, Revision, RuleAction, Source,
    SourceKind,
};
use umiray_core::parser::{parse_untrusted_payload, reconcile_source_nodes};
use umiray_core::redaction::RedactedProtocolConfig;
use umiray_core::storage::ProfileStore;
use umiray_helper::ipc::HelperClient;
use umiray_helper::{
    check_protocol_compatibility, HelperCompatibility, HelperRequest, HelperResponse,
    HELPER_PROTOCOL_VERSION,
};

pub const SERVICE_IPC_VERSION: u32 = 1;
const MAX_EVENT_HISTORY: usize = 64;
const MAX_IDEMPOTENCY_ENTRIES: usize = 256;

/// Кто инициировал операцию через локальный API службы.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClientActor {
    Gui,
    Cli,
    Mcp,
}

impl ClientActor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gui => "gui",
            Self::Cli => "cli",
            Self::Mcp => "mcp",
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ServiceError {
    #[error("конфликт ревизий: ожидалась {expected:?}, актуальная {actual:?}")]
    RevisionConflict { expected: Revision, actual: Revision },
    #[error("MCP отключён в настройках службы")]
    McpDisabled,
    #[error("агенту MCP запрещено отключать Kill Switch или менять права MCP")]
    McpProtectionForbidden,
}

/// Снимок состояния службы для GUI, CLI и MCP (без секретов).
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
        }
    }
}

impl ServiceSnapshot {
    pub fn from_profile(doc: &ProfileDocument) -> Self {
        let active_engine = doc
            .active_connection()
            .map(|c| c.engine)
            .unwrap_or(EngineKind::Mihomo);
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
        }
    }
}

/// Обезличенное представление узла в ответах службы (секреты и хост скрыты).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedNodeView {
    pub id: String,
    pub source_id: String,
    pub display_name: String,
    pub favorite: bool,
    pub protocol: RedactedProtocolConfig,
}

/// Событие службы для подписчиков (GUI/CLI) с монотонным `seq` для обнаружения пропусков.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceEvent {
    pub seq: u64,
    pub revision: Revision,
    pub actor: ClientActor,
    pub kind: String,
}

/// Лёгкое состояние службы в памяти (совместимость с каркасом T-004 и `umiray-gui`).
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

/// Полноценный рантайм `umiray-service` с SQLite-хранилищем, журналом событий,
/// идемпотентностью запросов и связью с `umiray-helper`.
pub struct ServiceRuntime {
    store: ProfileStore,
    doc: ProfileDocument,
    owner_tag: String,
    helper_client: Option<HelperClient>,
    mcp_guard_path: Option<PathBuf>,
    event_seq: u64,
    events: VecDeque<ServiceEvent>,
    idempotency: BTreeMap<String, ServiceResponseEnvelope>,
    idempotency_order: VecDeque<String>,
}

impl ServiceRuntime {
    pub fn new(store: ProfileStore, owner_tag: impl Into<String>) -> Result<Self, String> {
        let doc = store.load_profile().map_err(|e| e.to_string())?;
        Ok(Self {
            store,
            doc,
            owner_tag: owner_tag.into(),
            helper_client: None,
            mcp_guard_path: None,
            event_seq: 0,
            events: VecDeque::new(),
            idempotency: BTreeMap::new(),
            idempotency_order: VecDeque::new(),
        })
    }

    pub fn with_helper_client(mut self, client: HelperClient) -> Self {
        self.helper_client = Some(client);
        self
    }

    pub fn with_mcp_guard_path(mut self, path: PathBuf) -> Self {
        let _ = write_mcp_guard(&path, self.doc.mcp_enabled);
        self.mcp_guard_path = Some(path);
        self
    }

    pub fn snapshot(&self) -> ServiceSnapshot {
        ServiceSnapshot::from_profile(&self.doc)
    }

    pub fn event_seq(&self) -> u64 {
        self.event_seq
    }

    pub fn handle_request(&mut self, req: ServiceRequestEnvelope) -> ServiceResponseEnvelope {
        if req.client_ipc_version != SERVICE_IPC_VERSION {
            return ServiceResponseEnvelope::Error {
                code: "ipc_version_mismatch".to_string(),
                message: format!(
                    "несовместимая версия IPC клиента {} (служба использует {})",
                    req.client_ipc_version, SERVICE_IPC_VERSION
                ),
                current_revision: Some(self.doc.revision),
            };
        }

        // Ограничения MCP действуют на уровне службы даже при прямом вызове без GUI (Q-012)
        if matches!(req.actor, ClientActor::Mcp) && !self.doc.mcp_enabled {
            return ServiceResponseEnvelope::Error {
                code: "mcp_disabled".to_string(),
                message: "Локальный MCP отключён в настройках службы".to_string(),
                current_revision: Some(self.doc.revision),
            };
        }

        // Проверка идемпотентности для повторённых после обрыва пишущих команд (S-007)
        if let Some(ref req_id) = req.request_id {
            if let Some(cached) = self.idempotency.get(req_id) {
                return mark_idempotent_replay(cached.clone());
            }
        }

        let response = match req.op {
            ServiceOp::Handshake => ServiceResponseEnvelope::HandshakeOk {
                service_ipc_version: SERVICE_IPC_VERSION,
                actor: req.actor,
                mcp_enabled: self.doc.mcp_enabled,
                snapshot: self.snapshot(),
            },
            ServiceOp::GetSnapshot => ServiceResponseEnvelope::Snapshot {
                snapshot: self.snapshot(),
                event_seq: self.event_seq,
            },
            ServiceOp::PollEvents { since_seq } => self.poll_events(since_seq),
            ServiceOp::SwitchEngine {
                expected_revision,
                engine,
            } => self.handle_switch_engine(req.actor, expected_revision, engine),
            ServiceOp::SetMcpEnabled {
                expected_revision,
                enabled,
            } => self.handle_set_mcp_enabled(req.actor, expected_revision, enabled),
            ServiceOp::UpdateProtection {
                expected_revision,
                policy,
            } => self.handle_update_protection(req.actor, expected_revision, policy),
            ServiceOp::ImportSubscription {
                expected_revision,
                source_id,
                source_name,
                source_url,
                raw_payload,
            } => self.handle_import_subscription(
                req.actor,
                expected_revision,
                source_id,
                source_name,
                source_url,
                raw_payload,
            ),
            ServiceOp::ListNodes => ServiceResponseEnvelope::NodesList {
                nodes: self
                    .doc
                    .nodes
                    .iter()
                    .map(|n| RedactedNodeView {
                        id: n.id.clone(),
                        source_id: n.source_id.clone(),
                        display_name: n.effective_display_name().to_string(),
                        favorite: n.favorite,
                        protocol: RedactedProtocolConfig::from(&n.effective_protocol()),
                    })
                    .collect(),
            },
            ServiceOp::CheckHelper => self.handle_check_helper(),
            ServiceOp::ExportRedacted => match self.store.export_redacted() {
                Ok(export) => ServiceResponseEnvelope::RedactedExport { export },
                Err(e) => ServiceResponseEnvelope::Error {
                    code: "export_failed".to_string(),
                    message: e.to_string(),
                    current_revision: Some(self.doc.revision),
                },
            },
        };

        if let Some(req_id) = req.request_id {
            if is_cacheable_write_response(&response) {
                self.record_idempotency(req_id, response.clone());
            }
        }

        response
    }

    fn poll_events(&self, since_seq: u64) -> ServiceResponseEnvelope {
        let oldest_available = self.events.front().map(|e| e.seq).unwrap_or(self.event_seq);
        let resync_required = since_seq < oldest_available.saturating_sub(1);
        let events = if resync_required {
            Vec::new()
        } else {
            self.events
                .iter()
                .filter(|e| e.seq > since_seq)
                .cloned()
                .collect()
        };
        ServiceResponseEnvelope::Events {
            current_seq: self.event_seq,
            events,
            resync_required,
        }
    }

    fn handle_switch_engine(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
        engine: EngineKind,
    ) -> ServiceResponseEnvelope {
        let mut next = self.doc.clone();
        if let Some(conn) = next.active_connection_mut() {
            conn.engine = engine;
        }
        self.commit_mutation(actor, expected_revision, next, "switch_engine")
    }

    fn handle_set_mcp_enabled(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
        enabled: bool,
    ) -> ServiceResponseEnvelope {
        if matches!(actor, ClientActor::Mcp) {
            return ServiceResponseEnvelope::Error {
                code: "mcp_forbidden".to_string(),
                message: "Агенту MCP запрещено изменять флаг включения MCP".to_string(),
                current_revision: Some(self.doc.revision),
            };
        }
        let mut next = self.doc.clone();
        next.mcp_enabled = enabled;
        let resp = self.commit_mutation(actor, expected_revision, next, "set_mcp_enabled");
        if matches!(resp, ServiceResponseEnvelope::MutationApplied { .. }) {
            if let Some(path) = &self.mcp_guard_path {
                let _ = write_mcp_guard(path, enabled);
            }
        }
        resp
    }

    fn handle_update_protection(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
        policy: ProtectionPolicy,
    ) -> ServiceResponseEnvelope {
        if matches!(actor, ClientActor::Mcp) {
            return ServiceResponseEnvelope::Error {
                code: "mcp_protection_forbidden".to_string(),
                message: "Агенту MCP запрещено изменять или отключать Kill Switch".to_string(),
                current_revision: Some(self.doc.revision),
            };
        }

        // Если подключён системный помощник — сверяем версию протокола и применяем политику в helper
        if let Some(helper) = &self.helper_client {
            match helper.send(&HelperRequest::Ping {
                service_protocol: HELPER_PROTOCOL_VERSION,
            }) {
                Ok(HelperResponse::Pong {
                    compatibility: HelperCompatibility::Compatible,
                    ..
                }) => {}
                Ok(HelperResponse::Pong {
                    compatibility: HelperCompatibility::HelperUpgradeRequired,
                    helper_protocol,
                    ..
                }) => {
                    return ServiceResponseEnvelope::Error {
                        code: "helper_upgrade_required".to_string(),
                        message: format!(
                            "Требуется разовое обновление System Helper (протокол v{helper_protocol} < v{HELPER_PROTOCOL_VERSION})"
                        ),
                        current_revision: Some(self.doc.revision),
                    };
                }
                Ok(other) => {
                    return ServiceResponseEnvelope::Error {
                        code: "helper_incompatible".to_string(),
                        message: format!("Неожиданный ответ помощника: {other:?}"),
                        current_revision: Some(self.doc.revision),
                    };
                }
                Err(e) => {
                    return ServiceResponseEnvelope::Error {
                        code: "helper_unreachable".to_string(),
                        message: format!("Системный помощник недоступен: {e}"),
                        current_revision: Some(self.doc.revision),
                    };
                }
            }

            match helper.send(&HelperRequest::ApplyProtection {
                policy: policy.clone(),
                owner_tag: self.owner_tag.clone(),
            }) {
                Ok(HelperResponse::ProtectionApplied { .. }) => {}
                Ok(HelperResponse::Error { code, message }) => {
                    return ServiceResponseEnvelope::Error {
                        code,
                        message,
                        current_revision: Some(self.doc.revision),
                    };
                }
                Ok(other) => {
                    return ServiceResponseEnvelope::Error {
                        code: "helper_error".to_string(),
                        message: format!("Неожиданный ответ ApplyProtection: {other:?}"),
                        current_revision: Some(self.doc.revision),
                    };
                }
                Err(e) => {
                    return ServiceResponseEnvelope::Error {
                        code: "helper_apply_failed".to_string(),
                        message: format!("Ошибка применения защиты через помощника: {e}"),
                        current_revision: Some(self.doc.revision),
                    };
                }
            }
        }

        let mut next = self.doc.clone();
        next.protection = policy;
        self.commit_mutation(actor, expected_revision, next, "update_protection")
    }

    fn handle_import_subscription(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
        source_id: String,
        source_name: String,
        source_url: Option<String>,
        raw_payload: String,
    ) -> ServiceResponseEnvelope {
        if self.doc.revision != expected_revision {
            return ServiceResponseEnvelope::Error {
                code: "revision_conflict".to_string(),
                message: format!(
                    "Конфликт ревизий: ожидалась {}, актуальная {}",
                    expected_revision.0, self.doc.revision.0
                ),
                current_revision: Some(self.doc.revision),
            };
        }

        let parsed = match parse_untrusted_payload(&raw_payload) {
            Ok(p) => p,
            Err(e) => {
                return ServiceResponseEnvelope::Error {
                    code: "parse_error".to_string(),
                    message: e.to_string(),
                    current_revision: Some(self.doc.revision),
                };
            }
        };

        let existing_source_nodes: Vec<_> = self
            .doc
            .nodes
            .iter()
            .filter(|n| n.source_id == source_id)
            .cloned()
            .collect();

        let active_node_id = self
            .doc
            .active_connection()
            .and_then(|c| match &c.active_target {
                Some(RuleAction::Node { node_id }) => Some(node_id.as_str()),
                _ => None,
            });

        let plan = reconcile_source_nodes(
            &source_id,
            &existing_source_nodes,
            &parsed.nodes,
            active_node_id,
        );

        if !plan.is_unambiguous() {
            return ServiceResponseEnvelope::SubscriptionImported {
                revision: self.doc.revision,
                added: 0,
                updated: 0,
                removed: 0,
                ignored_untrusted_sections: parsed.ignored_untrusted_sections,
                conflicts: plan.conflicts,
                idempotent_replay: false,
            };
        }

        let mut next = self.doc.clone();
        if let Some(src) = next.sources.iter_mut().find(|s| s.id == source_id) {
            src.name = source_name;
            src.url = source_url;
        } else {
            next.sources.push(Source {
                id: source_id.clone(),
                name: source_name,
                kind: if source_url.is_some() {
                    SourceKind::SubscriptionUrl
                } else {
                    SourceKind::ImportedFile
                },
                url: source_url,
                etag: None,
                updated_at: None,
                enabled: true,
            });
        }
        next.nodes.retain(|n| n.source_id != source_id);
        next.nodes.extend(plan.resulting_nodes);

        match self
            .store
            .save_profile(expected_revision, next.clone(), actor.as_str(), "import_subscription")
        {
            Ok(rev) => {
                next.revision = rev;
                self.doc = next;
                self.push_event(actor, "subscription_imported");
                ServiceResponseEnvelope::SubscriptionImported {
                    revision: rev,
                    added: plan.added_count,
                    updated: plan.updated_count,
                    removed: plan.removed_ids.len(),
                    ignored_untrusted_sections: parsed.ignored_untrusted_sections,
                    conflicts: Vec::new(),
                    idempotent_replay: false,
                }
            }
            Err(e) => ServiceResponseEnvelope::Error {
                code: "storage_error".to_string(),
                message: e.to_string(),
                current_revision: Some(self.doc.revision),
            },
        }
    }

    fn handle_check_helper(&self) -> ServiceResponseEnvelope {
        let Some(helper) = &self.helper_client else {
            return ServiceResponseEnvelope::HelperStatus {
                reachable: false,
                compatibility: None,
                backend: None,
                message: "Системный помощник не настроен (режим без TUN/Kill Switch)".to_string(),
            };
        };

        match helper.send(&HelperRequest::Ping {
            service_protocol: HELPER_PROTOCOL_VERSION,
        }) {
            Ok(HelperResponse::Pong {
                compatibility,
                backend,
                helper_protocol,
            }) => ServiceResponseEnvelope::HelperStatus {
                reachable: true,
                compatibility: Some(compatibility),
                backend,
                message: format!("Помощник отвечает (protocol v{helper_protocol})"),
            },
            Ok(other) => ServiceResponseEnvelope::HelperStatus {
                reachable: false,
                compatibility: None,
                backend: None,
                message: format!("Неожиданный ответ помощника: {other:?}"),
            },
            Err(e) => ServiceResponseEnvelope::HelperStatus {
                reachable: false,
                compatibility: None,
                backend: None,
                message: e.to_string(),
            },
        }
    }

    fn commit_mutation(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
        mut next_doc: ProfileDocument,
        kind: &str,
    ) -> ServiceResponseEnvelope {
        match self
            .store
            .save_profile(expected_revision, next_doc.clone(), actor.as_str(), kind)
        {
            Ok(new_rev) => {
                next_doc.revision = new_rev;
                self.doc = next_doc;
                self.push_event(actor, kind);
                ServiceResponseEnvelope::MutationApplied {
                    revision: new_rev,
                    snapshot: self.snapshot(),
                    idempotent_replay: false,
                }
            }
            Err(umiray_core::storage::StorageError::RevisionConflict { expected, actual }) => {
                ServiceResponseEnvelope::Error {
                    code: "revision_conflict".to_string(),
                    message: format!(
                        "Конфликт ревизий: ожидалась {}, актуальная {}",
                        expected.0, actual.0
                    ),
                    current_revision: Some(actual),
                }
            }
            Err(e) => ServiceResponseEnvelope::Error {
                code: "storage_error".to_string(),
                message: e.to_string(),
                current_revision: Some(self.doc.revision),
            },
        }
    }

    fn push_event(&mut self, actor: ClientActor, kind: &str) {
        self.event_seq = self.event_seq.saturating_add(1);
        if self.events.len() >= MAX_EVENT_HISTORY {
            self.events.pop_front();
        }
        self.events.push_back(ServiceEvent {
            seq: self.event_seq,
            revision: self.doc.revision,
            actor,
            kind: kind.to_string(),
        });
    }

    fn record_idempotency(&mut self, req_id: String, resp: ServiceResponseEnvelope) {
        if self.idempotency.len() >= MAX_IDEMPOTENCY_ENTRIES {
            if let Some(oldest) = self.idempotency_order.pop_front() {
                self.idempotency.remove(&oldest);
            }
        }
        self.idempotency.insert(req_id.clone(), resp);
        self.idempotency_order.push_back(req_id);
    }
}

fn is_cacheable_write_response(resp: &ServiceResponseEnvelope) -> bool {
    matches!(
        resp,
        ServiceResponseEnvelope::MutationApplied { .. }
            | ServiceResponseEnvelope::SubscriptionImported { .. }
    )
}

fn mark_idempotent_replay(resp: ServiceResponseEnvelope) -> ServiceResponseEnvelope {
    match resp {
        ServiceResponseEnvelope::MutationApplied {
            revision, snapshot, ..
        } => ServiceResponseEnvelope::MutationApplied {
            revision,
            snapshot,
            idempotent_replay: true,
        },
        ServiceResponseEnvelope::SubscriptionImported {
            revision,
            added,
            updated,
            removed,
            ignored_untrusted_sections,
            conflicts,
            ..
        } => ServiceResponseEnvelope::SubscriptionImported {
            revision,
            added,
            updated,
            removed,
            ignored_untrusted_sections,
            conflicts,
            idempotent_replay: true,
        },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use umiray_core::crypto::{SecretKey, StorageCipher};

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

    #[cfg(unix)]
    #[test]
    fn full_unix_ipc_service_helper_idempotency_and_mcp_boundary() {
        use crate::ipc::{
            ensure_service_available, spawn_service_server, ServiceClient, ServiceEndpoint,
            ServiceIpcError,
        };
        use std::sync::{Arc, Mutex};
        use umiray_helper::ipc::{spawn_helper_server, HelperEndpoint};
        use umiray_helper::HelperRuntime;

        let base = std::env::temp_dir().join(format!("umiray-t006-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("mkdir");

        let helper_sock = base.join("helper.sock");
        let service_sock = base.join("service.sock");
        let guard_file = base.join("mcp-guard.json");

        // 1. Запуск helper
        let helper_rt = Arc::new(Mutex::new(HelperRuntime::default()));
        let helper_srv = spawn_helper_server(&helper_sock, helper_rt).expect("spawn helper");

        // 2. Подготовка service runtime с зашифрованной SQLite и связью с helper
        let store = ProfileStore::open_in_memory(StorageCipher::Encrypted(SecretKey::generate()))
            .expect("store");
        let svc_rt = ServiceRuntime::new(store, "uid:1000")
            .expect("runtime")
            .with_helper_client(HelperClient::new(HelperEndpoint::unix(&helper_sock)))
            .with_mcp_guard_path(guard_file.clone());
        let svc_rt = Arc::new(Mutex::new(svc_rt));

        // 3. Проверка MCP без запущенной службы — on-demand callback НЕ вызывается!
        let mut started_by_mcp = false;
        let mcp_err = ensure_service_available(
            &ServiceEndpoint::unix(&service_sock),
            ClientActor::Mcp,
            Some(&guard_file),
            || {
                started_by_mcp = true;
                Ok(())
            },
        )
        .expect_err("mcp must be refused without launching service");
        assert!(matches!(mcp_err, ServiceIpcError::McpDisabledNoLaunch));
        assert!(!started_by_mcp);

        // 4. On-demand запуск службы для CLI
        let mut srv_holder = None;
        let snap = ensure_service_available(
            &ServiceEndpoint::unix(&service_sock),
            ClientActor::Cli,
            Some(&guard_file),
            || {
                let handle = spawn_service_server(&service_sock, Arc::clone(&svc_rt))
                    .map_err(|e| e.to_string())?;
                srv_holder = Some(handle);
                Ok(())
            },
        )
        .expect("cli starts service on demand");
        assert_eq!(snap.revision, Revision(1));

        let gui = ServiceClient::new(ServiceEndpoint::unix(&service_sock), ClientActor::Gui);
        let mcp = ServiceClient::new(ServiceEndpoint::unix(&service_sock), ClientActor::Mcp);

        // 5. Импорт подписки + проверка, что секреты не выдаются в ListNodes
        let imp = gui
            .send(
                ServiceOp::ImportSubscription {
                    expected_revision: Revision(1),
                    source_id: "src-1".to_string(),
                    source_name: "Demo".to_string(),
                    source_url: Some("https://sub.invalid/TOKEN_HIDDEN".to_string()),
                    raw_payload: "vless://11111111-2222-3333-4444-555555555555@hidden.invalid:443#DE-1"
                        .to_string(),
                },
                Some("req-import-1".to_string()),
            )
            .expect("import");
        assert!(matches!(
            imp,
            ServiceResponseEnvelope::SubscriptionImported {
                revision: Revision(2),
                added: 1,
                idempotent_replay: false,
                ..
            }
        ));

        // Повтор той же команды с тем же request_id не создаёт конфликт ревизий и не дублирует запись
        let imp_replay = gui
            .send(
                ServiceOp::ImportSubscription {
                    expected_revision: Revision(1),
                    source_id: "src-1".to_string(),
                    source_name: "Demo".to_string(),
                    source_url: Some("https://sub.invalid/TOKEN_HIDDEN".to_string()),
                    raw_payload: "vless://11111111-2222-3333-4444-555555555555@hidden.invalid:443#DE-1"
                        .to_string(),
                },
                Some("req-import-1".to_string()),
            )
            .expect("idempotent replay");
        assert!(matches!(
            imp_replay,
            ServiceResponseEnvelope::SubscriptionImported {
                revision: Revision(2),
                idempotent_replay: true,
                ..
            }
        ));

        // 6. Применение Kill Switch через связку Service → Helper
        let mut ks = ProtectionPolicy::default();
        ks.kill_switch_enabled = true;
        let prot_resp = gui
            .send(
                ServiceOp::UpdateProtection {
                    expected_revision: Revision(2),
                    policy: ks,
                },
                Some("req-ks-1".to_string()),
            )
            .expect("update protection");
        assert!(matches!(
            prot_resp,
            ServiceResponseEnvelope::MutationApplied {
                revision: Revision(3),
                ..
            }
        ));

        // 7. Включение MCP через GUI -> MCP читает обезличенные узлы, но получает отказ на Kill Switch
        let mcp_on = gui
            .send(
                ServiceOp::SetMcpEnabled {
                    expected_revision: Revision(3),
                    enabled: true,
                },
                None,
            )
            .expect("enable mcp");
        assert!(matches!(
            mcp_on,
            ServiceResponseEnvelope::MutationApplied {
                revision: Revision(4),
                ..
            }
        ));

        let nodes_resp = mcp.send(ServiceOp::ListNodes, None).expect("mcp list nodes");
        let nodes_json = serde_json::to_string(&nodes_resp).unwrap();
        assert!(!nodes_json.contains("11111111-2222-3333-4444-555555555555"));
        assert!(!nodes_json.contains("hidden.invalid"));

        let mcp_ks_denied = mcp
            .send(
                ServiceOp::UpdateProtection {
                    expected_revision: Revision(4),
                    policy: ProtectionPolicy::default(),
                },
                None,
            )
            .expect("mcp ks denied");
        assert!(matches!(
            mcp_ks_denied,
            ServiceResponseEnvelope::Error { ref code, .. } if code == "mcp_protection_forbidden"
        ));

        // 8. Проверка событий (3 мутации — идемпотентный повтор не создал лишнее событие)
        let evs = gui
            .send(ServiceOp::PollEvents { since_seq: 0 }, None)
            .expect("poll events");
        assert!(matches!(
            evs,
            ServiceResponseEnvelope::Events {
                current_seq: 3,
                ref events,
                resync_required: false,
            } if events.len() == 3
        ));

        if let Some(h) = srv_holder {
            h.shutdown();
        }
        helper_srv.shutdown();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn service_reports_helper_upgrade_required_and_event_gap_resync() {
        use umiray_helper::ipc::{spawn_helper_server, HelperEndpoint};
        use umiray_helper::HelperRuntime;
        use std::sync::{Arc, Mutex};

        let sock = std::env::temp_dir().join(format!(
            "umiray-old-helper-{}.sock",
            std::process::id()
        ));
        let mut old_helper = HelperRuntime::default();
        old_helper.protocol_version = 0; // устаревший helper
        let helper_srv =
            spawn_helper_server(&sock, Arc::new(Mutex::new(old_helper))).expect("spawn old helper");

        let store = ProfileStore::open_in_memory(StorageCipher::Plaintext).expect("store");
        let mut rt = ServiceRuntime::new(store, "uid:1000")
            .expect("rt")
            .with_helper_client(HelperClient::new(HelperEndpoint::unix(&sock)));

        let mut ks = ProtectionPolicy::default();
        ks.kill_switch_enabled = true;
        let resp = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Gui,
            request_id: None,
            op: ServiceOp::UpdateProtection {
                expected_revision: Revision(1),
                policy: ks,
            },
        });
        assert!(matches!(
            resp,
            ServiceResponseEnvelope::Error { ref code, .. } if code == "helper_upgrade_required"
        ));

        // Переполнение буфера событий -> PollEvents(since_seq: 0) требует resync
        let mut rev = Revision(1);
        for i in 0..(MAX_EVENT_HISTORY + 5) {
            let engine = if i % 2 == 0 {
                EngineKind::SingBox
            } else {
                EngineKind::Mihomo
            };
            let r = rt.handle_request(ServiceRequestEnvelope {
                client_ipc_version: SERVICE_IPC_VERSION,
                actor: ClientActor::Cli,
                request_id: None,
                op: ServiceOp::SwitchEngine {
                    expected_revision: rev,
                    engine,
                },
            });
            match r {
                ServiceResponseEnvelope::MutationApplied { revision, .. } => rev = revision,
                other => panic!("unexpected: {other:?}"),
            }
        }
        let gap = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Gui,
            request_id: None,
            op: ServiceOp::PollEvents { since_seq: 0 },
        });
        assert!(matches!(
            gap,
            ServiceResponseEnvelope::Events {
                resync_required: true,
                ..
            }
        ));

        helper_srv.shutdown();
    }
}
