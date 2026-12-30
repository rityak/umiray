//! Пользовательская фоновая служба ПК (`umiray-service`, D-003, D-015, D-016, T-006).
//!
//! Владеет профилем в зашифрованной SQLite, ревизиями, журналом событий, идемпотентностью
//! команд, взаимодействием с `umiray-helper` и единой проверкой прав для GUI, CLI и MCP.

pub mod ipc;
pub mod lock;
pub mod probe;
pub mod qd;
pub mod rulesets;
pub mod subscription;
pub mod supervisor;
mod verified;

use crate::ipc::{
    write_mcp_guard, ServiceOp, ServiceRequestEnvelope, ServiceResponseEnvelope,
};
use crate::probe::parse_core_log_line;
use crate::qd::QdLaunchPlan;
use crate::rulesets::materialize_catalog;
use crate::supervisor::{CoreSupervisor, RunningCoreProcess};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use umiray_core::compiler::ruleset::RuleSetCatalog;
use umiray_core::compiler::{
    analyze_engine_compatibility, compile_profile, CompileOptions, CompiledConfig,
};
use umiray_core::deps::{
    default_cores_cache_dir, load_verified_installed_core, pinned_core_for_current_platform,
    InstalledCoreRecord,
};
use umiray_core::diagnostics::{
    DiagnosticEvent, EventJournal, LogLevel, TunnelProbeResult,
};
use umiray_core::domain::{
    EngineKind, NodeOverride, ProfileDocument, ProtectionPolicy, Revision, RuleAction, Source,
    SourceKind,
};
use umiray_core::parser::{compute_node_fingerprint, parse_untrusted_payload, reconcile_source_nodes, ParseError, ParsedNode};
use umiray_core::redaction::RedactedProtocolConfig;
use umiray_core::settings::{
    compute_effective_overrides, validate_advanced_settings, validate_qd_settings,
    validate_vpn_settings, AdvancedEngineSettings, QdSettings, SettingsBundle, VpnSettings,
};
use umiray_core::storage::ProfileStore;
use umiray_core::verify::MIN_STALL_CHECK_BYTES;
use umiray_helper::ipc::HelperClient;
use umiray_helper::{
    check_protocol_compatibility, HelperCompatibility, HelperRequest, HelperResponse,
    HELPER_PROTOCOL_VERSION,
};
use url::Url;

pub const SERVICE_IPC_VERSION: u32 = 1;
pub const MAX_CLIPBOARD_BYTES: usize = 512 * 1024;
const MAX_EVENT_HISTORY: usize = 64;
const MAX_IDEMPOTENCY_ENTRIES: usize = 256;

fn normalized_subscription_url(raw: &str) -> Option<Url> {
    let raw = raw.trim();
    if raw.chars().any(|ch| ch.is_whitespace() || ch.is_control()) || raw.contains('\\') {
        return None;
    }
    let mut url = Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "https" | "http")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    url.set_fragment(None);
    Some(url)
}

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

pub use umiray_core::view::{ConnectionState, RedactedNodeView, ServiceSnapshot};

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

/// Тип функции проверки работоспособности туннеля (>32 КиБ против тихого TCP stall, D-016).
pub type TunnelVerifierFn = Box<dyn Fn(&CompiledConfig) -> TunnelProbeResult + Send + Sync>;

/// Полноценный рантайм `umiray-service` с SQLite-хранилищем, журналом событий,
/// диагностикой, супервизором ядра, автооткатом при сбое >32 КиБ и связью с `umiray-helper`.
pub struct ServiceRuntime {
    store: ProfileStore,
    doc: ProfileDocument,
    owner_tag: String,
    helper_client: Option<HelperClient>,
    mcp_guard_path: Option<PathBuf>,
    cores_dir: PathBuf,
    rulesets_dir: PathBuf,
    profile_db_path: PathBuf,
    supervisor: CoreSupervisor,
    active_process: Option<RunningCoreProcess>,
    connection: ConnectionState,
    last_enable_tun: Option<bool>,
    journal: EventJournal,
    tunnel_verifier: Option<TunnelVerifierFn>,
    live_config: Option<(CompiledConfig, InstalledCoreRecord)>,
    event_seq: u64,
    events: VecDeque<ServiceEvent>,
    idempotency: BTreeMap<String, ServiceResponseEnvelope>,
    idempotency_order: VecDeque<String>,
}

impl ServiceRuntime {
    pub fn new(store: ProfileStore, owner_tag: impl Into<String>) -> Result<Self, String> {
        let doc = store.load_profile().map_err(|e| e.to_string())?;
        let runtime_dir = std::env::temp_dir().join("umiray-runtime");
        let rulesets_dir = runtime_dir.join("rulesets");
        let profile_db_path = runtime_dir.join("profile.db");
        let supervisor =
            CoreSupervisor::new(&runtime_dir).with_safe_paths(vec![rulesets_dir.clone()]);
        Ok(Self {
            store,
            doc,
            owner_tag: owner_tag.into(),
            helper_client: None,
            mcp_guard_path: None,
            cores_dir: default_cores_cache_dir(),
            rulesets_dir,
            profile_db_path,
            supervisor,
            active_process: None,
            connection: ConnectionState::Disconnected,
            last_enable_tun: None,
            journal: EventJournal::default(),
            tunnel_verifier: None,
            live_config: None,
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

    pub fn with_runtime_dir(mut self, dir: PathBuf) -> Self {
        self.rulesets_dir = dir.join("rulesets");
        self.supervisor =
            CoreSupervisor::new(dir).with_safe_paths(vec![self.rulesets_dir.clone()]);
        self
    }

    pub fn with_cores_dir(mut self, dir: PathBuf) -> Self {
        self.cores_dir = dir;
        self
    }

    pub fn with_rulesets_dir(mut self, dir: PathBuf) -> Self {
        self.supervisor.add_safe_path(&dir);
        self.rulesets_dir = dir;
        self
    }

    pub fn with_profile_db_path(mut self, path: PathBuf) -> Self {
        self.profile_db_path = path;
        self
    }

    pub fn with_tunnel_verifier(mut self, verifier: TunnelVerifierFn) -> Self {
        self.tunnel_verifier = Some(verifier);
        self
    }

    pub fn journal(&self) -> &EventJournal {
        &self.journal
    }

    pub fn supervisor(&self) -> &CoreSupervisor {
        &self.supervisor
    }

    pub fn snapshot(&self) -> ServiceSnapshot {
        ServiceSnapshot::from_profile_with_connection(&self.doc, self.connection.clone())
    }

    /// Переносит накопленные строки stdout/stderr живого процесса ядра в `EventJournal` со скраббингом секретов (S-008).
    pub fn ingest_live_core_logs(&mut self) -> usize {
        let Some((engine, lines)) = self
            .active_process
            .as_ref()
            .map(|p| (p.engine(), p.drain_logs()))
        else {
            return 0;
        };
        if lines.is_empty() {
            return 0;
        }
        let secret_vals = self.collect_secret_values();
        let refs: Vec<&str> = secret_vals.iter().map(String::as_str).collect();
        let ts = now_unix_secs();
        let count = lines.len();
        for line in lines {
            let ev = parse_core_log_line(engine, ts, &line);
            self.journal.push_scrubbed(ev, &refs);
        }
        count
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
            ServiceOp::InspectManual { engine } => self.handle_manual_get(req.actor, engine),
            ServiceOp::PatchManual { expected_revision, engine, changes } => self.handle_manual_patch(req.actor, expected_revision, engine, changes),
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
                false,
            ),
            ServiceOp::ImportClipboardNodes {
                expected_revision,
                source_id,
                source_name,
                raw_payload,
            } => self.handle_import_subscription(
                req.actor,
                expected_revision,
                source_id,
                source_name,
                None,
                raw_payload,
                true,
            ),
            ServiceOp::PreviewClipboardImport { raw_payload } => {
                self.handle_preview_clipboard_import(&raw_payload)
            }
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
            ServiceOp::UpdateNodeTechnical {
                expected_revision,
                node_id,
                override_cfg,
                verify_tunnel,
            } => self.handle_update_node_technical(
                req.actor,
                expected_revision,
                node_id,
                override_cfg,
                verify_tunnel,
            ),
            ServiceOp::PreviewConfig { engine } => self.handle_preview_config(engine),
            ServiceOp::AnalyzeEngineSwitch { target_engine } => {
                ServiceResponseEnvelope::EngineCompatibility {
                    report: analyze_engine_compatibility(&self.doc, target_engine),
                }
            }
            ServiceOp::QueryDiagnostics { query } => {
                self.ingest_live_core_logs();
                ServiceResponseEnvelope::DiagnosticsPage {
                    page: self.journal.query(&query),
                }
            }
            ServiceOp::GetSettings => self.handle_get_settings(),
            ServiceOp::UpdateVpnSettings {
                expected_revision,
                settings,
                verify_tunnel,
            } => self.handle_update_vpn_settings(req.actor, expected_revision, settings, verify_tunnel),
            ServiceOp::UpdateQdSettings {
                expected_revision,
                settings,
            } => self.handle_update_qd_settings(req.actor, expected_revision, settings),
            ServiceOp::UpdateAdvancedSettings {
                expected_revision,
                settings,
                verify_tunnel,
            } => self.handle_update_advanced_settings(
                req.actor,
                expected_revision,
                settings,
                verify_tunnel,
            ),
            ServiceOp::Connect {
                enable_tun,
                verify_tunnel,
            } => self.handle_connect(req.actor, enable_tun, verify_tunnel),
            ServiceOp::Disconnect => self.handle_disconnect(req.actor),
            ServiceOp::CheckHelper => self.handle_check_helper(),
            ServiceOp::ExportRedacted => match self.store.export_redacted() {
                Ok(export) => ServiceResponseEnvelope::RedactedExport { export },
                Err(e) => ServiceResponseEnvelope::Error {
                    code: "export_failed".to_string(),
                    message: e.to_string(),
                    current_revision: Some(self.doc.revision),
                },
            },
            ServiceOp::SelectTarget {
                expected_revision,
                target,
            } => self.handle_select_target(req.actor, expected_revision, target),
            ServiceOp::ListEngines => self.handle_list_engines(),
            ServiceOp::InspectLegacyV1 { db_path } => self.handle_inspect_legacy_v1(db_path),
            ServiceOp::ImportLegacyV1 {
                expected_revision,
                db_path,
                options,
            } => self.handle_import_legacy_v1(req.actor, expected_revision, db_path, options),
            ServiceOp::FetchSubscriptionUrl {
                expected_revision,
                source_id,
                source_name,
                url,
            } => self.handle_fetch_subscription_url(
                req.actor,
                expected_revision,
                source_id,
                source_name,
                url,
            ),
            ServiceOp::RefreshSubscription {
                expected_revision,
                source_id,
            } => self.handle_refresh_subscription(req.actor, expected_revision, source_id),
            ServiceOp::ListRoutePresets => self.handle_list_route_presets(),
            ServiceOp::SelectRoutePreset {
                expected_revision,
                preset_id,
            } => self.handle_select_route_preset(req.actor, expected_revision, preset_id, None),
            ServiceOp::ApplySmartRu { expected_revision, node_id } => self.handle_select_route_preset(
                req.actor, expected_revision, "preset-smart-ru".to_string(), Some(node_id),
            ),
            ServiceOp::ListSources => self.handle_list_sources(),
            ServiceOp::RefreshAllSubscriptions { expected_revision } => {
                self.handle_refresh_all_subscriptions(req.actor, expected_revision)
            }
            ServiceOp::DeleteSource {
                expected_revision,
                source_id,
            } => self.handle_delete_source(req.actor, expected_revision, source_id),
            ServiceOp::PingNodes {
                node_ids,
                timeout_ms,
            } => self.handle_ping_nodes(node_ids, timeout_ms),
            ServiceOp::ExportEncryptedBackup { password } => {
                self.handle_export_encrypted_backup(req.actor, &password)
            }
            ServiceOp::ImportEncryptedBackup {
                expected_revision,
                password,
                backup_json,
            } => self.handle_import_encrypted_backup(
                req.actor,
                expected_revision,
                &password,
                &backup_json,
            ),
            ServiceOp::InstallEngine { engine } => self.handle_install_engine(req.actor, engine),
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

    fn prepare_compiled_for_engine(
        &mut self,
        doc: &ProfileDocument,
        engine: EngineKind,
        enable_tun: Option<bool>,
    ) -> Result<(CompiledConfig, InstalledCoreRecord, bool), (String, String)> {
        let report = analyze_engine_compatibility(doc, engine);
        if !report.can_activate {
            return Err((
                "incompatible_engine".to_string(),
                format!(
                    "Профиль несовместим с {:?}: {}",
                    engine,
                    report.blocking_errors.join("; ")
                ),
            ));
        }

        let Some(spec) = pinned_core_for_current_platform(engine) else {
            return Err((
                "unsupported_platform".to_string(),
                format!("Для текущей ОС нет закреплённой сборки {:?}", engine),
            ));
        };
        let Some(installed) = load_verified_installed_core(spec, &self.cores_dir) else {
            return Err((
                "core_not_installed".to_string(),
                format!(
                    "Ядро {:?} не установлено или не прошло проверку SHA-256 в {}",
                    engine,
                    self.cores_dir.display()
                ),
            ));
        };

        let base_catalog = RuleSetCatalog::default();
        let (mihomo_bin, singbox_bin) = match engine {
            EngineKind::Mihomo | EngineKind::Miray => (
                Some((installed.binary_path.as_path(), installed.binary_sha256.as_str())),
                None,
            ),
            EngineKind::SingBox => (
                None,
                Some((installed.binary_path.as_path(), installed.binary_sha256.as_str())),
            ),
            EngineKind::Qd | EngineKind::Xray => (None, None),
        };
        let resolved_catalog =
            materialize_catalog(&base_catalog, &self.rulesets_dir, mihomo_bin, singbox_bin)
                .map_err(|e| ("ruleset_materialize_failed".to_string(), e.to_string()))?;
        self.supervisor.add_safe_path(&self.rulesets_dir);

        let opts = CompileOptions {
            engine_override: Some(engine),
            mixed_port_override: None,
            enable_tun_override: enable_tun,
            ruleset_catalog: resolved_catalog,
        };
        let compiled =
            compile_profile(doc, &opts).map_err(|e| ("compile_error".to_string(), e.to_string()))?;
        self.supervisor
            .validate_config_with_binary(
                &installed.binary_path,
                &installed.binary_sha256,
                &compiled,
            )
            .map_err(|e| ("core_validation_failed".to_string(), e.to_string()))?;

        Ok((compiled, installed, true))
    }

    fn stop_active_process(&mut self) {
        self.ingest_live_core_logs();
        if let Some(proc) = self.active_process.take() {
            proc.stop();
        }
        self.live_config = None;
        self.supervisor.stop();
    }

    fn handle_connect(
        &mut self,
        actor: ClientActor,
        enable_tun: Option<bool>,
        verify_tunnel: bool,
    ) -> ServiceResponseEnvelope {
        let Some(conn) = self.doc.active_connection().cloned() else {
            return ServiceResponseEnvelope::Error {
                code: "missing_connection".to_string(),
                message: "Отсутствует активный профиль подключения".to_string(),
                current_revision: Some(self.doc.revision),
            };
        };
        let engine = conn.engine;

        if matches!(engine, EngineKind::Qd) {
            let Some(spec) = pinned_core_for_current_platform(EngineKind::Qd) else {
                return ServiceResponseEnvelope::Error {
                    code: "unsupported_platform".to_string(),
                    message: "QD не поддерживается на текущей платформе".to_string(),
                    current_revision: Some(self.doc.revision),
                };
            };
            let Some(installed) = load_verified_installed_core(spec, &self.cores_dir) else {
                return ServiceResponseEnvelope::Error {
                    code: "core_not_installed".to_string(),
                    message: format!(
                        "Ядро QD не установлено или не прошло проверку SHA-256 в {}",
                        self.cores_dir.display()
                    ),
                    current_revision: Some(self.doc.revision),
                };
            };
            let qd_dir = self
                .rulesets_dir
                .parent()
                .unwrap_or(&self.rulesets_dir)
                .join("qd-state");
            match QdLaunchPlan::build(
                &self.doc.qd_settings,
                &installed,
                &self.profile_db_path,
                &qd_dir,
            ) {
                Ok(plan) => {
                    self.stop_active_process();
                    self.connection = ConnectionState::QdPrepared {
                        state_db_path: plan.state_db_path.display().to_string(),
                        args: plan.args,
                        manage_external_service: plan.manage_external_service,
                    };
                    self.push_event(actor, "connected_qd");
                    self.record_diag(
                        LogLevel::Info,
                        actor.as_str(),
                        Some("qd_prepared"),
                        None,
                        format!(
                            "Автономный план QD подтверждён (SHA-256 OK, изолированная БД {})",
                            plan.state_db_path.display()
                        ),
                    );
                    return ServiceResponseEnvelope::Connected {
                        snapshot: self.snapshot(),
                        probe: None,
                        warnings: Vec::new(),
                        idempotent_replay: false,
                    };
                }
                Err(e) => {
                    return ServiceResponseEnvelope::Error {
                        code: "qd_plan_error".to_string(),
                        message: e.to_string(),
                        current_revision: Some(self.doc.revision),
                    };
                }
            }
        }

        let doc_snapshot = self.doc.clone();
        let (compiled, installed, rulesets_materialized) =
            match self.prepare_compiled_for_engine(&doc_snapshot, engine, enable_tun) {
                Ok(v) => v,
                Err((code, message)) => {
                    return ServiceResponseEnvelope::Error {
                        code,
                        message,
                        current_revision: Some(self.doc.revision),
                    };
                }
            };

        let mixed_port = conn.vpn_settings.mixed_port;
        self.stop_active_process();
        let proc = match self.supervisor.spawn_core_process(
            &installed.binary_path,
            &installed.binary_sha256,
            &compiled,
            mixed_port,
            Duration::from_secs(5),
        ) {
            Ok(p) => p,
            Err(e) => {
                self.connection = ConnectionState::Error {
                    message: e.to_string(),
                };
                self.record_diag(
                    LogLevel::Error,
                    actor.as_str(),
                    Some("core_spawn_failed"),
                    None,
                    format!("Не удалось запустить ядро {:?}: {e}", engine),
                );
                return ServiceResponseEnvelope::Error {
                    code: "core_spawn_failed".to_string(),
                    message: e.to_string(),
                    current_revision: Some(self.doc.revision),
                };
            }
        };

        let pid = proc.pid();
        let config_sha256 = proc.config_sha256().to_string();
        self.active_process = Some(proc);
        self.last_enable_tun = enable_tun;

        let probe_opt = if verify_tunnel {
            let probe = self.verify_transfer(&compiled, mixed_port);
            if !probe.passes_stall_check() {
                self.stop_active_process();
                self.connection = ConnectionState::Disconnected;
                self.record_diag(
                    LogLevel::Warn,
                    actor.as_str(),
                    Some("connect_stall_rollback"),
                    None,
                    format!(
                        "Подключение {:?} отменено: получено {} Б (< {} Б): {}",
                        engine, probe.transferred_bytes, MIN_STALL_CHECK_BYTES, probe.detail
                    ),
                );
                return ServiceResponseEnvelope::ChangeRolledBack {
                    restored_revision: self.doc.revision,
                    reason: format!(
                        "Проверка подключения не прошла порог >= {} Б (получено {} Б)",
                        MIN_STALL_CHECK_BYTES, probe.transferred_bytes
                    ),
                    probe,
                    idempotent_replay: false,
                };
            }
            Some(probe)
        } else {
            None
        };

        self.live_config = Some((compiled.clone(), installed));
        self.connection = ConnectionState::Connected {
            engine,
            pid,
            mixed_port,
            config_sha256,
            rulesets_materialized,
        };
        self.ingest_live_core_logs();
        self.push_event(actor, "connected");
        self.record_diag(
            LogLevel::Info,
            actor.as_str(),
            Some("core_connected"),
            None,
            format!("Ядро {:?} запущено (pid={pid}, mixed_port={mixed_port})", engine),
        );

        ServiceResponseEnvelope::Connected {
            snapshot: self.snapshot(),
            probe: probe_opt,
            warnings: compiled.plan.warnings,
            idempotent_replay: false,
        }
    }

    fn handle_disconnect(&mut self, actor: ClientActor) -> ServiceResponseEnvelope {
        self.stop_active_process();
        self.connection = ConnectionState::Disconnected;
        self.push_event(actor, "disconnected");
        self.record_diag(
            LogLevel::Info,
            actor.as_str(),
            Some("core_disconnected"),
            None,
            "Подключение ядра остановлено, временный 0600-конфиг удалён".to_string(),
        );
        ServiceResponseEnvelope::Disconnected {
            snapshot: self.snapshot(),
            idempotent_replay: false,
        }
    }

    fn handle_switch_engine(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
        engine: EngineKind,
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

        let mut next = self.doc.clone();
        if let Some(conn) = next.active_connection_mut() {
            conn.engine = engine;
        }

        // Если активного живого процесса нет — быстрое переключение конфигурации профиля.
        if self.active_process.is_none() || matches!(engine, EngineKind::Qd) {
            if matches!(engine, EngineKind::Qd) && self.active_process.is_some() {
                self.stop_active_process();
                self.connection = ConnectionState::Disconnected;
            }
            return self.commit_mutation(actor, expected_revision, next, "switch_engine");
        }

        self.apply_verified(actor, expected_revision, next, "switch_engine", None)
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
        deduplicate_existing_nodes: bool,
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

        let source_exists = self.doc.sources.iter().any(|source| source.id == source_id);
        if deduplicate_existing_nodes && (raw_payload.len() > MAX_CLIPBOARD_BYTES || source_exists) {
            return ServiceResponseEnvelope::Error {
                code: "invalid_clipboard_import".to_string(),
                message: "Недопустимый импорт из буфера".to_string(),
                current_revision: Some(self.doc.revision),
            };
        }
        if !source_exists
            && source_url
                .as_deref()
                .and_then(normalized_subscription_url)
                .is_some_and(|url| self.has_subscription_url(&url))
        {
            return ServiceResponseEnvelope::Error {
                code: "duplicate_subscription_url".to_string(),
                message: "Подписка уже добавлена".to_string(),
                current_revision: Some(self.doc.revision),
            };
        }
        let mut parsed = match parse_untrusted_payload(&raw_payload) {
            Ok(parsed) => parsed,
            Err(error) => {
                let message = if matches!(error, ParseError::ProviderNoticeOnly { .. }) {
                    "Поставщик не вернул конфигурации узлов".to_string()
                } else {
                    error.to_string()
                };
                return ServiceResponseEnvelope::Error {
                    code: "parse_error".to_string(),
                    message,
                    current_revision: Some(self.doc.revision),
                };
            }
        };

        let skipped_existing = if deduplicate_existing_nodes {
            self.filter_clipboard_nodes(&mut parsed.nodes)
        } else {
            0
        };
        if deduplicate_existing_nodes && parsed.nodes.is_empty() {
            return ServiceResponseEnvelope::SubscriptionImported {
                revision: self.doc.revision,
                added: 0,
                skipped_existing,
                updated: 0,
                removed: 0,
                ignored_untrusted_sections: parsed.ignored_untrusted_sections,
                conflicts: Vec::new(),
                idempotent_replay: false,
            };
        }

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
                skipped_existing,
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
        if let Some(first_node) = next.nodes.first().cloned() {
            if let Some(conn) = next.active_connection_mut() {
                if conn.active_target.is_none() {
                    conn.active_target = Some(RuleAction::Node {
                        node_id: first_node.id,
                    });
                }
            }
        }

        match self.store.save_profile(
            expected_revision,
            next.clone(),
            actor.as_str(),
            "import_subscription",
        ) {
            Ok(rev) => {
                next.revision = rev;
                self.doc = next;
                self.push_event(actor, "subscription_imported");
                ServiceResponseEnvelope::SubscriptionImported {
                    revision: rev,
                    added: plan.added_count,
                    skipped_existing,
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

    fn handle_preview_clipboard_import(&self, raw: &str) -> ServiceResponseEnvelope {
        let invalid = || ServiceResponseEnvelope::ClipboardImportPreview {
            kind: "invalid".to_string(),
            total_count: 0,
            new_count: 0,
            existing_count: 0,
            duplicate_url: false,
        };
        if raw.len() > MAX_CLIPBOARD_BYTES {
            return invalid();
        }
        if let Some(url) = normalized_subscription_url(raw) {
            let duplicate_url = self.has_subscription_url(&url);
            return ServiceResponseEnvelope::ClipboardImportPreview {
                kind: "url".to_string(),
                total_count: 1,
                new_count: usize::from(!duplicate_url),
                existing_count: usize::from(duplicate_url),
                duplicate_url,
            };
        }

        let Ok(mut parsed) = parse_untrusted_payload(raw) else {
            return invalid();
        };
        let existing_count = self.filter_clipboard_nodes(&mut parsed.nodes);
        let new_count = parsed.nodes.len();
        if new_count + existing_count == 0 {
            return invalid();
        }
        ServiceResponseEnvelope::ClipboardImportPreview {
            kind: "nodes".to_string(),
            total_count: new_count + existing_count,
            new_count,
            existing_count,
            duplicate_url: false,
        }
    }

    fn filter_clipboard_nodes(&self, nodes: &mut Vec<ParsedNode>) -> usize {
        use std::collections::BTreeSet;

        let known: BTreeSet<_> = self
            .doc
            .nodes
            .iter()
            .map(|node| {
                node.external_key
                    .clone()
                    .unwrap_or_else(|| compute_node_fingerprint(&node.protocol))
            })
            .collect();
        let mut seen = BTreeSet::new();
        let mut skipped_existing = 0;
        nodes.retain(|node| {
            if !seen.insert(node.fingerprint.clone()) {
                return false;
            }
            if known.contains(&node.fingerprint) {
                skipped_existing += 1;
                return false;
            }
            true
        });
        skipped_existing
    }

    fn has_subscription_url(&self, url: &Url) -> bool {
        self.doc.sources.iter().any(|source| {
            source
                .url
                .as_deref()
                .and_then(normalized_subscription_url)
                .as_ref()
                == Some(url)
        })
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

    fn handle_get_settings(&self) -> ServiceResponseEnvelope {
        let Some(conn) = self.doc.active_connection() else {
            return ServiceResponseEnvelope::Error {
                code: "missing_connection".to_string(),
                message: "Отсутствует активный профиль подключения".to_string(),
                current_revision: Some(self.doc.revision),
            };
        };
        let effective_overrides = compute_effective_overrides(
            conn.engine,
            &conn.vpn_settings,
            &conn.advanced,
            &self.doc.protection,
        );
        ServiceResponseEnvelope::Settings {
            revision: self.doc.revision,
            bundle: SettingsBundle {
                active_engine: conn.engine,
                vpn: conn.vpn_settings.clone(),
                qd: self.doc.qd_settings.clone(),
                advanced: conn.advanced.clone(),
                effective_overrides,
            },
        }
    }

    fn handle_update_vpn_settings(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
        settings: VpnSettings,
        verify_tunnel: bool,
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
        if let Err(e) = validate_vpn_settings(&settings) {
            return ServiceResponseEnvelope::Error {
                code: "invalid_settings".to_string(),
                message: e.to_string(),
                current_revision: Some(self.doc.revision),
            };
        }
        if matches!(actor, ClientActor::Mcp) {
            if let Some(current) = self.doc.active_connection().map(|c| &c.vpn_settings) {
                if settings.allow_lan != current.allow_lan
                    || settings.mixed_port != current.mixed_port
                {
                    return ServiceResponseEnvelope::Error {
                        code: "mcp_setting_forbidden".to_string(),
                        message: "Агенту MCP запрещено изменять allow_lan и mixed_port".to_string(),
                        current_revision: Some(self.doc.revision),
                    };
                }
            }
        }

        let mut candidate = self.doc.clone();
        if let Some(conn) = candidate.active_connection_mut() {
            conn.vpn_settings = settings;
        }
        self.apply_settings_candidate(
            actor,
            expected_revision,
            candidate,
            "update_vpn_settings",
            verify_tunnel,
        )
    }

    fn handle_update_qd_settings(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
        settings: QdSettings,
    ) -> ServiceResponseEnvelope {
        if matches!(actor, ClientActor::Mcp) {
            return ServiceResponseEnvelope::Error {
                code: "mcp_setting_forbidden".to_string(),
                message: "Агенту MCP запрещено изменять настройки автономного QD".to_string(),
                current_revision: Some(self.doc.revision),
            };
        }
        if let Err(e) = validate_qd_settings(&settings) {
            return ServiceResponseEnvelope::Error {
                code: "invalid_settings".to_string(),
                message: e.to_string(),
                current_revision: Some(self.doc.revision),
            };
        }
        let mut candidate = self.doc.clone();
        candidate.qd_settings = settings;
        self.commit_mutation(actor, expected_revision, candidate, "update_qd_settings")
    }

    fn handle_update_advanced_settings(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
        settings: AdvancedEngineSettings,
        verify_tunnel: bool,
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
        if let Err(e) = validate_advanced_settings(&settings) {
            return ServiceResponseEnvelope::Error {
                code: "invalid_settings".to_string(),
                message: e.to_string(),
                current_revision: Some(self.doc.revision),
            };
        }
        if matches!(actor, ClientActor::Mcp) {
            if let Some(current) = self.doc.active_connection().map(|c| &c.advanced) {
                if settings.mihomo.raw_overrides != current.mihomo.raw_overrides
                    || settings.singbox.raw_overrides != current.singbox.raw_overrides
                {
                    return ServiceResponseEnvelope::Error {
                        code: "mcp_setting_forbidden".to_string(),
                        message: "Агенту MCP запрещено изменять raw_overrides".to_string(),
                        current_revision: Some(self.doc.revision),
                    };
                }
            }
        }

        let mut candidate = self.doc.clone();
        if let Some(conn) = candidate.active_connection_mut() {
            conn.advanced = settings;
        }
        self.apply_settings_candidate(
            actor,
            expected_revision,
            candidate,
            "update_advanced_settings",
            verify_tunnel,
        )
    }

    fn handle_manual_get(&self, actor: ClientActor, engine: EngineKind) -> ServiceResponseEnvelope {
        match umiray_core::manual::inspect(&self.doc, engine) {
            Ok(mut config) => {
                if matches!(actor, ClientActor::Mcp) {
                    let allowed = config
                        .get("allowed")
                        .and_then(|v| v.as_object())
                        .cloned()
                        .unwrap_or_default();
                    for section in ["base", "effective", "overrides"] {
                        let source = config.get(section).cloned().unwrap_or_default();
                        let mut safe = serde_json::Map::new();
                        for path in allowed.keys() {
                            if let Some(value) = source.get(path).or_else(|| source.pointer(path)) {
                                if value.is_null()
                                    || value.is_boolean()
                                    || value.is_number()
                                    || value.is_string()
                                {
                                    safe.insert(path.clone(), value.clone());
                                }
                            }
                        }
                        config[section] = serde_json::Value::Object(safe);
                    }
                    let mut safe = serde_json::Map::new();
                    for key in [
                        "engine",
                        "base",
                        "effective",
                        "overrides",
                        "allowed",
                        "policy",
                    ] {
                        if let Some(v) = config.get(key) {
                            safe.insert(key.into(), v.clone());
                        }
                    }
                    config = serde_json::Value::Object(safe);
                }
                ServiceResponseEnvelope::ManualConfig {
                    revision: self.doc.revision,
                    config,
                }
            }
            Err(e) => self.change_error("invalid_manual_config", &e),
        }
    }

    fn handle_manual_patch(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
        engine: EngineKind,
        changes: std::collections::BTreeMap<String, serde_json::Value>,
    ) -> ServiceResponseEnvelope {
        if expected_revision != self.doc.revision {
            return self.change_error("revision_conflict", "Конфликт ревизий");
        }
        let active = self.doc.active_connection().map(|c| c.engine) == Some(engine);
        let connected = self.active_process.is_some();
        if active
            && self
                .active_process
                .as_ref()
                .is_some_and(|process| process.engine() != engine)
        {
            return self.change_error("engine_mismatch", "Работающее ядро не совпадает с профилем");
        }
        if matches!(actor, ClientActor::Mcp) && (!active || !connected) {
            return self.change_error(
                "manual_verification_required",
                "Для MCP требуется активное подключённое ядро",
            );
        }
        let mut candidate = self.doc.clone();
        if let Err(e) = umiray_core::manual::patch(&mut candidate, engine, changes) {
            return self.change_error("invalid_manual_config", &e);
        }
        if candidate == self.doc {
            return self.change_error("manual_unchanged", "Настройки не изменились");
        }
        if let Err(e) = compile_profile(
            &candidate,
            &CompileOptions {
                engine_override: Some(engine),
                ..CompileOptions::default()
            },
        ) {
            return self.change_error("compile_error", e.to_string());
        }
        if active && connected {
            self.apply_verified(actor, expected_revision, candidate, "patch_manual", None)
        } else {
            self.commit_mutation(actor, expected_revision, candidate, "patch_manual")
        }
    }

    fn apply_settings_candidate(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
        candidate: ProfileDocument,
        kind: &str,
        verify_tunnel: bool,
    ) -> ServiceResponseEnvelope {
        if !verify_tunnel {
            return self.commit_mutation(actor, expected_revision, candidate, kind);
        }

        self.apply_verified(actor, expected_revision, candidate, kind, None)
    }

    fn handle_preview_config(&self, engine: Option<EngineKind>) -> ServiceResponseEnvelope {
        let opts = CompileOptions {
            engine_override: engine,
            ..CompileOptions::default()
        };
        match compile_profile(&self.doc, &opts) {
            Ok(compiled) => ServiceResponseEnvelope::ConfigPreview {
                engine: compiled.plan.engine,
                format: compiled.format,
                redacted_preview: compiled.redacted_preview,
                disable_engine_firewall: compiled.plan.disable_engine_firewall,
                warnings: compiled.plan.warnings,
            },
            Err(e) => ServiceResponseEnvelope::Error {
                code: "compile_error".to_string(),
                message: e.to_string(),
                current_revision: Some(self.doc.revision),
            },
        }
    }

    fn handle_update_node_technical(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
        node_id: String,
        override_cfg: NodeOverride,
        verify_tunnel: bool,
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

        let mut candidate = self.doc.clone();
        let Some(node) = candidate.nodes.iter_mut().find(|n| n.id == node_id) else {
            return ServiceResponseEnvelope::Error {
                code: "node_not_found".to_string(),
                message: format!("Узел «{node_id}» не найден"),
                current_revision: Some(self.doc.revision),
            };
        };
        node.override_cfg = if override_cfg.is_empty() {
            None
        } else {
            Some(override_cfg)
        };

        if verify_tunnel {
            self.apply_verified(actor, expected_revision, candidate, "update_node_technical_verified", Some(node_id))
        } else {
            if let Err(e) = compile_profile(&candidate, &CompileOptions::default()) {
                return self.change_error("compile_error", e.to_string());
            }
            self.commit_mutation(actor, expected_revision, candidate, "update_node_technical")
        }
    }

    fn collect_secret_values(&self) -> Vec<String> {
        let mut secret_vals: Vec<String> = Vec::new();
        for s in &self.doc.sources {
            if let Some(u) = &s.url {
                secret_vals.push(u.clone());
            }
        }
        for n in &self.doc.nodes {
            for v in n.protocol.secrets.values() {
                secret_vals.push(v.clone());
            }
        }
        secret_vals
    }

    fn record_diag(
        &mut self,
        level: LogLevel,
        source: &str,
        code: Option<&str>,
        node_id: Option<String>,
        message: String,
    ) {
        let secret_vals = self.collect_secret_values();
        let refs: Vec<&str> = secret_vals.iter().map(String::as_str).collect();
        let ts = now_unix_secs();
        let active_engine = self.doc.active_connection().map(|c| c.engine);
        self.journal.push_scrubbed(
            DiagnosticEvent {
                id: 0,
                timestamp: ts,
                level,
                source: source.to_string(),
                message,
                code: code.map(ToString::to_string),
                engine: active_engine,
                node_id,
                group_id: None,
                domain: None,
                route_action: None,
                session_id: None,
            },
            &refs,
        );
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

    fn handle_select_target(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
        target: Option<umiray_core::domain::RuleAction>,
    ) -> ServiceResponseEnvelope {
        if expected_revision != self.doc.revision {
            return ServiceResponseEnvelope::Error {
                code: "revision_conflict".to_string(),
                message: format!(
                    "конфликт ревизий: ожидалась {}, актуальная {}",
                    expected_revision.0, self.doc.revision.0
                ),
                current_revision: Some(self.doc.revision),
            };
        }

        let mut candidate = self.doc.clone();
        if let Some(conn) = candidate.active_connection_mut() {
            conn.active_target = target.clone();
        }
        if let Err(errs) = umiray_core::domain::validate_profile(&candidate) {
            let message = errs
                .into_iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("; ");
            return ServiceResponseEnvelope::Error {
                code: "validation_error".to_string(),
                message,
                current_revision: Some(self.doc.revision),
            };
        }
        match self.store.save_profile(
            expected_revision,
            candidate.clone(),
            actor.as_str(),
            "select_target",
        ) {
            Ok(new_rev) => {
                candidate.revision = new_rev;
                self.doc = candidate;
                let snapshot = self.snapshot();
                self.push_event(actor, "select_target");
                ServiceResponseEnvelope::MutationApplied {
                    revision: self.doc.revision,
                    snapshot,
                    idempotent_replay: false,
                }
            }
            Err(err) => ServiceResponseEnvelope::Error {
                code: "storage_error".to_string(),
                message: err.to_string(),
                current_revision: Some(self.doc.revision),
            },
        }
    }

    fn handle_list_engines(&self) -> ServiceResponseEnvelope {
        let engines = [
            EngineKind::Mihomo,
            EngineKind::Miray,
            EngineKind::SingBox,
            EngineKind::Qd,
        ]
        .into_iter()
        .filter_map(|engine| {
            let spec = umiray_core::deps::pinned_core_for_current_platform(engine)?;
            let installed = umiray_core::deps::load_verified_installed_core(spec, &self.cores_dir);
            Some(ipc::EngineInstallView {
                engine,
                version: spec.version.to_string(),
                license: spec.license.to_string(),
                installed: installed.is_some(),
                binary_path: installed
                    .as_ref()
                    .map(|r| r.binary_path.display().to_string()),
                binary_sha256: installed.map(|r| r.binary_sha256),
            })
        })
        .collect();
        ServiceResponseEnvelope::EnginesStatus { engines }
    }

    fn default_legacy_v1_paths(db_override: Option<String>) -> (PathBuf, PathBuf, PathBuf) {
        #[cfg(windows)]
        let (data_dir, autostart_dir) = {
            let local = std::env::var_os("LOCALAPPDATA")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            (local.join("umiray"), local.join("umiray").join("autostart"))
        };
        #[cfg(target_os = "macos")]
        let (data_dir, autostart_dir) = {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            (
                home.join("Library").join("Application Support").join("umiray"),
                home.join("Library").join("LaunchAgents"),
            )
        };
        #[cfg(all(not(windows), not(target_os = "macos")))]
        let (data_dir, autostart_dir) = {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let data_dir = std::env::var_os("XDG_DATA_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".local").join("share"))
                .join("umiray");
            let autostart_dir = std::env::var_os("XDG_CONFIG_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".config"))
                .join("autostart");
            (data_dir, autostart_dir)
        };
        let db_path = db_override
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("umiray.db"));
        (db_path, data_dir, autostart_dir)
    }

    fn handle_inspect_legacy_v1(&self, db_path: Option<String>) -> ServiceResponseEnvelope {
        let (db, data_dir, autostart_dir) = Self::default_legacy_v1_paths(db_path);
        match umiray_core::migration::inspect_legacy_v1_db(&db, &data_dir, &autostart_dir) {
            Ok(inspection) => ServiceResponseEnvelope::LegacyV1Inspection { inspection },
            Err(err) => ServiceResponseEnvelope::Error {
                code: "legacy_inspect_failed".to_string(),
                message: err.to_string(),
                current_revision: Some(self.doc.revision),
            },
        }
    }

    fn handle_import_legacy_v1(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
        db_path: Option<String>,
        options: umiray_core::migration::LegacyImportOptions,
    ) -> ServiceResponseEnvelope {
        if expected_revision != self.doc.revision {
            return ServiceResponseEnvelope::Error {
                code: "revision_conflict".to_string(),
                message: format!(
                    "конфликт ревизий: ожидалась {}, актуальная {}",
                    expected_revision.0, self.doc.revision.0
                ),
                current_revision: Some(self.doc.revision),
            };
        }
        let (db, _, _) = Self::default_legacy_v1_paths(db_path);
        let mut candidate = self.doc.clone();
        let report =
            match umiray_core::migration::import_legacy_v1_into_profile(&db, &mut candidate, options)
            {
                Ok(r) => r,
                Err(err) => {
                    return ServiceResponseEnvelope::Error {
                        code: "legacy_import_failed".to_string(),
                        message: err.to_string(),
                        current_revision: Some(self.doc.revision),
                    };
                }
            };
        if let Err(errs) = umiray_core::domain::validate_profile(&candidate) {
            let message = errs
                .into_iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("; ");
            return ServiceResponseEnvelope::Error {
                code: "validation_error".to_string(),
                message,
                current_revision: Some(self.doc.revision),
            };
        }
        if candidate.revision != self.doc.revision {
            match self.store.save_profile(
                expected_revision,
                candidate.clone(),
                actor.as_str(),
                "import_legacy_v1",
            ) {
                Ok(new_rev) => {
                    candidate.revision = new_rev;
                    self.doc = candidate;
                    self.push_event(actor, "import_legacy_v1");
                }
                Err(err) => {
                    return ServiceResponseEnvelope::Error {
                        code: "storage_error".to_string(),
                        message: err.to_string(),
                        current_revision: Some(self.doc.revision),
                    };
                }
            }
        }
        ServiceResponseEnvelope::LegacyV1Imported {
            snapshot: self.snapshot(),
            report,
        }
    }

    fn active_proxy_port(&self) -> Option<u16> {
        match self.connection {
            ConnectionState::Connected { mixed_port, .. } => Some(mixed_port),
            _ => None,
        }
    }

    fn handle_fetch_subscription_url(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
        source_id: String,
        source_name: String,
        url: String,
    ) -> ServiceResponseEnvelope {
        if expected_revision != self.doc.revision {
            return ServiceResponseEnvelope::Error {
                code: "revision_conflict".to_string(),
                message: format!(
                    "конфликт ревизий: ожидалась {}, актуальная {}",
                    expected_revision.0, self.doc.revision.0
                ),
                current_revision: Some(self.doc.revision),
            };
        }
        let existing_source = self
            .doc
            .sources
            .iter()
            .find(|source| source.id == source_id);
        if existing_source.is_none()
            && normalized_subscription_url(&url).is_some_and(|url| self.has_subscription_url(&url))
        {
            return ServiceResponseEnvelope::Error {
                code: "duplicate_subscription_url".to_string(),
                message: "Подписка уже добавлена".to_string(),
                current_revision: Some(self.doc.revision),
            };
        }
        let existing_etag = existing_source.and_then(|source| source.etag.as_deref());

        let outcome = match subscription::fetch_subscription_auto(
            &url,
            existing_etag,
            self.active_proxy_port(),
        ) {
            Ok(o) => o,
            Err(err) => {
                return ServiceResponseEnvelope::Error {
                    code: "subscription_fetch_failed".to_string(),
                    message: err.to_string(),
                    current_revision: Some(self.doc.revision),
                };
            }
        };

        match outcome {
            subscription::SubscriptionFetchOutcome::NotModified { transport, .. } => {
                ServiceResponseEnvelope::SubscriptionRefreshed {
                    snapshot: self.snapshot(),
                    not_modified: true,
                    added: 0,
                    updated: 0,
                    removed: 0,
                    transport,
                    userinfo: None,
                }
            }
            subscription::SubscriptionFetchOutcome::Downloaded {
                transport,
                body,
                etag,
                userinfo,
                ..
            } => {
                let imported = self.handle_import_subscription(
                    actor,
                    expected_revision,
                    source_id.clone(),
                    source_name,
                    Some(url),
                    body,
                    false,
                );
                match imported {
                    ServiceResponseEnvelope::SubscriptionImported {
                        added,
                        updated,
                        removed,
                        conflicts,
                        ..
                    } => {
                        if !conflicts.is_empty() {
                            return ServiceResponseEnvelope::Error {
                                code: "subscription_import_conflict".to_string(),
                                message: "Конфликт при импорте подписки".to_string(),
                                current_revision: Some(self.doc.revision),
                            };
                        }
                        if let Some(etag_val) = etag {
                            let mut next = self.doc.clone();
                            if let Some(src) = next.sources.iter_mut().find(|s| s.id == source_id) {
                                src.etag = Some(etag_val);
                                if let Ok(rev) = self.store.save_profile(
                                    self.doc.revision,
                                    next.clone(),
                                    actor.as_str(),
                                    "update_source_etag",
                                ) {
                                    next.revision = rev;
                                    self.doc = next;
                                }
                            }
                        }
                        ServiceResponseEnvelope::SubscriptionRefreshed {
                            snapshot: self.snapshot(),
                            not_modified: false,
                            added,
                            updated,
                            removed,
                            transport,
                            userinfo,
                        }
                    }
                    other => other,
                }
            }
        }
    }

    fn handle_refresh_subscription(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
        source_id: String,
    ) -> ServiceResponseEnvelope {
        let Some(src) = self.doc.sources.iter().find(|s| s.id == source_id).cloned() else {
            return ServiceResponseEnvelope::Error {
                code: "source_not_found".to_string(),
                message: format!("источник «{source_id}» не найден"),
                current_revision: Some(self.doc.revision),
            };
        };
        let Some(url) = src.url else {
            return ServiceResponseEnvelope::Error {
                code: "source_has_no_url".to_string(),
                message: format!("у источника «{}» нет URL для обновления", src.name),
                current_revision: Some(self.doc.revision),
            };
        };
        self.handle_fetch_subscription_url(actor, expected_revision, src.id, src.name, url)
    }

    fn handle_list_route_presets(&self) -> ServiceResponseEnvelope {
        let active_preset_id = self
            .doc
            .active_connection()
            .map(|c| c.route_profile_id.clone())
            .unwrap_or_else(|| "route-default".to_string());
        ServiceResponseEnvelope::RoutePresets {
            active_preset_id,
            presets: umiray_core::presets::builtin_presets(),
        }
    }

    fn handle_select_route_preset(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
        preset_id: String,
        node_id: Option<String>,
    ) -> ServiceResponseEnvelope {
        if expected_revision != self.doc.revision {
            return ServiceResponseEnvelope::Error {
                code: "revision_conflict".to_string(),
                message: format!(
                    "конфликт ревизий: ожидалась {}, актуальная {}",
                    expected_revision.0, self.doc.revision.0
                ),
                current_revision: Some(self.doc.revision),
            };
        }
        let adblock = self
            .doc
            .active_connection()
            .map(|c| c.vpn_settings.adblock_enabled)
            .unwrap_or(false);
        let Some(built) = umiray_core::presets::build_builtin_route_profile(&preset_id, adblock)
        else {
            return ServiceResponseEnvelope::Error {
                code: "unknown_preset".to_string(),
                message: format!("неизвестный пресет «{preset_id}»"),
                current_revision: Some(self.doc.revision),
            };
        };
        let mut candidate = self.doc.clone();
        if let Some(existing) = candidate
            .route_profiles
            .iter_mut()
            .find(|r| r.id == preset_id)
        {
            *existing = built;
        } else {
            candidate.route_profiles.push(built);
        }
        if let Some(conn) = candidate.active_connection_mut() {
            conn.route_profile_id = preset_id;
            if let Some(id) = &node_id {
                conn.active_target = Some(RuleAction::Node { node_id: id.clone() });
            }
        }
        if node_id.is_some() {
            if !matches!(self.connection, ConnectionState::Disconnected) {
                return ServiceResponseEnvelope::Error {
                    code: "disconnect_required".into(),
                    message: "Сначала отключите соединение".into(),
                    current_revision: Some(self.doc.revision),
                };
            }
            if umiray_core::domain::validate_profile(&candidate).is_err()
                || compile_profile(&candidate, &CompileOptions::default()).is_err()
            {
                return ServiceResponseEnvelope::Error {
                    code: "invalid_route_target".into(),
                    message: "Проверьте узел и совместимость с активным ядром".into(),
                    current_revision: Some(self.doc.revision),
                };
            }
        }
        match self.store.save_profile(
            expected_revision,
            candidate.clone(),
            actor.as_str(),
            "select_route_preset",
        ) {
            Ok(new_rev) => {
                candidate.revision = new_rev;
                self.doc = candidate;
                let snapshot = self.snapshot();
                self.push_event(actor, "select_route_preset");
                ServiceResponseEnvelope::MutationApplied {
                    revision: self.doc.revision,
                    snapshot,
                    idempotent_replay: false,
                }
            }
            Err(err) => ServiceResponseEnvelope::Error {
                code: "storage_error".to_string(),
                message: err.to_string(),
                current_revision: Some(self.doc.revision),
            },
        }
    }

    fn handle_list_sources(&self) -> ServiceResponseEnvelope {
        let sources = self
            .doc
            .sources
            .iter()
            .map(|s| {
                let nodes_count = self
                    .doc
                    .nodes
                    .iter()
                    .filter(|n| n.source_id == s.id)
                    .count();
                ipc::RedactedSourceView {
                    id: s.id.clone(),
                    name: s.name.clone(),
                    kind: s.kind.clone(),
                    has_url: s.url.as_deref().is_some_and(|u| !u.trim().is_empty()),
                    nodes_count,
                    updated_at: s.updated_at,
                    etag: s.etag.clone(),
                    enabled: s.enabled,
                    subscription: Default::default(),
                }
            })
            .collect();
        ServiceResponseEnvelope::SourcesList { sources }
    }

    fn handle_refresh_all_subscriptions(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
    ) -> ServiceResponseEnvelope {
        if expected_revision != self.doc.revision {
            return ServiceResponseEnvelope::Error {
                code: "revision_conflict".to_string(),
                message: format!(
                    "конфликт ревизий: ожидалась {}, актуальная {}",
                    expected_revision.0, self.doc.revision.0
                ),
                current_revision: Some(self.doc.revision),
            };
        }
        let targets: Vec<(String, String, String)> = self
            .doc
            .sources
            .iter()
            .filter_map(|s| {
                let url = s.url.as_deref()?.trim();
                if url.is_empty() {
                    None
                } else {
                    Some((s.id.clone(), s.name.clone(), url.to_string()))
                }
            })
            .collect();

        let mut refreshed = 0usize;
        let mut not_modified = 0usize;
        let mut failed = Vec::new();

        for (id, name, url) in targets {
            let cur_rev = self.doc.revision;
            match self.handle_fetch_subscription_url(actor, cur_rev, id, name.clone(), url) {
                ServiceResponseEnvelope::SubscriptionRefreshed {
                    not_modified: true, ..
                } => not_modified += 1,
                ServiceResponseEnvelope::SubscriptionRefreshed { .. } => refreshed += 1,
                ServiceResponseEnvelope::Error { message, .. } => {
                    failed.push(format!("{name}: {message}"));
                }
                _ => {}
            }
        }

        ServiceResponseEnvelope::AllSubscriptionsRefreshed {
            snapshot: self.snapshot(),
            refreshed,
            not_modified,
            failed,
        }
    }

    fn handle_delete_source(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
        source_id: String,
    ) -> ServiceResponseEnvelope {
        if expected_revision != self.doc.revision {
            return ServiceResponseEnvelope::Error {
                code: "revision_conflict".to_string(),
                message: format!(
                    "конфликт ревизий: ожидалась {}, актуальная {}",
                    expected_revision.0, self.doc.revision.0
                ),
                current_revision: Some(self.doc.revision),
            };
        }
        let mut candidate = self.doc.clone();
        let before = candidate.sources.len();
        candidate.sources.retain(|s| s.id != source_id);
        if candidate.sources.len() == before {
            return ServiceResponseEnvelope::Error {
                code: "source_not_found".to_string(),
                message: format!("источник «{source_id}» не найден"),
                current_revision: Some(self.doc.revision),
            };
        }
        let removed_node_ids: std::collections::BTreeSet<String> = candidate
            .nodes
            .iter()
            .filter(|n| n.source_id == source_id)
            .map(|n| n.id.clone())
            .collect();
        candidate.nodes.retain(|n| n.source_id != source_id);
        for g in &mut candidate.groups {
            g.source_ids.retain(|id| id != &source_id);
            g.node_ids.retain(|id| !removed_node_ids.contains(id));
        }
        for conn in &mut candidate.connection_profiles {
            if let Some(umiray_core::domain::RuleAction::Node { node_id }) = &conn.active_target {
                if removed_node_ids.contains(node_id) {
                    conn.active_target = None;
                }
            }
        }
        if let Err(errs) = umiray_core::domain::validate_profile(&candidate) {
            let message = errs
                .into_iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("; ");
            return ServiceResponseEnvelope::Error {
                code: "validation_error".to_string(),
                message,
                current_revision: Some(self.doc.revision),
            };
        }
        match self.store.save_profile(
            expected_revision,
            candidate.clone(),
            actor.as_str(),
            "delete_source",
        ) {
            Ok(new_rev) => {
                candidate.revision = new_rev;
                self.doc = candidate;
                let snapshot = self.snapshot();
                self.push_event(actor, "delete_source");
                ServiceResponseEnvelope::MutationApplied {
                    revision: self.doc.revision,
                    snapshot,
                    idempotent_replay: false,
                }
            }
            Err(err) => ServiceResponseEnvelope::Error {
                code: "storage_error".to_string(),
                message: err.to_string(),
                current_revision: Some(self.doc.revision),
            },
        }
    }

    fn handle_ping_nodes(
        &self,
        node_ids: Option<Vec<String>>,
        timeout_ms: Option<u64>,
    ) -> ServiceResponseEnvelope {
        use std::net::{TcpStream, ToSocketAddrs};
        use std::sync::{Arc, Mutex};
        use std::time::Instant;

        let timeout = Duration::from_millis(timeout_ms.unwrap_or(1500).clamp(200, 10_000));
        let filter: Option<std::collections::BTreeSet<String>> =
            node_ids.map(|ids| ids.into_iter().collect());

        let targets: Vec<(String, String, String, u16)> = self
            .doc
            .nodes
            .iter()
            .filter(|n| filter.as_ref().is_none_or(|f| f.contains(&n.id)))
            .map(|n| {
                let eff = n.effective_protocol();
                let sni = eff.sni.unwrap_or_else(|| eff.server.clone());
                (n.id.clone(), sni, eff.server, eff.port)
            })
            .collect();

        let limiter = Arc::new(Mutex::new(umiray_core::diagnostics::PingRateLimiter::default()));
        let results = Arc::new(Mutex::new(Vec::<ipc::NodePingResult>::with_capacity(
            targets.len(),
        )));
        let throttled = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        std::thread::scope(|s| {
            for (node_id, sni, server, port) in targets {
                // Ждём слот в PingRateLimiter (не превышаем max_global и max_per_sni)
                let mut acquired = false;
                for _ in 0..40 {
                    if limiter.lock().unwrap().try_acquire(&sni) {
                        acquired = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                if !acquired {
                    throttled.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    results.lock().unwrap().push(ipc::NodePingResult {
                        node_id,
                        latency_ms: None,
                        error: Some("ограничение параллельности пинга".to_string()),
                    });
                    continue;
                }

                let limiter_ref = Arc::clone(&limiter);
                let results_ref = Arc::clone(&results);
                s.spawn(move || {
                    let start = Instant::now();
                    let res = match (server.as_str(), port).to_socket_addrs() {
                        Ok(mut addrs) => match addrs.next() {
                            Some(addr) => match TcpStream::connect_timeout(&addr, timeout) {
                                Ok(_) => ipc::NodePingResult {
                                    node_id,
                                    latency_ms: Some(start.elapsed().as_millis().min(u32::MAX as u128) as u32),
                                    error: None,
                                },
                                Err(e) => ipc::NodePingResult {
                                    node_id,
                                    latency_ms: None,
                                    error: Some(e.kind().to_string()),
                                },
                            },
                            None => ipc::NodePingResult {
                                node_id,
                                latency_ms: None,
                                error: Some("dns_empty".to_string()),
                            },
                        },
                        Err(e) => ipc::NodePingResult {
                            node_id,
                            latency_ms: None,
                            error: Some(e.kind().to_string()),
                        },
                    };
                    limiter_ref.lock().unwrap().release(&sni);
                    results_ref.lock().unwrap().push(res);
                });
            }
        });

        let final_results = Arc::try_unwrap(results).unwrap().into_inner().unwrap();
        ServiceResponseEnvelope::NodesPinged {
            results: final_results,
            throttled: throttled.load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    fn handle_export_encrypted_backup(
        &self,
        actor: ClientActor,
        password: &str,
    ) -> ServiceResponseEnvelope {
        if matches!(actor, ClientActor::Mcp) {
            return ServiceResponseEnvelope::Error {
                code: "mcp_forbidden".to_string(),
                message: "агенту MCP запрещён экспорт зашифрованного бэкапа с секретами".to_string(),
                current_revision: Some(self.doc.revision),
            };
        }
        match umiray_core::crypto::encrypt_backup(&self.doc, password) {
            Ok(bytes) => {
                use base64::Engine as _;
                let backup_json = base64::engine::general_purpose::STANDARD.encode(bytes);
                ServiceResponseEnvelope::EncryptedBackupExported { backup_json }
            }
            Err(e) => ServiceResponseEnvelope::Error {
                code: "backup_export_failed".to_string(),
                message: e.to_string(),
                current_revision: Some(self.doc.revision),
            },
        }
    }

    fn handle_import_encrypted_backup(
        &mut self,
        actor: ClientActor,
        expected_revision: Revision,
        password: &str,
        backup_json: &str,
    ) -> ServiceResponseEnvelope {
        if matches!(actor, ClientActor::Mcp) {
            return ServiceResponseEnvelope::Error {
                code: "mcp_forbidden".to_string(),
                message: "агенту MCP запрещён импорт зашифрованного бэкапа".to_string(),
                current_revision: Some(self.doc.revision),
            };
        }
        if expected_revision != self.doc.revision {
            return ServiceResponseEnvelope::Error {
                code: "revision_conflict".to_string(),
                message: format!(
                    "конфликт ревизий: ожидалась {}, актуальная {}",
                    expected_revision.0, self.doc.revision.0
                ),
                current_revision: Some(self.doc.revision),
            };
        }
        use base64::Engine as _;
        let raw_bytes = match base64::engine::general_purpose::STANDARD.decode(backup_json.trim()) {
            Ok(b) => b,
            Err(_) => backup_json.as_bytes().to_vec(),
        };
        let mut restored = match umiray_core::crypto::decrypt_backup(&raw_bytes, password) {
            Ok(doc) => doc,
            Err(e) => {
                return ServiceResponseEnvelope::Error {
                    code: "backup_decrypt_failed".to_string(),
                    message: e.to_string(),
                    current_revision: Some(self.doc.revision),
                };
            }
        };
        if let Err(errs) = umiray_core::domain::validate_profile(&restored) {
            let message = errs
                .into_iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("; ");
            return ServiceResponseEnvelope::Error {
                code: "validation_error".to_string(),
                message,
                current_revision: Some(self.doc.revision),
            };
        }
        match self.store.save_profile(
            expected_revision,
            restored.clone(),
            actor.as_str(),
            "import_encrypted_backup",
        ) {
            Ok(new_rev) => {
                restored.revision = new_rev;
                self.doc = restored;
                let snapshot = self.snapshot();
                self.push_event(actor, "import_encrypted_backup");
                ServiceResponseEnvelope::MutationApplied {
                    revision: self.doc.revision,
                    snapshot,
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

    fn handle_install_engine(
        &mut self,
        actor: ClientActor,
        engine: EngineKind,
    ) -> ServiceResponseEnvelope {
        if matches!(actor, ClientActor::Mcp) {
            return ServiceResponseEnvelope::Error {
                code: "mcp_forbidden".to_string(),
                message: "агенту MCP запрещена загрузка исполняемых бинарников".to_string(),
                current_revision: Some(self.doc.revision),
            };
        }
        let Some(spec) = umiray_core::deps::pinned_core_for_current_platform(engine) else {
            return ServiceResponseEnvelope::Error {
                code: "unsupported_platform".to_string(),
                message: format!("для текущей платформы нет закреплённого артефакта {engine:?}"),
                current_revision: Some(self.doc.revision),
            };
        };
        if let Some(existing) =
            umiray_core::deps::load_verified_installed_core(spec, &self.cores_dir)
        {
            return ServiceResponseEnvelope::EngineInstalled {
                engine: ipc::EngineInstallView {
                    engine,
                    version: existing.version,
                    license: existing.license,
                    installed: true,
                    binary_path: Some(existing.binary_path.display().to_string()),
                    binary_sha256: Some(existing.binary_sha256),
                },
            };
        }

        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            .timeout_read(Duration::from_secs(120))
            .build();
        let resp = match agent.get(spec.url).set("User-Agent", "Umiray/2.0").call() {
            Ok(r) => r,
            Err(e) => {
                return ServiceResponseEnvelope::Error {
                    code: "download_failed".to_string(),
                    message: format!("ошибка скачивания {}: {e}", spec.asset_name),
                    current_revision: Some(self.doc.revision),
                };
            }
        };
        use std::io::Read;
        let mut bytes = Vec::new();
        if let Err(e) = resp
            .into_reader()
            .take((umiray_core::deps::MAX_CORE_ARCHIVE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
        {
            return ServiceResponseEnvelope::Error {
                code: "download_read_failed".to_string(),
                message: e.to_string(),
                current_revision: Some(self.doc.revision),
            };
        }
        match umiray_core::deps::install_verified_archive(spec, &bytes, &self.cores_dir) {
            Ok(installed) => {
                self.push_event(actor, "install_engine");
                ServiceResponseEnvelope::EngineInstalled {
                    engine: ipc::EngineInstallView {
                        engine,
                        version: installed.version,
                        license: installed.license,
                        installed: true,
                        binary_path: Some(installed.binary_path.display().to_string()),
                        binary_sha256: Some(installed.binary_sha256),
                    },
                }
            }
            Err(e) => ServiceResponseEnvelope::Error {
                code: "install_verify_failed".to_string(),
                message: e.to_string(),
                current_revision: Some(self.doc.revision),
            },
        }
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_cacheable_write_response(resp: &ServiceResponseEnvelope) -> bool {
    matches!(
        resp,
        ServiceResponseEnvelope::MutationApplied { .. }
            | ServiceResponseEnvelope::VerifiedChangeApplied { .. }
            | ServiceResponseEnvelope::ChangeRolledBack { .. }
            | ServiceResponseEnvelope::Connected { .. }
            | ServiceResponseEnvelope::Disconnected { .. }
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
        ServiceResponseEnvelope::VerifiedChangeApplied {
            revision,
            snapshot,
            probe,
            warnings,
            ..
        } => ServiceResponseEnvelope::VerifiedChangeApplied {
            revision,
            snapshot,
            probe,
            warnings,
            idempotent_replay: true,
        },
        ServiceResponseEnvelope::ChangeRolledBack {
            restored_revision,
            reason,
            probe,
            ..
        } => ServiceResponseEnvelope::ChangeRolledBack {
            restored_revision,
            reason,
            probe,
            idempotent_replay: true,
        },
        ServiceResponseEnvelope::Connected {
            snapshot,
            probe,
            warnings,
            ..
        } => ServiceResponseEnvelope::Connected {
            snapshot,
            probe,
            warnings,
            idempotent_replay: true,
        },
        ServiceResponseEnvelope::Disconnected { snapshot, .. } => {
            ServiceResponseEnvelope::Disconnected {
                snapshot,
                idempotent_replay: true,
            }
        }
        ServiceResponseEnvelope::SubscriptionImported {
            revision,
            added,
            skipped_existing,
            updated,
            removed,
            ignored_untrusted_sections,
            conflicts,
            ..
        } => ServiceResponseEnvelope::SubscriptionImported {
            revision,
            added,
            skipped_existing,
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

    fn clipboard_runtime() -> ServiceRuntime {
        ServiceRuntime::new(
            ProfileStore::open_in_memory(StorageCipher::Plaintext).expect("profile store"),
            "clipboard-test",
        )
        .expect("service runtime")
    }

    fn preview(rt: &ServiceRuntime, raw: &str) -> ServiceResponseEnvelope {
        rt.handle_preview_clipboard_import(raw)
    }

    #[test]
    fn clipboard_preview_detects_duplicate_url_and_ignores_url_fragment() {
        let mut rt = clipboard_runtime();
        let expected = rt.doc.revision;
        let result = rt.handle_import_subscription(
            ClientActor::Gui,
            expected,
            "src-url".into(),
            "Private source".into(),
            Some("https://subs.invalid/token-value#first".into()),
            "vless://11111111-2222-3333-4444-555555555555@a.invalid:443#A".into(),
            false,
        );
        assert!(matches!(
            result,
            ServiceResponseEnvelope::SubscriptionImported { .. }
        ));
        let result = preview(&rt, " HTTPS://SUBS.INVALID/token-value#second ");
        assert!(
            matches!(result, ServiceResponseEnvelope::ClipboardImportPreview {
            kind, total_count: 1, new_count: 0, existing_count: 1, duplicate_url: true
        } if kind == "url")
        );
    }

    #[test]
    fn payload_import_rejects_duplicate_url_for_new_source_and_allows_update() {
        let mut rt = clipboard_runtime();
        let import = |rt: &mut ServiceRuntime, source_id: &str, name: &str, url: &str| {
            rt.handle_import_subscription(
                ClientActor::Gui,
                rt.doc.revision,
                source_id.into(),
                name.into(),
                Some(url.into()),
                "vless://11111111-2222-3333-4444-555555555555@a.invalid:443#A".into(),
                false,
            )
        };
        assert!(matches!(
            import(&mut rt, "first", "Original", "https://subs.invalid/feed#first"),
            ServiceResponseEnvelope::SubscriptionImported { added: 1, .. }
        ));
        let revision = rt.doc.revision;
        let equivalent_url = " HTTPS://SUBS.INVALID/feed#second ";
        assert!(matches!(
            import(&mut rt, "second", "Duplicate", equivalent_url),
            ServiceResponseEnvelope::Error { code, current_revision: Some(current_revision), .. }
                if code == "duplicate_subscription_url" && current_revision == revision
        ));
        assert_eq!(rt.doc.revision, revision);
        assert_eq!(rt.store.load_profile().unwrap().sources.len(), 1);
        assert!(matches!(
            import(&mut rt, "first", "Updated", equivalent_url),
            ServiceResponseEnvelope::SubscriptionImported { .. }
        ));
        let saved = rt.store.load_profile().unwrap();
        assert_eq!(saved.sources.len(), 1);
        assert_eq!(saved.sources[0].name, "Updated");
    }

    #[test]
    fn clipboard_preview_deduplicates_node_renames_and_counts_partial_overlap() {
        let mut rt = clipboard_runtime();
        let existing = "vless://11111111-2222-3333-4444-555555555555@a.invalid:443#Old";
        let expected = rt.doc.revision;
        let result = rt.handle_import_subscription(
            ClientActor::Gui,
            expected,
            "src-existing".into(),
            "Private source".into(),
            None,
            existing.into(),
            false,
        );
        assert!(matches!(
            result,
            ServiceResponseEnvelope::SubscriptionImported { added: 1, .. }
        ));

        let renamed = "vless://11111111-2222-3333-4444-555555555555@a.invalid:443#New label";
        assert!(
            matches!(preview(&rt, renamed), ServiceResponseEnvelope::ClipboardImportPreview {
            kind, total_count: 1, new_count: 0, existing_count: 1, duplicate_url: false
        } if kind == "nodes")
        );

        let partial = format!("{renamed}\nss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@b.invalid:8388#Fresh");
        assert!(matches!(
            preview(&rt, &partial),
            ServiceResponseEnvelope::ClipboardImportPreview {
                total_count: 2,
                new_count: 1,
                existing_count: 1,
                duplicate_url: false,
                ..
            }
        ));
        let response = serde_json::to_string(&preview(&rt, &partial)).expect("serialize preview");
        assert!(!response.contains("55555555"));
        assert!(!response.contains("password"));
        assert!(!response.contains("Fresh"));
    }

    fn import_clipboard(
        rt: &mut ServiceRuntime,
        source_id: &str,
        raw_payload: &str,
    ) -> ServiceResponseEnvelope {
        rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Gui,
            request_id: None,
            op: ServiceOp::ImportClipboardNodes {
                expected_revision: rt.doc.revision,
                source_id: source_id.into(),
                source_name: "Clipboard".into(),
                raw_payload: raw_payload.into(),
            },
        })
    }

    #[test]
    fn clipboard_import_records_one_node_per_fingerprint_and_reports_actual_counts() {
        let mut rt = clipboard_runtime();
        let existing = "vless://11111111-2222-3333-4444-555555555555@a.invalid:443#Old";
        assert!(matches!(
            import_clipboard(&mut rt, "first", existing),
            ServiceResponseEnvelope::SubscriptionImported {
                added: 1,
                skipped_existing: 0,
                ..
            }
        ));

        let fresh = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@b.invalid:8388";
        let raw = format!("{existing}\n{fresh}#Fresh\n{fresh}#Renamed");
        assert!(matches!(
            preview(&rt, &raw),
            ServiceResponseEnvelope::ClipboardImportPreview {
                total_count: 2,
                new_count: 1,
                existing_count: 1,
                ..
            }
        ));
        assert!(matches!(
            import_clipboard(&mut rt, "second", &raw),
            ServiceResponseEnvelope::SubscriptionImported {
                added: 1, skipped_existing: 1, conflicts, ..
            } if conflicts.is_empty()
        ));
        let saved = rt.store.load_profile().expect("saved profile");
        assert_eq!(saved.nodes.len(), 2);
        assert!(saved
            .nodes
            .iter()
            .any(|node| node.source_id == "second" && node.display_name == "Fresh"));

        let revision = rt.doc.revision;
        assert!(matches!(
            import_clipboard(&mut rt, "duplicate", &raw),
            ServiceResponseEnvelope::SubscriptionImported {
                added: 0, skipped_existing: 2, conflicts, ..
            } if conflicts.is_empty()
        ));
        assert_eq!(rt.doc.revision, revision);
        assert_eq!(rt.doc.sources.len(), 2);
    }

    #[test]
    fn clipboard_import_does_not_expose_provider_notice() {
        let mut rt = clipboard_runtime();
        let result = import_clipboard(
            &mut rt,
            "notice",
            "vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1?security=none#PrivateNotice",
        );
        assert!(matches!(
            result,
            ServiceResponseEnvelope::Error { code, message, .. }
                if code == "parse_error" && !message.contains("PrivateNotice")
        ));
        assert!(rt.doc.sources.is_empty());
    }

    #[test]
    fn url_import_preserves_shared_nodes_rejects_duplicate_url_and_allows_refresh() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;

        let mut rt = clipboard_runtime();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let first = format!("{origin}/feed?key=First");
        let second = format!("{origin}/feed?key=Second");
        let serve = std::thread::spawn(move || {
            for path in ["/feed?key=First", "/feed?key=Second", "/feed?key=First"] {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut reader = BufReader::new(&stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert!(line.starts_with(&format!("GET {path} ")));
                let mut has_etag = false;
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                        break;
                    }
                    has_etag |= line.eq_ignore_ascii_case("if-none-match: \"v1\"\r\n");
                }
                if has_etag {
                    write!(
                        stream,
                        "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n"
                    )
                    .unwrap();
                } else {
                    let body = "vless://11111111-2222-3333-4444-555555555555@a.invalid:443#Shared";
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
                }
            }
        });

        let mut fetch = |source_id: &str, url: &str| {
            rt.handle_fetch_subscription_url(
                ClientActor::Gui,
                rt.doc.revision,
                source_id.into(),
                source_id.into(),
                url.into(),
            )
        };
        assert!(matches!(
            fetch("first", &first),
            ServiceResponseEnvelope::SubscriptionRefreshed { added: 1, .. }
        ));
        assert!(matches!(fetch("duplicate", &format!("{first}#other")),
            ServiceResponseEnvelope::Error { code, .. } if code == "duplicate_subscription_url"));
        assert!(matches!(
            fetch("second", &second),
            ServiceResponseEnvelope::SubscriptionRefreshed { added: 1, .. }
        ));
        assert!(matches!(
            fetch("first", &first),
            ServiceResponseEnvelope::SubscriptionRefreshed {
                not_modified: true,
                added: 0,
                ..
            }
        ));
        serve.join().unwrap();

        let saved = rt.store.load_profile().expect("saved profile");
        assert_eq!(saved.sources.len(), 2);
        assert_eq!(saved.nodes.len(), 2);
        assert_eq!(saved.nodes[0].external_key, saved.nodes[1].external_key);
        assert_ne!(saved.nodes[0].source_id, saved.nodes[1].source_id);
    }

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

    #[test]
    fn mcp_technical_update_rolls_back_on_silent_16kib_stall_and_applies_on_64kib() {
        use umiray_core::diagnostics::JournalQuery;

        let store = ProfileStore::open_in_memory(StorageCipher::Plaintext).expect("store");
        let mut rt = ServiceRuntime::new(store, "uid:1000")
            .expect("rt")
            .with_tunnel_verifier(Box::new(|cfg| {
                // Имитируем тихий TCP stall (16 КиБ), если узел переключён на firefox fingerprint
                if cfg.rendered.contains("firefox") {
                    TunnelProbeResult {
                        reachable: true,
                        transferred_bytes: 16 * 1024,
                        latency_ms: 90,
                        detail: "silent stall at 16 KiB".to_string(),
                    }
                } else {
                    TunnelProbeResult {
                        reachable: true,
                        transferred_bytes: 64 * 1024,
                        latency_ms: 60,
                        detail: "64 KiB verified".to_string(),
                    }
                }
            }));

        // Импортируем узел и включаем MCP
        let imp = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Gui,
            request_id: None,
            op: ServiceOp::ImportSubscription {
                expected_revision: Revision(1),
                source_id: "s1".to_string(),
                source_name: "Demo".to_string(),
                source_url: None,
                raw_payload: "vless://11111111-2222-3333-4444-555555555555@edge.invalid:443?fp=chrome#DE-1"
                    .to_string(),
            },
        });
        assert!(matches!(imp, ServiceResponseEnvelope::SubscriptionImported { revision: Revision(2), .. }));

        let _ = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Gui,
            request_id: None,
            op: ServiceOp::SetMcpEnabled {
                expected_revision: Revision(2),
                enabled: true,
            },
        });

        let node_id = match rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Mcp,
            request_id: None,
            op: ServiceOp::ListNodes,
        }) {
            ServiceResponseEnvelope::NodesList { nodes } => nodes[0].id.clone(),
            other => panic!("unexpected: {other:?}"),
        };

        // 1. MCP меняет uTLS на firefox -> тихий stall 16 КиБ -> служба автоматически откатывает к ревизии 3!
        let stall_resp = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Mcp,
            request_id: Some("mcp-req-stall".to_string()),
            op: ServiceOp::UpdateNodeTechnical {
                expected_revision: Revision(3),
                node_id: node_id.clone(),
                override_cfg: NodeOverride {
                    utls_fingerprint: Some("firefox".to_string()),
                    ..NodeOverride::default()
                },
                verify_tunnel: true,
            },
        });
        assert!(matches!(
            stall_resp,
            ServiceResponseEnvelope::ChangeRolledBack {
                restored_revision: Revision(3),
                ..
            }
        ));
        assert_eq!(rt.snapshot().revision, Revision(3));

        // 2. MCP меняет MTU на 1380 (chrome сохранён) -> 64 КиБ OK -> ревизия 4 зафиксирована!
        let ok_resp = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Mcp,
            request_id: Some("mcp-req-ok".to_string()),
            op: ServiceOp::UpdateNodeTechnical {
                expected_revision: Revision(3),
                node_id: node_id.clone(),
                override_cfg: NodeOverride {
                    mtu: Some(1380),
                    ..NodeOverride::default()
                },
                verify_tunnel: true,
            },
        });
        assert!(matches!(
            ok_resp,
            ServiceResponseEnvelope::VerifiedChangeApplied {
                revision: Revision(4),
                ..
            }
        ));

        // 3. Проверка диагностического журнала и предпросмотра sing-box без утечки UUID
        let diag = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Mcp,
            request_id: None,
            op: ServiceOp::QueryDiagnostics {
                query: JournalQuery {
                    node_id: Some(node_id),
                    ..JournalQuery::default()
                },
            },
        });
        match diag {
            ServiceResponseEnvelope::DiagnosticsPage { page } => {
                assert_eq!(page.events.len(), 2);
                assert_eq!(
                    page.events[0].code.as_deref(),
                    Some("silent_tcp_stall_rollback")
                );
                assert_eq!(
                    page.events[1].code.as_deref(),
                    Some("verified_change_applied")
                );
            }
            other => panic!("unexpected diag: {other:?}"),
        }

        let preview = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Mcp,
            request_id: None,
            op: ServiceOp::PreviewConfig {
                engine: Some(EngineKind::SingBox),
            },
        });
        match preview {
            ServiceResponseEnvelope::ConfigPreview {
                redacted_preview, ..
            } => {
                assert!(!redacted_preview.contains("11111111-2222-3333-4444-555555555555"));
                assert!(redacted_preview.contains("\"mtu\": 1380"));
            }
            other => panic!("unexpected preview: {other:?}"),
        }
    }

    #[test]
    fn manual_mcp_read_exposes_only_allowlisted_scalars() {
        let store = ProfileStore::open_in_memory(StorageCipher::Plaintext).unwrap();
        let rt = ServiceRuntime::new(store, "uid:1000").unwrap();
        let response = rt.handle_manual_get(ClientActor::Mcp, EngineKind::Mihomo);
        let ServiceResponseEnvelope::ManualConfig { config, .. } = response else { panic!("expected manual config"); };
        let allowed = config["allowed"].as_object().unwrap();
        for section in ["base", "effective", "overrides"] {
            for (path, value) in config[section].as_object().unwrap() {
                assert!(allowed.contains_key(path));
                assert!(value.is_null() || value.is_boolean() || value.is_number() || value.is_string());
            }
        }
        assert!(config["effective"].get("proxies").is_none());
    }

    #[test]
    fn manual_mcp_requires_live_engine_and_checks_revision() {
        let store = ProfileStore::open_in_memory(StorageCipher::Plaintext).unwrap();
        let mut rt = ServiceRuntime::new(store, "uid:1000").unwrap();
        let revision = rt.doc.revision;
        let response = rt.handle_manual_patch(ClientActor::Mcp, revision, EngineKind::Mihomo, Default::default());
        assert!(matches!(response, ServiceResponseEnvelope::Error { code, .. } if code == "manual_verification_required"));
        let response = rt.handle_manual_patch(ClientActor::Mcp, Revision(revision.0 + 1), EngineKind::Mihomo, Default::default());
        assert!(matches!(response, ServiceResponseEnvelope::Error { code, .. } if code == "revision_conflict"));
        assert_eq!(rt.doc.revision, revision);
    }

    #[test]
    fn settings_ipc_enforces_mcp_boundaries_and_preserves_other_engine_advanced_settings() {
        use umiray_core::settings::{DnsMode, MihomoTunStack, SingBoxTlsFragmentMode};

        let store = ProfileStore::open_in_memory(StorageCipher::Plaintext).expect("store");
        let mut rt = ServiceRuntime::new(store, "uid:1000").expect("rt");

        // Включаем MCP через GUI
        let _ = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Gui,
            request_id: None,
            op: ServiceOp::SetMcpEnabled {
                expected_revision: Revision(1),
                enabled: true,
            },
        });

        // 1. GUI сохраняет расширенные настройки обоих ядер (Mihomo и sing-box)
        let mut adv = AdvancedEngineSettings::default();
        adv.dns_mode = DnsMode::RealIp;
        adv.mihomo.stack = MihomoTunStack::Mips;
        adv.mihomo.prefer_h3 = true;
        adv.singbox.tls_fragment_mode = SingBoxTlsFragmentMode::ClientHello;
        let r = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Gui,
            request_id: None,
            op: ServiceOp::UpdateAdvancedSettings {
                expected_revision: Revision(2),
                settings: adv.clone(),
                verify_tunnel: false,
            },
        });
        assert!(matches!(
            r,
            ServiceResponseEnvelope::MutationApplied {
                revision: Revision(3),
                ..
            }
        ));

        // 2. Переключение на sing-box сохраняет настройки Mihomo нетронутыми
        let _ = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Gui,
            request_id: None,
            op: ServiceOp::SwitchEngine {
                expected_revision: Revision(3),
                engine: EngineKind::SingBox,
            },
        });
        match rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Gui,
            request_id: None,
            op: ServiceOp::GetSettings,
        }) {
            ServiceResponseEnvelope::Settings { bundle, .. } => {
                assert_eq!(bundle.active_engine, EngineKind::SingBox);
                assert_eq!(bundle.advanced.mihomo.stack, MihomoTunStack::Mips);
                assert!(bundle.advanced.mihomo.prefer_h3);
                assert_eq!(
                    bundle.advanced.singbox.tls_fragment_mode,
                    SingBoxTlsFragmentMode::ClientHello
                );
            }
            other => panic!("unexpected settings: {other:?}"),
        }

        // 3. MCP получает отказ на allow_lan / mixed_port / raw_overrides / QdSettings
        let mut forbidden_vpn = VpnSettings::default();
        forbidden_vpn.allow_lan = true;
        let denied_lan = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Mcp,
            request_id: None,
            op: ServiceOp::UpdateVpnSettings {
                expected_revision: Revision(4),
                settings: forbidden_vpn,
                verify_tunnel: true,
            },
        });
        assert!(matches!(
            denied_lan,
            ServiceResponseEnvelope::Error { ref code, .. } if code == "mcp_setting_forbidden"
        ));

        let denied_qd = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Mcp,
            request_id: None,
            op: ServiceOp::UpdateQdSettings {
                expected_revision: Revision(4),
                settings: QdSettings::default(),
            },
        });
        assert!(matches!(
            denied_qd,
            ServiceResponseEnvelope::Error { ref code, .. } if code == "mcp_setting_forbidden"
        ));

        let mut forbidden_adv = adv.clone();
        forbidden_adv
            .singbox
            .raw_overrides
            .insert("ipv6".to_string(), serde_json::json!(true));
        let denied_raw = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Mcp,
            request_id: None,
            op: ServiceOp::UpdateAdvancedSettings {
                expected_revision: Revision(4),
                settings: forbidden_adv,
                verify_tunnel: true,
            },
        });
        assert!(matches!(
            denied_raw,
            ServiceResponseEnvelope::Error { ref code, .. } if code == "mcp_setting_forbidden"
        ));

        // Без запущенного ядра нельзя подтверждать передачу данных.
        let mut allowed_vpn = VpnSettings::default();
        allowed_vpn.ipv6 = true;
        allowed_vpn.tun_mtu = Some(1380);
        let ok_mcp = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Mcp,
            request_id: None,
            op: ServiceOp::UpdateVpnSettings {
                expected_revision: Revision(4),
                settings: allowed_vpn,
                verify_tunnel: true,
            },
        });
        assert!(matches!(
            ok_mcp,
            ServiceResponseEnvelope::Error { ref code, .. } if code == "verification_requires_connection"
        ));
        assert_eq!(rt.snapshot().revision, Revision(4));
    }

    #[test]
    fn mvp_sources_presets_ping_backup_and_mcp_boundaries() {
        use std::net::TcpListener;

        let store = ProfileStore::open_in_memory(StorageCipher::Plaintext).unwrap();
        let mut rt = ServiceRuntime::new(store, "owner-mvp").unwrap();

        // Поднимаем локальный TCP-сокет для проверки реального TCP RTT пинга
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let ping_port = listener.local_addr().unwrap().port();
        let accept_handle = std::thread::spawn(move || {
            let _ = listener.accept();
        });

        // 1. Импорт подписки с узлом на наш локальный TCP-порт
        let imp = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Gui,
            request_id: None,
            op: ServiceOp::ImportSubscription {
                expected_revision: Revision(1),
                source_id: "src-mvp".to_string(),
                source_name: "MVP Sub".to_string(),
                source_url: Some("https://sub.example.invalid/secret".to_string()),
                raw_payload: format!(
                    "vless://11111111-2222-3333-4444-555555555555@127.0.0.1:{ping_port}?sni=localhost#Local-MVP"
                ),
            },
        });
        assert!(matches!(
            imp,
            ServiceResponseEnvelope::SubscriptionImported { added: 1, .. }
        ));

        // 2. ListSources скрывает сырой URL, но сообщает has_url=true и nodes_count=1
        match rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Gui,
            request_id: None,
            op: ServiceOp::ListSources,
        }) {
            ServiceResponseEnvelope::SourcesList { sources } => {
                assert_eq!(sources.len(), 1);
                assert!(sources[0].has_url);
                assert_eq!(sources[0].nodes_count, 1);
                let json = serde_json::to_string(&sources).unwrap();
                assert!(!json.contains("sub.example.invalid/secret"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        // 3. PingNodes замеряет реальный RTT до локального TCP-сокета
        match rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Gui,
            request_id: None,
            op: ServiceOp::PingNodes {
                node_ids: None,
                timeout_ms: Some(1500),
            },
        }) {
            ServiceResponseEnvelope::NodesPinged { results, throttled } => {
                assert_eq!(throttled, 0);
                assert_eq!(results.len(), 1);
                assert!(results[0].latency_ms.is_some());
            }
            other => panic!("unexpected: {other:?}"),
        }
        let _ = accept_handle.join();

        // 4. SelectRoutePreset применяет встроенный пресет preset-smart-ru
        let preset_resp = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Gui,
            request_id: None,
            op: ServiceOp::SelectRoutePreset {
                expected_revision: Revision(2),
                preset_id: "preset-smart-ru".to_string(),
            },
        });
        assert!(matches!(
            preset_resp,
            ServiceResponseEnvelope::MutationApplied {
                revision: Revision(3),
                ..
            }
        ));

        // 5. MCP запрещено экспортировать .umiray-backup и устанавливать ядра
        let _ = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Gui,
            request_id: None,
            op: ServiceOp::SetMcpEnabled {
                expected_revision: Revision(3),
                enabled: true,
            },
        });
        assert!(matches!(
            rt.handle_request(ServiceRequestEnvelope {
                client_ipc_version: SERVICE_IPC_VERSION,
                actor: ClientActor::Mcp,
                request_id: None,
                op: ServiceOp::ExportEncryptedBackup {
                    password: "secret-password".to_string(),
                },
            }),
            ServiceResponseEnvelope::Error { ref code, .. } if code == "mcp_forbidden"
        ));
        assert!(matches!(
            rt.handle_request(ServiceRequestEnvelope {
                client_ipc_version: SERVICE_IPC_VERSION,
                actor: ClientActor::Mcp,
                request_id: None,
                op: ServiceOp::InstallEngine {
                    engine: EngineKind::Mihomo,
                },
            }),
            ServiceResponseEnvelope::Error { ref code, .. } if code == "mcp_forbidden"
        ));

        // 6. GUI экспортирует .umiray-backup, удаляет источник и восстанавливает профиль обратно
        let backup_json = match rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Gui,
            request_id: None,
            op: ServiceOp::ExportEncryptedBackup {
                password: "mvp-strong-password".to_string(),
            },
        }) {
            ServiceResponseEnvelope::EncryptedBackupExported { backup_json } => backup_json,
            other => panic!("unexpected: {other:?}"),
        };

        let del = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Gui,
            request_id: None,
            op: ServiceOp::DeleteSource {
                expected_revision: Revision(4),
                source_id: "src-mvp".to_string(),
            },
        });
        assert!(matches!(
            del,
            ServiceResponseEnvelope::MutationApplied {
                revision: Revision(5),
                ref snapshot,
                ..
            } if snapshot.nodes_count == 0
        ));

        let restored = rt.handle_request(ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: ClientActor::Gui,
            request_id: None,
            op: ServiceOp::ImportEncryptedBackup {
                expected_revision: Revision(5),
                password: "mvp-strong-password".to_string(),
                backup_json,
            },
        });
        assert!(matches!(
            restored,
            ServiceResponseEnvelope::MutationApplied {
                revision: Revision(6),
                ref snapshot,
                ..
            } if snapshot.nodes_count == 1
        ));
    }
}
