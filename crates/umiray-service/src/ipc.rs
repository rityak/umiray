//! Локальный IPC-протокол `GUI / CLI / MCP ↔ umiray-service` и on-demand запуск (T-006, S-007, Q-003, Q-012).

use crate::{
    ClientActor, RedactedNodeView, ServiceEvent, ServiceRuntime, ServiceSnapshot,
    SERVICE_IPC_VERSION,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use thiserror::Error;
use umiray_core::compiler::{CompileWarning, EngineCompatibilityReport};
use umiray_core::crypto::RedactedProfileExport;
use umiray_core::diagnostics::{JournalPage, JournalQuery, TunnelProbeResult};
use umiray_core::domain::{
    EngineKind, NodeOverride, ProtectionPolicy, Revision, RuleAction, SourceKind,
};
use umiray_core::migration::{LegacyImportOptions, LegacyImportReport, LegacyInspection};
use umiray_core::parser::ReconcileConflict;
use umiray_core::presets::BuiltinPresetInfo;
use umiray_core::settings::{AdvancedEngineSettings, QdSettings, SettingsBundle, VpnSettings};
use umiray_helper::{HelperCompatibility, PlatformBackend};

pub const MAX_SERVICE_FRAME_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ServiceIpcError {
    #[error("ошибка ввода-вывода IPC службы: {0}")]
    Io(#[from] std::io::Error),
    #[error("ошибка сериализации IPC службы: {0}")]
    Json(#[from] serde_json::Error),
    #[error("сообщение IPC превышает лимит {MAX_SERVICE_FRAME_BYTES} байт")]
    FrameTooLarge,
    #[error("транспорт IPC не поддерживается на текущей платформе: {0}")]
    UnsupportedTransport(String),
    #[error("MCP отключён в настройках Umiray; служба не запускалась")]
    McpDisabledNoLaunch,
    #[error("не удалось запустить службу по требованию: {0}")]
    OnDemandLaunchFailed(String),
}

/// Локальный транспорт службы (без публичных TCP-портов).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceEndpoint {
    UnixSocket(PathBuf),
    WindowsNamedPipe(String),
}

impl ServiceEndpoint {
    pub fn default_platform() -> Self {
        #[cfg(windows)]
        {
            Self::WindowsNamedPipe(umiray_core::paths::SERVICE_PIPE_NAME.to_string())
        }
        #[cfg(not(windows))]
        {
            Self::UnixSocket(umiray_core::paths::default_service_socket_path())
        }
    }

    pub fn unix(path: impl Into<PathBuf>) -> Self {
        Self::UnixSocket(path.into())
    }
}

/// Лёгкий несекретный файл-флаг состояния MCP, позволяющий `umiray mcp` отказывать без старта службы (D-016).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpGuardState {
    pub mcp_enabled: bool,
}

pub fn write_mcp_guard(path: &Path, enabled: bool) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let state = McpGuardState {
        mcp_enabled: enabled,
    };
    let json = serde_json::to_string(&state)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    fs::write(path, json)
}

/// Читает локальный флаг MCP без запуска службы и без открытия зашифрованной БД.
pub fn is_mcp_enabled_in_guard(path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    serde_json::from_str::<McpGuardState>(&raw)
        .map(|s| s.mcp_enabled)
        .unwrap_or(false)
}

/// Статус установки сетевого ядра в `DependencyManager` для GUI/CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineInstallView {
    pub engine: EngineKind,
    pub version: String,
    pub license: String,
    pub installed: bool,
    pub binary_path: Option<String>,
    pub binary_sha256: Option<String>,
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
}

/// Результат замера задержки отдельного узла.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodePingResult {
    pub node_id: String,
    pub latency_ms: Option<u32>,
    pub error: Option<String>,
}

/// Конверт локального IPC-запроса к `umiray-service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRequestEnvelope {
    pub client_ipc_version: u32,
    pub actor: ClientActor,
    /// Идентификатор идемпотентности пишущей операции (повтор после обрыва не дублирует побочный эффект).
    #[serde(default)]
    pub request_id: Option<String>,
    pub op: ServiceOp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum ServiceOp {
    Handshake,
    GetSnapshot,
    PollEvents {
        since_seq: u64,
    },
    SwitchEngine {
        expected_revision: Revision,
        engine: EngineKind,
    },
    SetMcpEnabled {
        expected_revision: Revision,
        enabled: bool,
    },
    UpdateProtection {
        expected_revision: Revision,
        policy: ProtectionPolicy,
    },
    ImportSubscription {
        expected_revision: Revision,
        source_id: String,
        source_name: String,
        source_url: Option<String>,
        raw_payload: String,
    },
    ListNodes,
    UpdateNodeTechnical {
        expected_revision: Revision,
        node_id: String,
        override_cfg: NodeOverride,
        verify_tunnel: bool,
    },
    PreviewConfig {
        engine: Option<EngineKind>,
    },
    AnalyzeEngineSwitch {
        target_engine: EngineKind,
    },
    QueryDiagnostics {
        query: JournalQuery,
    },
    GetSettings,
    UpdateVpnSettings {
        expected_revision: Revision,
        settings: VpnSettings,
        verify_tunnel: bool,
    },
    UpdateQdSettings {
        expected_revision: Revision,
        settings: QdSettings,
    },
    UpdateAdvancedSettings {
        expected_revision: Revision,
        settings: AdvancedEngineSettings,
        verify_tunnel: bool,
    },
    Connect {
        #[serde(default)]
        enable_tun: Option<bool>,
        #[serde(default)]
        verify_tunnel: bool,
    },
    Disconnect,
    CheckHelper,
    ExportRedacted,
    SelectTarget {
        expected_revision: Revision,
        target: Option<RuleAction>,
    },
    ListEngines,
    InspectLegacyV1 {
        #[serde(default)]
        db_path: Option<String>,
    },
    ImportLegacyV1 {
        expected_revision: Revision,
        #[serde(default)]
        db_path: Option<String>,
        #[serde(default)]
        options: LegacyImportOptions,
    },
    FetchSubscriptionUrl {
        expected_revision: Revision,
        source_id: String,
        source_name: String,
        url: String,
    },
    RefreshSubscription {
        expected_revision: Revision,
        source_id: String,
    },
    ListRoutePresets,
    SelectRoutePreset {
        expected_revision: Revision,
        preset_id: String,
    },
    ListSources,
    RefreshAllSubscriptions {
        expected_revision: Revision,
    },
    DeleteSource {
        expected_revision: Revision,
        source_id: String,
    },
    PingNodes {
        #[serde(default)]
        node_ids: Option<Vec<String>>,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
    ExportEncryptedBackup {
        password: String,
    },
    ImportEncryptedBackup {
        expected_revision: Revision,
        password: String,
        backup_json: String,
    },
    InstallEngine {
        engine: EngineKind,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum ServiceResponseEnvelope {
    HandshakeOk {
        service_ipc_version: u32,
        actor: ClientActor,
        mcp_enabled: bool,
        snapshot: ServiceSnapshot,
    },
    Snapshot {
        snapshot: ServiceSnapshot,
        event_seq: u64,
    },
    Events {
        current_seq: u64,
        events: Vec<ServiceEvent>,
        resync_required: bool,
    },
    MutationApplied {
        revision: Revision,
        snapshot: ServiceSnapshot,
        idempotent_replay: bool,
    },
    VerifiedChangeApplied {
        revision: Revision,
        snapshot: ServiceSnapshot,
        probe: TunnelProbeResult,
        warnings: Vec<CompileWarning>,
        idempotent_replay: bool,
    },
    ChangeRolledBack {
        restored_revision: Revision,
        reason: String,
        probe: TunnelProbeResult,
        idempotent_replay: bool,
    },
    Connected {
        snapshot: ServiceSnapshot,
        probe: Option<TunnelProbeResult>,
        warnings: Vec<CompileWarning>,
        idempotent_replay: bool,
    },
    Disconnected {
        snapshot: ServiceSnapshot,
        idempotent_replay: bool,
    },
    ConfigPreview {
        engine: EngineKind,
        format: String,
        redacted_preview: String,
        disable_engine_firewall: bool,
        warnings: Vec<CompileWarning>,
    },
    EngineCompatibility {
        report: EngineCompatibilityReport,
    },
    DiagnosticsPage {
        page: JournalPage,
    },
    Settings {
        revision: Revision,
        bundle: SettingsBundle,
    },
    SubscriptionImported {
        revision: Revision,
        added: usize,
        updated: usize,
        removed: usize,
        ignored_untrusted_sections: Vec<String>,
        conflicts: Vec<ReconcileConflict>,
        idempotent_replay: bool,
    },
    NodesList {
        nodes: Vec<RedactedNodeView>,
    },
    HelperStatus {
        reachable: bool,
        compatibility: Option<HelperCompatibility>,
        backend: Option<PlatformBackend>,
        message: String,
    },
    RedactedExport {
        export: RedactedProfileExport,
    },
    EnginesStatus {
        engines: Vec<EngineInstallView>,
    },
    LegacyV1Inspection {
        inspection: LegacyInspection,
    },
    LegacyV1Imported {
        snapshot: ServiceSnapshot,
        report: LegacyImportReport,
    },
    SubscriptionRefreshed {
        snapshot: ServiceSnapshot,
        not_modified: bool,
        added: usize,
        updated: usize,
        removed: usize,
        transport: crate::subscription::FetchTransportUsed,
        userinfo: Option<umiray_core::domain::SubscriptionUserinfo>,
    },
    RoutePresets {
        active_preset_id: String,
        presets: Vec<BuiltinPresetInfo>,
    },
    SourcesList {
        sources: Vec<RedactedSourceView>,
    },
    AllSubscriptionsRefreshed {
        snapshot: ServiceSnapshot,
        refreshed: usize,
        not_modified: usize,
        failed: Vec<String>,
    },
    NodesPinged {
        results: Vec<NodePingResult>,
        throttled: usize,
    },
    EncryptedBackupExported {
        backup_json: String,
    },
    EngineInstalled {
        engine: EngineInstallView,
    },
    Error {
        code: String,
        message: String,
        current_revision: Option<Revision>,
    },
}

/// Клиент локального IPC `umiray-service`.
#[derive(Debug, Clone)]
pub struct ServiceClient {
    endpoint: ServiceEndpoint,
    actor: ClientActor,
    timeout: Duration,
}

impl ServiceClient {
    pub fn new(endpoint: ServiceEndpoint, actor: ClientActor) -> Self {
        Self {
            endpoint,
            actor,
            timeout: Duration::from_secs(3),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn send(
        &self,
        op: ServiceOp,
        request_id: Option<String>,
    ) -> Result<ServiceResponseEnvelope, ServiceIpcError> {
        let req = ServiceRequestEnvelope {
            client_ipc_version: SERVICE_IPC_VERSION,
            actor: self.actor,
            request_id,
            op,
        };
        self.send_raw(&req)
    }

    pub fn send_raw(
        &self,
        req: &ServiceRequestEnvelope,
    ) -> Result<ServiceResponseEnvelope, ServiceIpcError> {
        match &self.endpoint {
            ServiceEndpoint::UnixSocket(path) => send_unix(path, req, self.timeout),
            ServiceEndpoint::WindowsNamedPipe(pipe) => {
                Err(ServiceIpcError::UnsupportedTransport(format!(
                    "Windows Named Pipe «{pipe}» доступен на Windows-сборке"
                )))
            }
        }
    }
}

/// Подключается к службе или поднимает её по требованию (`on-demand`, D-015, D-016).
///
/// Для `ClientActor::Mcp` предварительно проверяет `mcp_guard_path`: если MCP выключен,
/// немедленно возвращает `McpDisabledNoLaunch` и НЕ запускает `umiray-service`.
pub fn ensure_service_available<F>(
    endpoint: &ServiceEndpoint,
    actor: ClientActor,
    mcp_guard_path: Option<&Path>,
    mut start_on_demand: F,
) -> Result<ServiceSnapshot, ServiceIpcError>
where
    F: FnMut() -> Result<(), String>,
{
    if matches!(actor, ClientActor::Mcp) {
        let enabled = mcp_guard_path.is_some_and(is_mcp_enabled_in_guard);
        if !enabled {
            return Err(ServiceIpcError::McpDisabledNoLaunch);
        }
    }

    let client = ServiceClient::new(endpoint.clone(), actor);
    if let Ok(ServiceResponseEnvelope::HandshakeOk { snapshot, .. }) =
        client.send(ServiceOp::Handshake, None)
    {
        return Ok(snapshot);
    }

    start_on_demand().map_err(ServiceIpcError::OnDemandLaunchFailed)?;

    for _ in 0..20 {
        match client.send(ServiceOp::Handshake, None) {
            Ok(ServiceResponseEnvelope::HandshakeOk { snapshot, .. }) => return Ok(snapshot),
            Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
                return Err(ServiceIpcError::OnDemandLaunchFailed(format!(
                    "{code}: {message}"
                )));
            }
            _ => thread::sleep(Duration::from_millis(25)),
        }
    }

    Err(ServiceIpcError::OnDemandLaunchFailed(
        "служба не ответила на Handshake после on-demand запуска".to_string(),
    ))
}

#[cfg(unix)]
fn send_unix(
    path: &Path,
    req: &ServiceRequestEnvelope,
    timeout: Duration,
) -> Result<ServiceResponseEnvelope, ServiceIpcError> {
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let mut payload = serde_json::to_string(req)?;
    payload.push('\n');
    if payload.len() > MAX_SERVICE_FRAME_BYTES {
        return Err(ServiceIpcError::FrameTooLarge);
    }
    stream.write_all(payload.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = read_bounded_line(&mut reader, &mut line, MAX_SERVICE_FRAME_BYTES)?;
    if n == 0 {
        return Err(ServiceIpcError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "служба закрыла соединение без ответа",
        )));
    }
    Ok(serde_json::from_str(line.trim())?)
}

#[cfg(not(unix))]
fn send_unix(
    path: &Path,
    _req: &ServiceRequestEnvelope,
    _timeout: Duration,
) -> Result<ServiceResponseEnvelope, ServiceIpcError> {
    Err(ServiceIpcError::UnsupportedTransport(format!(
        "Unix socket «{}» недоступен на этой ОС",
        path.display()
    )))
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut String,
    max_bytes: usize,
) -> Result<usize, ServiceIpcError> {
    let mut raw = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                raw.push(byte[0]);
                if raw.len() > max_bytes {
                    return Err(ServiceIpcError::FrameTooLarge);
                }
                if byte[0] == b'\n' {
                    break;
                }
            }
            Err(e) => return Err(ServiceIpcError::Io(e)),
        }
    }
    let text = String::from_utf8(raw).map_err(|e| {
        ServiceIpcError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    })?;
    let len = text.len();
    buf.push_str(&text);
    Ok(len)
}

/// Управление фоновым IPC-сервером `umiray-service`.
pub struct ServiceServerHandle {
    stop: Arc<AtomicBool>,
    endpoint: ServiceEndpoint,
    join: Option<thread::JoinHandle<()>>,
}

impl ServiceServerHandle {
    pub fn endpoint(&self) -> &ServiceEndpoint {
        &self.endpoint
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
        if let ServiceEndpoint::UnixSocket(path) = &self.endpoint {
            let _ = fs::remove_file(path);
        }
    }
}

impl Drop for ServiceServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
        if let ServiceEndpoint::UnixSocket(path) = &self.endpoint {
            let _ = fs::remove_file(path);
        }
    }
}

/// Запускает локальный Unix Domain Socket сервер `umiray-service` с правами `0600`.
#[cfg(unix)]
pub fn spawn_service_server(
    path: impl Into<PathBuf>,
    runtime: Arc<Mutex<ServiceRuntime>>,
) -> Result<ServiceServerHandle, ServiceIpcError> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let path = path.into();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    if path.exists() {
        let _ = fs::remove_file(&path);
    }

    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_worker = Arc::clone(&stop);

    let join = thread::spawn(move || {
        while !stop_worker.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                    let Ok(cloned) = stream.try_clone() else {
                        continue;
                    };
                    let mut reader = BufReader::new(cloned);
                    let mut line = String::new();
                    let response = match read_bounded_line(
                        &mut reader,
                        &mut line,
                        MAX_SERVICE_FRAME_BYTES,
                    ) {
                        Ok(0) => continue,
                        Ok(_) => match serde_json::from_str::<ServiceRequestEnvelope>(line.trim()) {
                            Ok(req) => {
                                let mut guard = runtime.lock().expect("service runtime lock");
                                guard.handle_request(req)
                            }
                            Err(e) => ServiceResponseEnvelope::Error {
                                code: "invalid_request".to_string(),
                                message: format!("некорректный IPC-запрос: {e}"),
                                current_revision: None,
                            },
                        },
                        Err(e) => ServiceResponseEnvelope::Error {
                            code: "frame_error".to_string(),
                            message: e.to_string(),
                            current_revision: None,
                        },
                    };
                    if let Ok(mut out) = serde_json::to_string(&response) {
                        out.push('\n');
                        let _ = stream.write_all(out.as_bytes());
                        let _ = stream.flush();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(15));
                }
                Err(_) => break,
            }
        }
    });

    Ok(ServiceServerHandle {
        stop,
        endpoint: ServiceEndpoint::UnixSocket(path),
        join: Some(join),
    })
}
