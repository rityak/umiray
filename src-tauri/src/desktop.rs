//! Тонкая оболочка Tauri 2 (`umiray-gui`, D-003, D-016, T-009).
//!
//! Не владеет профилем, БД и Kill Switch напрямую: на ПК взаимодействует с `umiray-service`
//! через локальный IPC (`ServiceClient`), на Android — с фоновым Kotlin `VpnService`.
//! В dev-сборке (`cfg!(debug_assertions)`) работает в изолированном контуре `umiray-dev`.

use crate::gpu;

use serde::Serialize;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;
use umiray_core::compiler::EngineCompatibilityReport;
use umiray_core::crypto::RedactedProfileExport;
use umiray_core::diagnostics::{JournalPage, JournalQuery};
use umiray_core::domain::{EngineKind, ProtectionPolicy, Revision, RuleAction};
use umiray_core::migration::{LegacyImportOptions, LegacyImportReport, LegacyInspection};
use umiray_core::presets::BuiltinPresetInfo;
use umiray_core::settings::{AdvancedEngineSettings, QdSettings, SettingsBundle, VpnSettings};
use umiray_service::ipc::{
    EngineInstallView, NodePingResult, RedactedSourceView, ServiceClient, ServiceEndpoint,
    ServiceOp, ServiceResponseEnvelope,
};
use umiray_service::subscription::FetchTransportUsed;
use umiray_service::{ClientActor, RedactedNodeView, ServiceSnapshot, MAX_CLIPBOARD_BYTES};

// На X11 экземпляр удерживает владение скопированным текстом после возврата команды.
static CLIPBOARD: Mutex<Option<arboard::Clipboard>> = Mutex::new(None);

fn with_clipboard<T>(
    operation: impl FnOnce(&mut arboard::Clipboard) -> Result<T, arboard::Error>,
) -> Option<T> {
    let mut clipboard = CLIPBOARD.lock().ok()?;
    if clipboard.is_none() {
        *clipboard = arboard::Clipboard::new().ok();
    }
    operation(clipboard.as_mut()?).ok()
}

#[tauri::command]
async fn read_clipboard() -> String {
    tauri::async_runtime::spawn_blocking(|| {
        with_clipboard(arboard::Clipboard::get_text)
            .filter(|text| text.len() <= MAX_CLIPBOARD_BYTES)
            .unwrap_or_default()
    })
    .await
    .unwrap_or_default()
}

#[tauri::command]
async fn copy_to_clipboard(text: String) -> bool {
    tauri::async_runtime::spawn_blocking(move || {
        with_clipboard(|clipboard| clipboard.set_text(text)).is_some()
    })
    .await
    .unwrap_or(false)
}

#[tauri::command]
async fn preview_clipboard_import(
    raw_payload: String,
) -> Result<umiray_service::ipc::ClipboardImportPreview, String> {
    if raw_payload.len() > MAX_CLIPBOARD_BYTES {
        return Err("invalid_clipboard_import".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let _ = ensure_service_running();
        match gui_client().send(ServiceOp::PreviewClipboardImport { raw_payload }, None) {
            Ok(ServiceResponseEnvelope::ClipboardImportPreview {
                kind,
                total_count,
                new_count,
                existing_count,
                duplicate_url,
            }) => Ok(umiray_service::ipc::ClipboardImportPreview {
                kind,
                total_count,
                new_count,
                existing_count,
                duplicate_url,
            }),
            _ => Err("clipboard_preview_failed".to_string()),
        }
    })
    .await
    .map_err(|_| "clipboard_preview_failed".to_string())?
}

#[derive(Debug, Clone, Serialize)]
struct LegacyImportGuiResult {
    snapshot: ServiceSnapshot,
    report: LegacyImportReport,
}

#[derive(Debug, Clone, Serialize)]
struct SubscriptionRefreshGuiResult {
    snapshot: ServiceSnapshot,
    not_modified: bool,
    added: usize,
    updated: usize,
    removed: usize,
    transport: FetchTransportUsed,
    userinfo: Option<umiray_core::domain::SubscriptionUserinfo>,
}

#[derive(Debug, Clone, Serialize)]
struct RoutePresetsGuiResult {
    active_preset_id: String,
    presets: Vec<BuiltinPresetInfo>,
}

#[derive(Debug, Clone, Serialize)]
struct RefreshAllGuiResult {
    snapshot: ServiceSnapshot,
    refreshed: usize,
    not_modified: usize,
    failed: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct NodesPingGuiResult {
    results: Vec<NodePingResult>,
    throttled: usize,
}

#[derive(Debug, Clone, Serialize)]
struct AppMeta {
    platform: &'static str,
    gpu: Option<gpu::Startup>,
    is_dev: bool,
    app_name: String,
    version: String,
    service_socket: String,
    service_connected: bool,
}

fn gui_client() -> ServiceClient {
    ServiceClient::new(ServiceEndpoint::default_platform(), ClientActor::Gui)
}

/// On-demand старт `umiray-service --serve` из того же каталога бинарников, если служба ещё не отвечает.
fn ensure_service_running() -> bool {
    let client = gui_client();
    if matches!(
        client.send(ServiceOp::Handshake, None),
        Ok(ServiceResponseEnvelope::HandshakeOk { .. })
    ) {
        return true;
    }

    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let Some(dir) = exe.parent() else {
        return false;
    };
    let service_bin = if cfg!(windows) {
        dir.join("umiray-service.exe")
    } else {
        dir.join("umiray-service")
    };
    if !service_bin.is_file() {
        return false;
    }

    let mut cmd = Command::new(&service_bin);
    cmd.arg("--serve")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    if cmd.spawn().is_err() {
        return false;
    }

    for _ in 0..20 {
        thread::sleep(Duration::from_millis(100));
        if matches!(
            client.send(ServiceOp::Handshake, None),
            Ok(ServiceResponseEnvelope::HandshakeOk { .. })
        ) {
            return true;
        }
    }
    false
}

#[tauri::command]
fn app_meta(state: tauri::State<'_, Option<gpu::Startup>>) -> AppMeta {
    let connected = ensure_service_running();
    let service_socket = match ServiceEndpoint::default_platform() {
        ServiceEndpoint::UnixSocket(p) | ServiceEndpoint::LoopbackTokenFile(p) => {
            p.display().to_string()
        }
        ServiceEndpoint::WindowsNamedPipe(p) => p,
    };
    AppMeta {
        platform: "desktop",
        gpu: *state.inner(),
        is_dev: umiray_core::paths::IS_DEV,
        app_name: umiray_core::paths::APP_NAME.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        service_socket,
        service_connected: connected,
    }
}

// Фоновый опрос не запускает службу и не подменяет ошибку IPC пустым профилем.
#[tauri::command]
async fn poll_snapshot() -> Result<ServiceSnapshot, String> {
    tauri::async_runtime::spawn_blocking(|| match gui_client().send(ServiceOp::GetSnapshot, None) {
        Ok(ServiceResponseEnvelope::Snapshot { snapshot, .. }) => Ok(snapshot),
        _ => Err("Служба недоступна".to_string()),
    }).await.map_err(|e| e.to_string())?
}

#[tauri::command]
fn initial_snapshot() -> ServiceSnapshot {
    let _ = ensure_service_running();
    match gui_client().send(ServiceOp::GetSnapshot, None) {
        Ok(ServiceResponseEnvelope::Snapshot { snapshot, .. }) => snapshot,
        _ => ServiceSnapshot::default(),
    }
}

#[tauri::command]
fn list_nodes() -> Result<Vec<RedactedNodeView>, String> {
    let _ = ensure_service_running();
    match gui_client().send(ServiceOp::ListNodes, None) {
        Ok(ServiceResponseEnvelope::NodesList { nodes }) => Ok(nodes),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[derive(Serialize)]
struct SubscriptionImportGuiResult {
    #[serde(flatten)]
    snapshot: ServiceSnapshot,
    added: usize,
    skipped_existing: usize,
    conflict: bool,
}

#[tauri::command]
async fn import_subscription(
    expected_revision: u64,
    source_id: String,
    source_name: String,
    source_url: Option<String>,
    raw_payload: String,
    deduplicate_existing_nodes: Option<bool>,
) -> Result<SubscriptionImportGuiResult, String> {
    let expected_revision = Revision(expected_revision);
    let op = if deduplicate_existing_nodes == Some(true) && source_url.is_none() {
        if raw_payload.len() > MAX_CLIPBOARD_BYTES {
            return Err("invalid_clipboard_import".to_string());
        }
        ServiceOp::ImportClipboardNodes {
            expected_revision,
            source_id,
            source_name,
            raw_payload,
        }
    } else {
        ServiceOp::ImportSubscription {
            expected_revision,
            source_id,
            source_name,
            source_url,
            raw_payload,
        }
    };
    tauri::async_runtime::spawn_blocking(move || {
        let _ = ensure_service_running();
        match gui_client().send(op, None) {
            Ok(ServiceResponseEnvelope::SubscriptionImported {
                added,
                skipped_existing,
                conflicts,
                ..
            }) => {
                let snapshot = match gui_client().send(ServiceOp::GetSnapshot, None) {
                    Ok(ServiceResponseEnvelope::Snapshot { snapshot, .. }) => snapshot,
                    _ => return Err("import_failed".to_string()),
                };
                Ok(SubscriptionImportGuiResult {
                    snapshot,
                    added,
                    skipped_existing,
                    conflict: !conflicts.is_empty(),
                })
            }
            Ok(ServiceResponseEnvelope::Error { code, .. }) if code == "revision_conflict" => {
                Err(code)
            }
            _ => Err("import_failed".to_string()),
        }
    })
    .await
    .map_err(|_| "import_failed".to_string())?
}

#[tauri::command]
fn switch_engine(expected_revision: u64, engine: EngineKind) -> Result<ServiceSnapshot, String> {
    let _ = ensure_service_running();
    match gui_client().send(
        ServiceOp::SwitchEngine {
            expected_revision: Revision(expected_revision),
            engine,
        },
        None,
    ) {
        Ok(ServiceResponseEnvelope::MutationApplied { snapshot, .. })
        | Ok(ServiceResponseEnvelope::VerifiedChangeApplied { snapshot, .. }) => Ok(snapshot),
        Ok(ServiceResponseEnvelope::ChangeRolledBack { reason, .. }) => Err(reason),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn connect_vpn(enable_tun: Option<bool>, verify_tunnel: bool) -> Result<ServiceSnapshot, String> {
    let _ = ensure_service_running();
    match gui_client().send(
        ServiceOp::Connect {
            enable_tun,
            verify_tunnel,
        },
        None,
    ) {
        Ok(ServiceResponseEnvelope::Connected { snapshot, .. }) => Ok(snapshot),
        Ok(ServiceResponseEnvelope::ChangeRolledBack { reason, .. }) => Err(reason),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn disconnect_vpn() -> Result<ServiceSnapshot, String> {
    let _ = ensure_service_running();
    match gui_client().send(ServiceOp::Disconnect, None) {
        Ok(ServiceResponseEnvelope::Disconnected { snapshot, .. }) => Ok(snapshot),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn set_mcp_enabled(expected_revision: u64, enabled: bool) -> Result<ServiceSnapshot, String> {
    let _ = ensure_service_running();
    match gui_client().send(
        ServiceOp::SetMcpEnabled {
            expected_revision: Revision(expected_revision),
            enabled,
        },
        None,
    ) {
        Ok(ServiceResponseEnvelope::MutationApplied { snapshot, .. }) => Ok(snapshot),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn update_protection(
    expected_revision: u64,
    policy: ProtectionPolicy,
) -> Result<ServiceSnapshot, String> {
    let _ = ensure_service_running();
    match gui_client().send(
        ServiceOp::UpdateProtection {
            expected_revision: Revision(expected_revision),
            policy,
        },
        None,
    ) {
        Ok(ServiceResponseEnvelope::MutationApplied { snapshot, .. }) => Ok(snapshot),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn preview_config(engine: Option<EngineKind>) -> Result<String, String> {
    let _ = ensure_service_running();
    match gui_client().send(ServiceOp::PreviewConfig { engine }, None) {
        Ok(ServiceResponseEnvelope::ConfigPreview {
            redacted_preview, ..
        }) => Ok(redacted_preview),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn query_diagnostics(limit: Option<usize>) -> Result<JournalPage, String> {
    let _ = ensure_service_running();
    let query = JournalQuery {
        limit: Some(limit.unwrap_or(100)),
        ..JournalQuery::default()
    };
    match gui_client().send(ServiceOp::QueryDiagnostics { query }, None) {
        Ok(ServiceResponseEnvelope::DiagnosticsPage { page }) => Ok(page),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn get_settings() -> Result<SettingsBundle, String> {
    let _ = ensure_service_running();
    match gui_client().send(ServiceOp::GetSettings, None) {
        Ok(ServiceResponseEnvelope::Settings { bundle, .. }) => Ok(bundle),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

fn poll_connection_state() -> Result<umiray_service::ConnectionState, String> {
    match gui_client().send(ServiceOp::GetSnapshot, None) {
        Ok(ServiceResponseEnvelope::Snapshot { snapshot, .. }) => Ok(snapshot.connection),
        _ => Err("Не удалось определить состояние подключения".into()),
    }
}

#[tauri::command]
fn update_vpn_settings(
    expected_revision: u64,
    settings: VpnSettings,
) -> Result<ServiceSnapshot, String> {
    let _ = ensure_service_running();
    match gui_client().send(
        ServiceOp::UpdateVpnSettings {
            expected_revision: Revision(expected_revision),
            settings,
            verify_tunnel: matches!(poll_connection_state()?, umiray_service::ConnectionState::Connected { .. }),
        },
        None,
    ) {
        Ok(ServiceResponseEnvelope::MutationApplied { snapshot, .. })
        | Ok(ServiceResponseEnvelope::VerifiedChangeApplied { snapshot, .. }) => Ok(snapshot),
        Ok(ServiceResponseEnvelope::ChangeRolledBack { reason, .. }) => Err(reason),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn update_qd_settings(
    expected_revision: u64,
    settings: QdSettings,
) -> Result<ServiceSnapshot, String> {
    let _ = ensure_service_running();
    match gui_client().send(
        ServiceOp::UpdateQdSettings {
            expected_revision: Revision(expected_revision),
            settings,
        },
        None,
    ) {
        Ok(ServiceResponseEnvelope::MutationApplied { snapshot, .. }) => Ok(snapshot),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn inspect_manual(engine: EngineKind) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        match gui_client().send(ServiceOp::InspectManual { engine }, None) {
            Ok(ServiceResponseEnvelope::ManualConfig { revision, mut config }) => {
                config["revision"] = serde_json::json!(revision.0);
                Ok(config)
            }
            Ok(ServiceResponseEnvelope::Error { code, message, .. }) => Err(format!("{code}: {message}")),
            _ => Err("Не удалось открыть конфигурацию. Проверьте версию службы.".to_string()),
        }
    }).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn patch_manual(
    expected_revision: u64,
    engine: EngineKind,
    changes: std::collections::BTreeMap<String, serde_json::Value>,
) -> Result<ServiceSnapshot, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let op = ServiceOp::PatchManual { expected_revision: Revision(expected_revision), engine, changes };
        match gui_client().send(op, None) {
            Ok(ServiceResponseEnvelope::MutationApplied { snapshot, .. })
            | Ok(ServiceResponseEnvelope::VerifiedChangeApplied { snapshot, .. }) => Ok(snapshot),
            Ok(ServiceResponseEnvelope::ChangeRolledBack { reason, .. }) => Err(reason),
            Ok(ServiceResponseEnvelope::Error { code, message, .. }) => Err(format!("{code}: {message}")),
            Err(e) => Err(e.to_string()),
            _ => Err("Неожиданный ответ службы при сохранении".to_string()),
        }
    }).await.map_err(|e| e.to_string())?
}

#[tauri::command]
fn update_advanced_settings(
    expected_revision: u64,
    settings: AdvancedEngineSettings,
) -> Result<ServiceSnapshot, String> {
    let _ = ensure_service_running();
    match gui_client().send(
        ServiceOp::UpdateAdvancedSettings {
            expected_revision: Revision(expected_revision),
            settings,
            verify_tunnel: matches!(poll_connection_state()?, umiray_service::ConnectionState::Connected { .. }),
        },
        None,
    ) {
        Ok(ServiceResponseEnvelope::MutationApplied { snapshot, .. })
        | Ok(ServiceResponseEnvelope::VerifiedChangeApplied { snapshot, .. }) => Ok(snapshot),
        Ok(ServiceResponseEnvelope::ChangeRolledBack { reason, .. }) => Err(reason),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn analyze_engine_switch(target_engine: EngineKind) -> Result<EngineCompatibilityReport, String> {
    let _ = ensure_service_running();
    match gui_client().send(ServiceOp::AnalyzeEngineSwitch { target_engine }, None) {
        Ok(ServiceResponseEnvelope::EngineCompatibility { report }) => Ok(report),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn select_target(
    expected_revision: u64,
    target: Option<RuleAction>,
) -> Result<ServiceSnapshot, String> {
    let _ = ensure_service_running();
    match gui_client().send(
        ServiceOp::SelectTarget {
            expected_revision: Revision(expected_revision),
            target,
        },
        None,
    ) {
        Ok(ServiceResponseEnvelope::MutationApplied { snapshot, .. }) => Ok(snapshot),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn list_engines() -> Result<Vec<EngineInstallView>, String> {
    let _ = ensure_service_running();
    match gui_client().send(ServiceOp::ListEngines, None) {
        Ok(ServiceResponseEnvelope::EnginesStatus { engines }) => Ok(engines),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn inspect_legacy_v1(db_path: Option<String>) -> Result<LegacyInspection, String> {
    let _ = ensure_service_running();
    match gui_client().send(ServiceOp::InspectLegacyV1 { db_path }, None) {
        Ok(ServiceResponseEnvelope::LegacyV1Inspection { inspection }) => Ok(inspection),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn import_legacy_v1(
    expected_revision: u64,
    db_path: Option<String>,
    options: Option<LegacyImportOptions>,
) -> Result<LegacyImportGuiResult, String> {
    let _ = ensure_service_running();
    match gui_client().send(
        ServiceOp::ImportLegacyV1 {
            expected_revision: Revision(expected_revision),
            db_path,
            options: options.unwrap_or_default(),
        },
        None,
    ) {
        Ok(ServiceResponseEnvelope::LegacyV1Imported { snapshot, report }) => {
            Ok(LegacyImportGuiResult { snapshot, report })
        }
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn export_redacted() -> Result<RedactedProfileExport, String> {
    let _ = ensure_service_running();
    match gui_client().send(ServiceOp::ExportRedacted, None) {
        Ok(ServiceResponseEnvelope::RedactedExport { export }) => Ok(export),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn fetch_subscription_url(
    expected_revision: u64,
    source_id: String,
    source_name: String,
    url: String,
) -> Result<SubscriptionRefreshGuiResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let _ = ensure_service_running();
        match gui_client().send(
            ServiceOp::FetchSubscriptionUrl {
                expected_revision: Revision(expected_revision),
                source_id,
                source_name,
                url,
            },
            None,
        ) {
            Ok(ServiceResponseEnvelope::SubscriptionRefreshed {
                snapshot,
                not_modified,
                added,
                updated,
                removed,
                transport,
                userinfo,
            }) => Ok(SubscriptionRefreshGuiResult {
                snapshot,
                not_modified,
                added,
                updated,
                removed,
                transport,
                userinfo,
            }),
            Ok(ServiceResponseEnvelope::Error { code, .. })
                if matches!(
                    code.as_str(),
                    "duplicate_subscription_url"
                        | "subscription_import_conflict"
                        | "revision_conflict"
                        | "subscription_fetch_failed"
                ) =>
            {
                Err(code)
            }
            _ => Err("import_failed".to_string()),
        }
    })
    .await
    .map_err(|_| "import_failed".to_string())?
}

#[tauri::command]
fn list_route_presets() -> Result<RoutePresetsGuiResult, String> {
    let _ = ensure_service_running();
    match gui_client().send(ServiceOp::ListRoutePresets, None) {
        Ok(ServiceResponseEnvelope::RoutePresets {
            active_preset_id,
            presets,
        }) => Ok(RoutePresetsGuiResult {
            active_preset_id,
            presets,
        }),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn select_route_preset(
    expected_revision: u64,
    preset_id: String,
) -> Result<ServiceSnapshot, String> {
    let _ = ensure_service_running();
    match gui_client().send(
        ServiceOp::SelectRoutePreset {
            expected_revision: Revision(expected_revision),
            preset_id,
        },
        None,
    ) {
        Ok(ServiceResponseEnvelope::MutationApplied { snapshot, .. }) => Ok(snapshot),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn list_sources() -> Result<Vec<RedactedSourceView>, String> {
    let _ = ensure_service_running();
    match gui_client().send(ServiceOp::ListSources, None) {
        Ok(ServiceResponseEnvelope::SourcesList { sources }) => Ok(sources),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn refresh_subscription(
    expected_revision: u64,
    source_id: String,
) -> Result<SubscriptionRefreshGuiResult, String> {
    let _ = ensure_service_running();
    match gui_client().send(
        ServiceOp::RefreshSubscription {
            expected_revision: Revision(expected_revision),
            source_id,
        },
        None,
    ) {
        Ok(ServiceResponseEnvelope::SubscriptionRefreshed {
            snapshot,
            not_modified,
            added,
            updated,
            removed,
            transport,
            userinfo,
        }) => Ok(SubscriptionRefreshGuiResult {
            snapshot,
            not_modified,
            added,
            updated,
            removed,
            transport,
            userinfo,
        }),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn refresh_all_subscriptions(expected_revision: u64) -> Result<RefreshAllGuiResult, String> {
    let _ = ensure_service_running();
    match gui_client().send(
        ServiceOp::RefreshAllSubscriptions {
            expected_revision: Revision(expected_revision),
        },
        None,
    ) {
        Ok(ServiceResponseEnvelope::AllSubscriptionsRefreshed {
            snapshot,
            refreshed,
            not_modified,
            failed,
        }) => Ok(RefreshAllGuiResult {
            snapshot,
            refreshed,
            not_modified,
            failed,
        }),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn delete_source(expected_revision: u64, source_id: String) -> Result<ServiceSnapshot, String> {
    let _ = ensure_service_running();
    match gui_client().send(
        ServiceOp::DeleteSource {
            expected_revision: Revision(expected_revision),
            source_id,
        },
        None,
    ) {
        Ok(ServiceResponseEnvelope::MutationApplied { snapshot, .. }) => Ok(snapshot),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn ping_nodes(
    node_ids: Option<Vec<String>>,
    timeout_ms: Option<u64>,
) -> Result<NodesPingGuiResult, String> {
    let _ = ensure_service_running();
    match gui_client().send(
        ServiceOp::PingNodes {
            node_ids,
            timeout_ms,
        },
        None,
    ) {
        Ok(ServiceResponseEnvelope::NodesPinged { results, throttled }) => {
            Ok(NodesPingGuiResult { results, throttled })
        }
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn export_encrypted_backup(password: String) -> Result<String, String> {
    let _ = ensure_service_running();
    match gui_client().send(ServiceOp::ExportEncryptedBackup { password }, None) {
        Ok(ServiceResponseEnvelope::EncryptedBackupExported { backup_json }) => Ok(backup_json),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn import_encrypted_backup(
    expected_revision: u64,
    password: String,
    backup_json: String,
) -> Result<ServiceSnapshot, String> {
    let _ = ensure_service_running();
    match gui_client().send(
        ServiceOp::ImportEncryptedBackup {
            expected_revision: Revision(expected_revision),
            password,
            backup_json,
        },
        None,
    ) {
        Ok(ServiceResponseEnvelope::MutationApplied { snapshot, .. }) => Ok(snapshot),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn install_engine(engine: EngineKind) -> Result<EngineInstallView, String> {
    let _ = ensure_service_running();
    match gui_client().send(ServiceOp::InstallEngine { engine }, None) {
        Ok(ServiceResponseEnvelope::EngineInstalled { engine }) => Ok(engine),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn window_minimize(window: tauri::Window) {
    let _ = window.minimize();
}

#[tauri::command]
fn window_toggle_maximize(window: tauri::Window) {
    if window.is_maximized().unwrap_or(false) {
        let _ = window.unmaximize();
    } else {
        let _ = window.maximize();
    }
}

#[tauri::command]
fn window_close(window: tauri::Window) {
    let _ = window.close();
}

pub fn run() {
    let gpu_startup = gpu::prepare();
    tauri::Builder::default()
        .manage(gpu_startup)
        .invoke_handler(tauri::generate_handler![
            app_meta,
            gpu::set_gpu_mode,
            gpu::gpu_ready,
            initial_snapshot,
            poll_snapshot,
            list_nodes,
            import_subscription,
            read_clipboard,
            copy_to_clipboard,
            preview_clipboard_import,
            connect_vpn,
            disconnect_vpn,
            switch_engine,
            set_mcp_enabled,
            update_protection,
            preview_config,
            query_diagnostics,
            get_settings,
            update_vpn_settings,
            update_qd_settings,
            update_advanced_settings,
            inspect_manual,
            patch_manual,
            analyze_engine_switch,
            select_target,
            list_engines,
            inspect_legacy_v1,
            import_legacy_v1,
            export_redacted,
            fetch_subscription_url,
            list_route_presets,
            select_route_preset,
            list_sources,
            refresh_subscription,
            refresh_all_subscriptions,
            delete_source,
            ping_nodes,
            export_encrypted_backup,
            import_encrypted_backup,
            install_engine,
            window_minimize,
            window_toggle_maximize,
            window_close,
        ])
        .run(tauri::generate_context!())
        .expect("ошибка запуска оболочки umiray-gui");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_snapshot_matches_service_defaults() {
        let snap = ServiceSnapshot::default();
        assert!(!snap.mcp_enabled);
        assert_eq!(snap.revision.0, 1);
    }
}
