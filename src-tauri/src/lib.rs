//! Тонкая оболочка Tauri 2 (`umiray-gui`, D-003, D-016, T-009).
//!
//! Не владеет профилем, БД и Kill Switch напрямую: на ПК взаимодействует с `umiray-service`
//! через локальный IPC (`ServiceClient`), на Android — с фоновым Kotlin `VpnService`.

use umiray_core::compiler::EngineCompatibilityReport;
use umiray_core::domain::{EngineKind, Revision};
use umiray_core::settings::{AdvancedEngineSettings, QdSettings, SettingsBundle, VpnSettings};
use umiray_service::ipc::{ServiceClient, ServiceEndpoint, ServiceOp, ServiceResponseEnvelope};
use umiray_service::{ClientActor, ServiceSnapshot};

fn gui_client() -> ServiceClient {
    ServiceClient::new(ServiceEndpoint::default_platform(), ClientActor::Gui)
}

#[tauri::command]
fn initial_snapshot() -> ServiceSnapshot {
    match gui_client().send(ServiceOp::GetSnapshot, None) {
        Ok(ServiceResponseEnvelope::Snapshot { snapshot, .. }) => snapshot,
        _ => ServiceSnapshot::default(),
    }
}

#[tauri::command]
fn switch_engine(expected_revision: u64, engine: EngineKind) -> Result<ServiceSnapshot, String> {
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
fn preview_config(engine: Option<EngineKind>) -> Result<String, String> {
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
fn get_settings() -> Result<SettingsBundle, String> {
    match gui_client().send(ServiceOp::GetSettings, None) {
        Ok(ServiceResponseEnvelope::Settings { bundle, .. }) => Ok(bundle),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn update_vpn_settings(
    expected_revision: u64,
    settings: VpnSettings,
) -> Result<ServiceSnapshot, String> {
    match gui_client().send(
        ServiceOp::UpdateVpnSettings {
            expected_revision: Revision(expected_revision),
            settings,
            verify_tunnel: false,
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
fn update_qd_settings(
    expected_revision: u64,
    settings: QdSettings,
) -> Result<ServiceSnapshot, String> {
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
fn update_advanced_settings(
    expected_revision: u64,
    settings: AdvancedEngineSettings,
) -> Result<ServiceSnapshot, String> {
    match gui_client().send(
        ServiceOp::UpdateAdvancedSettings {
            expected_revision: Revision(expected_revision),
            settings,
            verify_tunnel: false,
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
fn analyze_engine_switch(target_engine: EngineKind) -> Result<EngineCompatibilityReport, String> {
    match gui_client().send(ServiceOp::AnalyzeEngineSwitch { target_engine }, None) {
        Ok(ServiceResponseEnvelope::EngineCompatibility { report }) => Ok(report),
        Ok(ServiceResponseEnvelope::Error { code, message, .. }) => {
            Err(format!("{code}: {message}"))
        }
        Ok(other) => Err(format!("неожиданный ответ службы: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            initial_snapshot,
            connect_vpn,
            disconnect_vpn,
            switch_engine,
            set_mcp_enabled,
            preview_config,
            get_settings,
            update_vpn_settings,
            update_qd_settings,
            update_advanced_settings,
            analyze_engine_switch,
        ])
        .run(tauri::generate_context!())
        .expect("ошибка запуска оболочки umiray-gui");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_snapshot_matches_service_defaults() {
        let snap = initial_snapshot();
        assert!(!snap.mcp_enabled);
        assert_eq!(snap.revision.0, 1);
    }
}
