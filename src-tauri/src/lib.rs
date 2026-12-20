//! Тонкая оболочка Tauri 2 (`umiray-gui`, D-003, D-016).
//!
//! Не владеет профилем, БД и Kill Switch напрямую: на ПК взаимодействует с `umiray-service`,
//! на Android — с фоновым Kotlin `VpnService` через мобильный плагин.

use umiray_service::ServiceSnapshot;

#[tauri::command]
fn initial_snapshot() -> ServiceSnapshot {
    ServiceSnapshot::default()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![initial_snapshot])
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
