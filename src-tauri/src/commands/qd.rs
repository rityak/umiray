//! Команды того, что есть только у qd (`app/qd.rs`, `QdPanel`). Питание, лог и установка
//! qd — общие `core_*` (D-154).

use serde_json::Value;
use tauri::{AppHandle, State};

use crate::app::qd::{Adopted, QdStatus};
use crate::app::state::AppState;
use crate::app::status::Status;
use crate::core::qd::{classify_call, QdRoute, RulesImportOutcome};
use crate::error::Result;

#[tauri::command]
pub async fn qd_status(state: State<'_, AppState>) -> Result<QdStatus> {
    Ok(state.qd_panel.status(&state).await)
}

/// Прокси к API qd: окно ходит в него только так — токен остаётся в Rust (QD.md).
#[tauri::command]
pub async fn qd_call(
    state: State<'_, AppState>,
    method: String,
    path: String,
    body: Option<Value>,
) -> Result<Value> {
    let route = classify_call(&method, &path, body)?;
    let _transition = if matches!(route, QdRoute::Get(_)) {
        None
    } else {
        Some(state.connection.lock().await)
    };
    match route {
        QdRoute::Get(route) => state.qd.call_api("GET", route, None).await,
        QdRoute::Post { path, body } => state.qd.call_api("POST", path, body).await,
        QdRoute::Import { uri } => state.qd.import_uri(&uri).await,
        QdRoute::Reset { subscription } => state.qd.reset(subscription).await,
    }
}

/// Ссылка `qd://` из поля добавления (D-161): qd скачивается, если его нет.
#[tauri::command]
pub async fn qd_adopt(state: State<'_, AppState>, link: String) -> Result<Adopted> {
    state.qd_panel.adopt(&state, &link).await
}

/// Тумблер «qd» выключили — удалить бинарь (D-161).
#[tauri::command]
pub async fn qd_remove(state: State<'_, AppState>) -> Result<()> {
    state.qd_panel.remove(&state).await
}

#[tauri::command]
pub async fn qd_rules_export(state: State<'_, AppState>) -> Result<Option<String>> {
    state.qd_panel.export_rules(&state).await
}

#[tauri::command]
pub async fn qd_rules_import(state: State<'_, AppState>) -> Result<Option<RulesImportOutcome>> {
    state.qd_panel.import_rules(&state).await
}

#[tauri::command]
pub async fn qd_rules_restore(state: State<'_, AppState>) -> Result<Value> {
    state.qd_panel.restore_rules(&state).await
}

#[tauri::command]
pub async fn qd_rules_dismiss_backup(state: State<'_, AppState>) -> Result<()> {
    state.qd_panel.dismiss_rules_backup(&state).await
}

#[tauri::command]
pub async fn qd_resolve_pending(state: State<'_, AppState>, action: String) -> Result<Value> {
    state.qd_panel.resolve_pending(&state, &action).await
}

/// Закрыть обнаруженный сторонний (нативный) клиент qd.
#[tauri::command]
pub async fn qd_stop_external(app: AppHandle, state: State<'_, AppState>) -> Result<Status> {
    state.qd_panel.stop_external(&state).await?;
    Ok(state.connection.shown(&app, &state))
}
