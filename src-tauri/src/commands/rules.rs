//! Команды раздела «Маршрутизация» (D-074). Диска здесь нет по той же причине,
//! что и в `commands::groups`: форма правит черновик, а пишет его `config_write`.

use tauri::Manager;

use crate::app::state::AppState;
use crate::config::rules::Routing;
use crate::config::rules::RulesCodec;
use crate::error::{AppError, Result};
use crate::system::process::ProcessItem;

#[tauri::command]
pub fn rules_parse(text: String) -> Result<Routing> {
    RulesCodec::parse(&text)
}

#[tauri::command]
pub fn rules_render(text: String, routing: Routing) -> Result<String> {
    RulesCodec::render(&text, &routing)
}

#[tauri::command]
pub async fn rules_processes(
    app: tauri::AppHandle,
    mode: Option<String>,
) -> Result<Vec<ProcessItem>> {
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<AppState>()
            .processes
            .running(mode.as_deref().unwrap_or("app"))
    })
    .await
    .map_err(|e| AppError::io(e.to_string()))?
}

#[tauri::command]
pub async fn rules_process_icon(app: tauri::AppHandle, key: String) -> Result<Option<String>> {
    tauri::async_runtime::spawn_blocking(move || app.state::<AppState>().processes.icon(&key))
        .await
        .map_err(|e| AppError::io(e.to_string()))?
}

#[tauri::command]
pub async fn rules_process_icon_for(
    app: tauri::AppHandle,
    name: String,
    path: Option<String>,
) -> Result<Option<String>> {
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<AppState>()
            .processes
            .icon_for_process(&name, path.as_deref())
    })
    .await
    .map_err(|e| AppError::io(e.to_string()))?
}
