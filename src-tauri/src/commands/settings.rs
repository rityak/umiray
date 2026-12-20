//! Команды про настройки клиента (D-037).

use tauri::State;

use crate::app::settings::{self, Settings};
use crate::app::state::AppState;
use crate::error::Result;
use crate::system::webview::Webview;

#[tauri::command]
pub fn settings_get(state: State<AppState>) -> Settings {
    state.settings.get()
}

/// Одна команда на все настройки: приходит только то, что меняется (D-037).
#[tauri::command]
pub async fn settings_update(
    patch: settings::Patch,
    state: State<'_, AppState>,
) -> Result<Settings> {
    if let Some(floating) = patch.window_floating {
        crate::system::placement::set_floating(floating).await?;
    }
    let engine_changed = patch.engine.is_some();
    let gpu_changed = patch.gpu_mode.is_some();
    state.settings.patch(patch)?;
    if engine_changed {
        state.connection.cancel_autoconnect();
    }
    let next = state.settings.get();
    if gpu_changed {
        Webview::write_gpu_mode(next.gpu_mode);
    }
    Ok(next)
}
