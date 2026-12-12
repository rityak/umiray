//! Управление только своим окном через IPC niri.
use crate::error::{AppError, Result};

pub fn available() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux::socket_path().is_some()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

pub async fn set_floating(floating: bool) -> Result<()> {
    #[cfg(target_os = "linux")]
    if let Some(path) = linux::socket_path() {
        return linux::apply(path, floating).await;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = floating;
    Err(AppError::invalid("Для плавающего окна нужен niri."))
}

pub fn on_show() {
    if available() {
        tauri::async_runtime::spawn(async {
            if let Err(error) = set_floating(true).await {
                eprintln!("niri: {error}");
            }
        });
    }
}
#[cfg(target_os = "linux")]
mod linux;
