//! Обобщённое управление размещением окна на тайлинговых Wayland-композиторах
//! (niri и Hyprland IPC, D-208, T-214). Никогда не оперирует чужим окном в фокусе.

#[cfg(target_os = "linux")]
mod hyprland;
#[cfg(target_os = "linux")]
mod niri;

use crate::error::{AppError, Result};

/// Какой поддерживаемый композитор сейчас доступен для управления окном.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Compositor {
    Niri,
    Hyprland,
}

#[cfg(target_os = "linux")]
impl Compositor {
    fn name(self) -> &'static str {
        match self {
            Compositor::Niri => "niri",
            Compositor::Hyprland => "hyprland",
        }
    }
}

#[cfg(target_os = "linux")]
fn compositor() -> Option<Compositor> {
    if niri::socket_path().is_some() {
        return Some(Compositor::Niri);
    }
    if hyprland::socket_path().is_some() {
        return Some(Compositor::Hyprland);
    }
    None
}

/// Отдельное определение niri для niri-зависимых опций интерфейса (T-214).
pub fn is_niri() -> bool {
    #[cfg(target_os = "linux")]
    {
        compositor() == Some(Compositor::Niri)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Доступно ли управление размещением (плавающее/тайлинговое окно).
pub fn available() -> bool {
    #[cfg(target_os = "linux")]
    {
        compositor().is_some()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Явно переключить режим окна (`true` — плавающее, `false` — тайлинговое) без перезапуска.
pub async fn set_floating(floating: bool) -> Result<()> {
    #[cfg(target_os = "linux")]
    match compositor() {
        Some(Compositor::Niri) => {
            if let Some(path) = niri::socket_path() {
                return niri::apply(path, floating).await;
            }
        }
        Some(Compositor::Hyprland) => {
            if let Some(path) = hyprland::socket_path() {
                return hyprland::apply(path, floating, false).await;
            }
        }
        None => {}
    }
    #[cfg(not(target_os = "linux"))]
    let _ = floating;
    Err(AppError::invalid(
        "Управление плавающим окном доступно в niri и Hyprland.",
    ))
}

/// Применить сохранённую настройку при показе окна (запуск или возврат из трея).
/// При недоступном IPC окно остаётся полностью работоспособным.
pub fn on_show(floating: bool) {
    #[cfg(target_os = "linux")]
    {
        if !floating {
            return;
        }
        let Some(kind) = compositor() else {
            return;
        };
        tauri::async_runtime::spawn(async move {
            let res = match kind {
                Compositor::Niri => match niri::socket_path() {
                    Some(path) => niri::apply(path, true).await,
                    None => Ok(()),
                },
                Compositor::Hyprland => match hyprland::socket_path() {
                    Some(path) => hyprland::apply(path, true, true).await,
                    None => Ok(()),
                },
            };
            match res {
                Ok(()) => eprintln!("placement · {} · floating=true · ок", kind.name()),
                Err(error) => eprintln!(
                    "placement · {} · floating=true · отказ: {error}",
                    kind.name()
                ),
            }
        });
    }
    #[cfg(not(target_os = "linux"))]
    let _ = floating;
}
