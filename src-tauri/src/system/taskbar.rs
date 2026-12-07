//! Панель, где живёт значок клиента: какого она цвета и есть ли в ней трей (D-046, D-051).

use tauri::image::Image;
use tauri::tray::{TrayIcon, TrayIconBuilder};
use tauri::Runtime;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::sync::{Mutex, OnceLock};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::time::{Duration, Instant};

#[cfg(any(target_os = "linux", target_os = "macos"))]
const CACHE_TTL: Duration = Duration::from_secs(5);

pub struct Taskbar;

impl Taskbar {
    /// Светлая ли панель: от этого зависит, тёмный или светлый значок на ней виден.
    /// Windows красит панель по теме системы, а не приложения.
    pub fn is_light() -> bool {
        #[cfg(windows)]
        return crate::system::registry::Registry::read_dword(
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            "SystemUsesLightTheme",
        )
        .ok()
        .flatten()
            == Some(1);

        #[cfg(target_os = "macos")]
        {
            static CACHED: OnceLock<Mutex<Option<(Instant, bool)>>> = OnceLock::new();
            let lock = CACHED.get_or_init(|| Mutex::new(None));
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((at, light)) = *guard {
                if at.elapsed() < CACHE_TTL {
                    return light;
                }
            }
            let light = !std::process::Command::new("/usr/bin/defaults")
                .args(["read", "-g", "AppleInterfaceStyle"])
                .output()
                .is_ok_and(|out| {
                    out.status.success() && String::from_utf8_lossy(&out.stdout).contains("Dark")
                });
            *guard = Some((Instant::now(), light));
            light
        }

        // Верхняя панель GNOME тёмная при любой теме. Панель Plasma идёт за схемой цветов:
        // по умолчанию (Breeze) — светлая, у тёмных схем в имени есть «Dark».
        // Читаем `kdeglobals` напрямую с TTL-кэшем: без спавна `kreadconfig6` на UI-потоке.
        #[cfg(target_os = "linux")]
        {
            static CACHED: OnceLock<Mutex<Option<(Instant, bool)>>> = OnceLock::new();
            let lock = CACHED.get_or_init(|| Mutex::new(None));
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((at, light)) = *guard {
                if at.elapsed() < CACHE_TTL {
                    return light;
                }
            }
            let light = linux_kde_light_panel();
            *guard = Some((Instant::now(), light));
            light
        }
    }

    /// Есть ли куда спрятать окно. На Windows и macOS трей есть всегда; на Linux — только
    /// если кто-то держит `StatusNotifierWatcher`: GNOME без AppIndicator и голые
    /// wlroots-композиторы его не держат. Короткий TTL спасает от гонок при автостарте.
    pub fn has_tray() -> bool {
        #[cfg(any(windows, target_os = "macos"))]
        return true;
        #[cfg(target_os = "linux")]
        {
            static CACHED: OnceLock<Mutex<Option<(Instant, bool)>>> = OnceLock::new();
            let lock = CACHED.get_or_init(|| Mutex::new(None));
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((at, found)) = *guard {
                if at.elapsed() < CACHE_TTL {
                    return found;
                }
            }
            let found = std::process::Command::new("gdbus")
                .args([
                    "call",
                    "--session",
                    "--dest",
                    "org.freedesktop.DBus",
                    "--object-path",
                    "/org/freedesktop/DBus",
                    "--method",
                    "org.freedesktop.DBus.NameHasOwner",
                    "org.kde.StatusNotifierWatcher",
                ])
                .output()
                .is_ok_and(|out| String::from_utf8_lossy(&out.stdout).contains("true"));
            *guard = Some((Instant::now(), found));
            found
        }
    }

    /// Поддерживает ли окружение сворачивание окна: в тайлинговых Wayland-композиторах
    /// (`Hyprland`, `sway`, `niri`, `river`) `minimize()` — no-op.
    pub fn can_minimize() -> bool {
        #[cfg(target_os = "linux")]
        {
            let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some()
                || std::env::var("XDG_SESSION_TYPE")
                    .is_ok_and(|v| v.eq_ignore_ascii_case("wayland"));
            if wayland {
                let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
                let tiling = desktop.split(':').any(|name| {
                    matches!(
                        name.trim().to_ascii_lowercase().as_str(),
                        "hyprland" | "sway" | "niri" | "river"
                    )
                });
                return !tiling;
            }
        }
        true
    }

    /// На macOS шаблонный значок (`template`) используется только для состояния `Off`,
    /// чтобы активные состояния (Local/System/TUN) сохраняли свой цвет (D-051).
    pub fn build_tray_icon<R: Runtime>(
        builder: TrayIconBuilder<R>,
        icon: Image<'static>,
        is_off: bool,
    ) -> TrayIconBuilder<R> {
        let builder = builder.icon(icon);
        #[cfg(target_os = "macos")]
        return builder.icon_as_template(is_off);
        #[cfg(not(target_os = "macos"))]
        {
            let _ = is_off;
            builder
        }
    }

    pub fn set_tray_icon<R: Runtime>(tray: &TrayIcon<R>, icon: Image<'static>, is_off: bool) {
        #[cfg(target_os = "macos")]
        let _ = tray.set_icon_with_as_template(Some(icon), is_off);
        #[cfg(not(target_os = "macos"))]
        {
            let _ = is_off;
            let _ = tray.set_icon(Some(icon));
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_kde_light_panel() -> bool {
    let kde = std::env::var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .split(':')
        .any(|name| name.eq_ignore_ascii_case("KDE"));
    if !kde {
        return false;
    }
    let config_dir = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|home| std::path::PathBuf::from(home).join(".config"))
        });
    let Some(path) = config_dir.map(|dir| dir.join("kdeglobals")) else {
        return true;
    };
    let text = std::fs::read_to_string(path).unwrap_or_default();
    !kde_ini_value(&text, "General", "ColorScheme").is_some_and(|scheme| scheme.contains("Dark"))
}

#[cfg(target_os = "linux")]
fn kde_ini_value<'a>(text: &'a str, section: &str, key: &str) -> Option<&'a str> {
    let mut in_section = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_section = &line[1..line.len() - 1] == section;
            continue;
        }
        if !in_section || line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == key {
                return Some(v.trim());
            }
        }
    }
    None
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn parses_kdeglobals_color_scheme_without_spawning() {
        let dark = "[General]\nColorScheme=BreezeDark\n";
        let light = "[General]\nColorScheme=BreezeLight\n";
        assert_eq!(
            kde_ini_value(dark, "General", "ColorScheme"),
            Some("BreezeDark")
        );
        assert_eq!(
            kde_ini_value(light, "General", "ColorScheme"),
            Some("BreezeLight")
        );
    }
}
