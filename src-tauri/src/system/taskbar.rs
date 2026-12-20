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

/// Что делать при нажатии кнопки сворачивания «−» (T-213).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MinimizeAction {
    /// Штатная минимизация окна там, где композитор её поддерживает.
    Minimize,
    /// Спрятать окно в трей (тайлинговые Wayland-композиторы при наличии трея).
    Hide,
    /// Оставить окно доступным (нет ни минимизации, ни трея).
    KeepVisible,
}

/// Решение для кнопки «−» с учётом возможностей композитора и живой готовности трея.
pub fn decide_minimize_action(
    can_minimize: bool,
    has_tray: bool,
    tray_built: bool,
) -> MinimizeAction {
    if can_minimize {
        MinimizeAction::Minimize
    } else if has_tray && tray_built {
        MinimizeAction::Hide
    } else {
        MinimizeAction::KeepVisible
    }
}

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

    /// Живая проверка готовности трея по D-Bus без кэша (для ожидания на старте,
    /// сворачивания и закрытия окна, T-213). Отрицательные ответы не кэшируются.
    pub fn has_tray_live() -> bool {
        #[cfg(any(windows, target_os = "macos"))]
        return true;
        #[cfg(target_os = "linux")]
        {
            probe_linux_tray_dbus()
        }
    }

    /// Короткое имя окружения/композитора для диагностического журнала (без путей и секретов).
    pub fn compositor() -> String {
        #[cfg(target_os = "linux")]
        {
            if std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_some() {
                return "hyprland".into();
            }
            if std::env::var_os("NIRI_SOCKET").is_some() {
                return "niri".into();
            }
            if std::env::var_os("SWAYSOCK").is_some() {
                return "sway".into();
            }
            let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
            let first = desktop
                .split(':')
                .map(str::trim)
                .find(|s| !s.is_empty())
                .unwrap_or("unknown");
            let session = std::env::var("XDG_SESSION_TYPE").unwrap_or_default();
            if session.is_empty() {
                first.to_ascii_lowercase()
            } else {
                format!(
                    "{}({})",
                    first.to_ascii_lowercase(),
                    session.to_ascii_lowercase()
                )
            }
        }
        #[cfg(windows)]
        {
            "windows".into()
        }
        #[cfg(target_os = "macos")]
        {
            "macos".into()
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
                if std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_some()
                    || std::env::var_os("NIRI_SOCKET").is_some()
                    || std::env::var_os("SWAYSOCK").is_some()
                {
                    return false;
                }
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

#[cfg(target_os = "linux")]
fn probe_linux_tray_dbus() -> bool {
    let has_owner = dbus_call(
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus.NameHasOwner",
        &["org.kde.StatusNotifierWatcher"],
    );
    let Some((ok, stdout, _)) = has_owner else {
        return false;
    };
    if !ok || parse_dbus_bool_reply(&stdout) != Some(true) {
        return false;
    }

    let Some((ok, stdout, stderr)) = dbus_call(
        "org.kde.StatusNotifierWatcher",
        "/StatusNotifierWatcher",
        "org.freedesktop.DBus.Properties.Get",
        &[
            "org.kde.StatusNotifierWatcher",
            "IsStatusNotifierHostRegistered",
        ],
    ) else {
        return true;
    };
    classify_host_registered_reply(&stdout, &stderr, ok)
}

#[cfg(target_os = "linux")]
fn dbus_call(
    dest: &str,
    path: &str,
    method: &str,
    args: &[&str],
) -> Option<(bool, String, String)> {
    let mut cmd = std::process::Command::new("gdbus");
    cmd.args([
        "call",
        "--session",
        "--timeout",
        "2",
        "--dest",
        dest,
        "--object-path",
        path,
        "--method",
        method,
    ])
    .args(args);
    if let Ok(out) = cmd.output() {
        return Some((
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ));
    }

    // Резерв через `busctl`, если в системе нет `gdbus`.
    let (iface, member) = method.rsplit_once('.')?;
    let mut busctl = std::process::Command::new("busctl");
    busctl.args(["--user", "--timeout=2", "call", dest, path, iface, member]);
    if !args.is_empty() {
        busctl.arg("s".repeat(args.len())).args(args);
    }
    let out = busctl.output().ok()?;
    Some((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

#[cfg(target_os = "linux")]
fn parse_dbus_bool_reply(stdout: &str) -> Option<bool> {
    let lower = stdout.trim().to_ascii_lowercase();
    if lower.contains("true") {
        Some(true)
    } else if lower.contains("false") {
        Some(false)
    } else {
        None
    }
}

/// Разбор ответа `IsStatusNotifierHostRegistered`:
/// - явный `true` -> трей готов;
/// - явный `false` -> наблюдатель есть, но хост трея ещё не зарегистрировался;
/// - отсутствие свойства (`UnknownProperty`/`UnknownMethod`/`InvalidArgs`) -> считаем
///   минимальный watcher готовым;
/// - сетевая/сервисная ошибка (`ServiceUnknown`/`NameHasNoOwner`/таймаут) -> не готов.
#[cfg(target_os = "linux")]
fn classify_host_registered_reply(stdout: &str, stderr: &str, ok: bool) -> bool {
    if ok {
        return parse_dbus_bool_reply(stdout).unwrap_or(true);
    }
    let err = stderr.to_ascii_lowercase();
    err.contains("unknownproperty")
        || err.contains("unknownmethod")
        || err.contains("nosuchproperty")
        || err.contains("invalidargs")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimize_action_respects_tiling_and_tray_availability() {
        assert_eq!(
            decide_minimize_action(true, false, false),
            MinimizeAction::Minimize
        );
        assert_eq!(
            decide_minimize_action(true, true, true),
            MinimizeAction::Minimize
        );
        assert_eq!(
            decide_minimize_action(false, true, true),
            MinimizeAction::Hide
        );
        assert_eq!(
            decide_minimize_action(false, true, false),
            MinimizeAction::KeepVisible
        );
        assert_eq!(
            decide_minimize_action(false, false, true),
            MinimizeAction::KeepVisible
        );
        assert_eq!(
            decide_minimize_action(false, false, false),
            MinimizeAction::KeepVisible
        );
    }

    #[cfg(target_os = "linux")]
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

    #[cfg(target_os = "linux")]
    #[test]
    fn dbus_reply_parser_distinguishes_ready_late_and_minimal_watchers() {
        assert_eq!(parse_dbus_bool_reply("(true,)\n"), Some(true));
        assert_eq!(parse_dbus_bool_reply("(<true>,)\n"), Some(true));
        assert_eq!(parse_dbus_bool_reply("(<false>,)\n"), Some(false));
        assert_eq!(parse_dbus_bool_reply("b true\n"), Some(true));
        assert_eq!(parse_dbus_bool_reply("v b false\n"), Some(false));
        assert_eq!(parse_dbus_bool_reply(""), None);

        assert!(classify_host_registered_reply("(<true>,)", "", true));
        assert!(!classify_host_registered_reply("(<false>,)", "", true));
        assert!(classify_host_registered_reply(
            "",
            "Error: GDBus.Error:org.freedesktop.DBus.Error.UnknownProperty",
            false
        ));
        assert!(!classify_host_registered_reply(
            "",
            "Error: GDBus.Error:org.freedesktop.DBus.Error.ServiceUnknown",
            false
        ));
    }
}
