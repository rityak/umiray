//! Вебвью окна: видно ли страницу (WebView2), подготовка WebKitGTK и геометрия окна.
//!
//! Окно прячется в трей (D-046) через `hide`, а страница этого не замечает:
//! `document.hidden` остаётся `false`, и она часами крутит опрос бэкенда, таймеры
//! и отрисовку для окна, которого нет на экране (замерено через CDP). WebView2 на такой
//! случай даёт `IsVisible`: с `false` браузер сам притормаживает таймеры и отрисовку,
//! а страница получает `visibilitychange` и останавливает опрос (`usePoll`).
//!
//! На Linux WebKitGTK (DMA-BUF) может падать с Error 71 на старых драйверах NVIDIA или
//! отдельных Wayland-композиторах. Модуль поддерживает режим ускорения (`auto`/`on`/`off`)
//! и самопроверку на запуске: перед показом окна кладётся `gpu.probe`, а после первой
//! отрисовки React снимает его. Если прошлый запуск умер до первого кадра, следующий
//! автоматически включает программный рендеринг (`WEBKIT_DISABLE_DMABUF_RENDERER=1`).

use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use tauri::{Runtime, WebviewWindow};

use crate::paths::Paths;

/// Политика аппаратного ускорения WebKitGTK и WebView2.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GpuMode {
    /// Автоматически с самопроверкой на старте и обходом для NVIDIA < 555.
    #[default]
    Auto,
    /// Оставить аппаратное ускорение включённым без самопроверки.
    On,
    /// Использовать программную отрисовку.
    Off,
}

impl GpuMode {
    pub fn as_str(self) -> &'static str {
        match self {
            GpuMode::Auto => "auto",
            GpuMode::On => "on",
            GpuMode::Off => "off",
        }
    }

    #[cfg(any(target_os = "linux", windows, test))]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "on" => GpuMode::On,
            "off" => GpuMode::Off,
            _ => GpuMode::Auto,
        }
    }
}

/// Информация об окружении рабочего стола для адаптивных настроек (Wayland/тайлинг/GPU).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Environment {
    pub os: &'static str,
    pub niri: bool,
    pub window_placement: bool,
    pub gpu_fallback: bool,
}

static GPU_FALLBACK_TRIGGERED: AtomicBool = AtomicBool::new(false);

pub struct Webview;

impl Webview {
    /// До первого окна и до старта Tauri/GTK. Читает сохранённый режим GPU и проверяет,
    /// не остался ли `gpu.probe` от упавшего прошлого запуска.
    pub fn prepare(_context: &mut tauri::Context<tauri::Wry>) {
        #[cfg(any(target_os = "linux", windows))]
        {
            let mode = Self::read_gpu_mode();
            let fallback = mode == GpuMode::Auto && Paths::gpu_probe().exists();
            GPU_FALLBACK_TRIGGERED.store(fallback, Ordering::Relaxed);
            if mode == GpuMode::Off || fallback {
                #[cfg(windows)]
                for window in &mut _context.config_mut().app.windows {
                    window.additional_browser_args =
                        Some(software_args(window.additional_browser_args.as_deref()));
                }
                #[cfg(target_os = "linux")]
                Self::software_rendering();
            }
            #[cfg(target_os = "linux")]
            if mode == GpuMode::Auto
                && std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none()
                && std::fs::read_to_string("/proc/driver/nvidia/version")
                    .is_ok_and(|text| nvidia_needs_dmabuf_workaround(&text))
            {
                std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn software_rendering() {
        std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
        std::env::set_var("WEBKIT_DISABLE_COMPOSITING_MODE", "1");
    }

    #[cfg(any(target_os = "linux", windows))]
    fn read_gpu_mode() -> GpuMode {
        std::fs::read_to_string(Paths::gpu_mode())
            .map(|text| GpuMode::parse(&text))
            .unwrap_or_default()
    }

    pub fn write_gpu_mode(mode: GpuMode) {
        let _ = Paths::ensure_root();
        let _ = std::fs::write(Paths::gpu_mode(), mode.as_str());
        if mode != GpuMode::Auto {
            let _ = std::fs::remove_file(Paths::gpu_probe());
        }
    }

    /// Ставим маркер только для видимого окна в автоматическом режиме.
    pub fn arm_gpu_probe(mode: GpuMode) {
        if cfg!(any(windows, target_os = "linux"))
            && mode == GpuMode::Auto
            && (!cfg!(target_os = "linux")
                || std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none())
        {
            let _ = Paths::ensure_root();
            let _ = std::fs::write(Paths::gpu_probe(), "1");
        }
    }

    /// Интерфейс успешно отрисовал первый кадр (или приложение штатно завершается):
    /// снимаем маркер самопроверки.
    pub fn mark_ready() {
        let _ = std::fs::remove_file(Paths::gpu_probe());
    }

    /// Сработала ли самопроверка GPU на текущем запуске.
    pub fn gpu_fallback_triggered() -> bool {
        GPU_FALLBACK_TRIGGERED.load(Ordering::Relaxed)
    }

    /// Окружение ОС / Wayland / композитор для адаптивных настроек в UI.
    pub fn environment() -> Environment {
        let os = if cfg!(windows) {
            "windows"
        } else if cfg!(target_os = "macos") {
            "macos"
        } else {
            "linux"
        };

        Environment {
            os,
            niri: crate::system::placement::is_niri(),
            window_placement: crate::system::placement::available(),
            gpu_fallback: Self::gpu_fallback_triggered(),
        }
    }

    /// Показать или спрятать страницу вместе с окном. Неудача не страшна — страница просто
    /// продолжит работать как видимая, то есть как до этого модуля.
    pub fn set_visible<R: Runtime>(window: &WebviewWindow<R>, visible: bool) {
        #[cfg(windows)]
        let _ = window.with_webview(move |webview| {
            // SAFETY: вызов COM-метода контроллера на потоке окна, куда `with_webview`
            // и доставляет замыкание.
            let _ = unsafe { webview.controller().SetIsVisible(visible) };
        });
        #[cfg(not(windows))]
        let _ = (window, visible);
    }

    /// Показать окно, развернуть и сфокусировать (на Wayland с учётом токена активации).
    pub fn present<R: Runtime>(window: &WebviewWindow<R>, activation_token: Option<&str>) {
        #[cfg(target_os = "linux")]
        if let Some(token) = activation_token.filter(|t| !t.is_empty()) {
            // Вызывается на главном потоке Tauri/GTK до `show`/`set_focus`.
            std::env::set_var("DESKTOP_STARTUP_ID", token);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = activation_token;

        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        Webview::set_visible(window, true);
    }
}

// Свои аргументы заменяют стандартные флаги Wry. Сохраняем их и отладочный порт.
#[cfg(any(windows, test))]
fn software_args(existing: Option<&str>) -> String {
    let base = existing.unwrap_or("--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection");
    format!("{base} --disable-gpu")
}

#[cfg(any(target_os = "linux", test))]
fn nvidia_driver_major(version_text: &str) -> Option<u32> {
    let line = version_text
        .lines()
        .find(|line| line.starts_with("NVRM version:"))
        .unwrap_or(version_text);
    line.split_whitespace().find_map(|token| {
        let mut parts = token.split('.');
        let major_str = parts.next()?;
        let minor_str = parts.next()?;
        if !minor_str.chars().all(|c| c.is_ascii_digit()) || minor_str.is_empty() {
            return None;
        }
        major_str.parse::<u32>().ok()
    })
}

#[cfg(any(target_os = "linux", test))]
fn nvidia_needs_dmabuf_workaround(version_text: &str) -> bool {
    nvidia_driver_major(version_text).is_some_and(|major| major < 555)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disables_dmabuf_only_on_pre_555_nvidia_drivers() {
        let old_535 = "NVRM version: NVIDIA UNIX x86_64 Kernel Module  535.183.01  Sun May 12 20:54:51 UTC 2024\n";
        let old_550 = "NVRM version: NVIDIA UNIX x86_64 Kernel Module  550.120  Thu Sep 12 10:00:00 UTC 2024\n";
        let sync_555 = "NVRM version: NVIDIA UNIX Open Kernel Module for x86_64  555.58.02  Release Build  Thu Jun 27 2024\n";
        let modern_620 = "NVRM version: NVIDIA UNIX Open Kernel Module for x86_64  620.85.02  Release Build  (notroot@)  Thu Dec  3 11:15:59 UTC 2026\n";

        assert_eq!(nvidia_driver_major(old_535), Some(535));
        assert_eq!(nvidia_driver_major(old_550), Some(550));
        assert_eq!(nvidia_driver_major(sync_555), Some(555));
        assert_eq!(nvidia_driver_major(modern_620), Some(620));

        assert!(nvidia_needs_dmabuf_workaround(old_535));
        assert!(nvidia_needs_dmabuf_workaround(old_550));
        assert!(!nvidia_needs_dmabuf_workaround(sync_555));
        assert!(!nvidia_needs_dmabuf_workaround(modern_620));
        assert!(!nvidia_needs_dmabuf_workaround(""));
    }

    #[test]
    fn software_webview2_preserves_existing_flags() {
        assert!(software_args(None).starts_with("--disable-features="));
        assert_eq!(
            software_args(Some("--remote-debugging-port=9222")),
            "--remote-debugging-port=9222 --disable-gpu"
        );
    }

    #[test]
    fn gpu_mode_round_trips_and_defaults_to_auto() {
        assert_eq!(GpuMode::parse("on"), GpuMode::On);
        assert_eq!(GpuMode::parse("OFF\n"), GpuMode::Off);
        assert_eq!(GpuMode::parse("auto"), GpuMode::Auto);
        assert_eq!(GpuMode::parse("garbage"), GpuMode::Auto);
    }
}
