//! Вебвью окна: видно ли страницу (WebView2) и как его готовить к запуску (WebKitGTK).
//!
//! Окно прячется в трей (D-046) через `hide`, а страница этого не замечает:
//! `document.hidden` остаётся `false`, и она часами крутит опрос бэкенда, таймеры
//! и отрисовку для окна, которого нет на экране (замерено через CDP). WebView2 на такой
//! случай даёт `IsVisible`: с `false` браузер сам притормаживает таймеры и отрисовку,
//! а страница получает `visibilitychange` и останавливает опрос (`usePoll`).

use tauri::{Runtime, WebviewWindow};

pub struct Webview;

impl Webview {
    /// До первого окна. На старых драйверах NVIDIA (< 555, до explicit sync) быстрый путь
    /// DMA-BUF в WebKitGTK рисует пустое окно или падает с Error 71 на Wayland; на 555+
    /// аппаратное ускорение работает и отключение резко замедляет интерфейс. Ставим обход
    /// только если драйвер < 555 и пользователь не задал переменную сам.
    pub fn prepare() {
        #[cfg(target_os = "linux")]
        if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none()
            && std::fs::read_to_string("/proc/driver/nvidia/version")
                .is_ok_and(|text| nvidia_needs_dmabuf_workaround(&text))
        {
            // Первым делом в `main`, пока других нитей нет: менять окружение безопасно.
            std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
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
}
