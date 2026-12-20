//! Значок в трее (D-046).
//!
//! Существует ради одного: закрытие окна больше не выключает VPN. Раньше крестик означал
//! `RunEvent::Exit`, а тот гасит ядро — то есть закрыть окно клиента значило отключиться.
//! Теперь крестик прячет окно, а выход — отдельный пункт меню. Питание тоже здесь
//! и одним пунктом на оба направления (D-091): у спрятанного клиента это то же основное
//! действие, что и кнопка в шапке.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tauri::image::Image;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Runtime};

use crate::system::killswitch::ProtectionState;

const TRAY_ID: &str = "main";
const POWER: &str = "power";
const DISABLE_KS: &str = "disable_ks";
const SHOW: &str = "show";
const QUIT: &str = "quit";

/// Сколько ждём готовности трея при тихом запуске до принудительного показа окна (T-213).
const TRAY_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const TRAY_POLL_INTERVAL: Duration = Duration::from_millis(200);

static TRAY_BUILT: AtomicBool = AtomicBool::new(false);
static PENDING_SILENT_WAIT: AtomicBool = AtomicBool::new(false);

/// Итог асинхронного ожидания готовности трея при тихом запуске (T-213).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayWaitOutcome {
    Ready,
    Cancelled,
    TimedOut,
}

/// Что показывает значок. Не «работает ли ядро», а режим целиком: пока окно спрятано,
/// значок — единственный источник этой информации (D-051).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Look {
    Off,
    Local,
    Tun,
    /// Local proxy, прописанный в систему: для пользователя это отдельное состояние —
    /// от него зависит, идёт трафик браузера через нас или нет.
    System,
    /// Перехват по приложениям (qd): ни прокси, ни адаптера на всю машину.
    Divert,
}

impl Look {
    /// Цветом одним состояние не показываем: подсказка называет режим словами (STYLEGUIDE).
    ///
    /// Имена те же, что в шапке (D-066): значок и переключатель говорят об одном, и звать
    /// один и тот же режим в двух местах по-разному нельзя.
    fn tooltip(self, protection: ProtectionState) -> String {
        let state = match self {
            Look::Off => "отключено",
            Look::Local => "Proxy",
            Look::Tun => "TUN",
            Look::System => "System: системный прокси включён",
            Look::Divert => "по приложениям",
        };
        let suffix = match protection {
            ProtectionState::Blocked | ProtectionState::Applying => {
                " · Kill Switch блокирует интернет"
            }
            ProtectionState::Connecting
            | ProtectionState::Switching
            | ProtectionState::Recovering => " · интернет заблокирован",
            ProtectionState::Protected => " · Kill Switch активен",
            ProtectionState::Degraded => " · защита Kill Switch не подтверждена",
            ProtectionState::Disabled | ProtectionState::Unsupported => "",
        };
        format!("{} — {state}{suffix}", crate::paths::APP_NAME)
    }

    /// Значки различаются только цветом луча — форма одна, иначе в трее они читались бы
    /// как разные приложения.
    fn png(self, light: bool) -> &'static [u8] {
        match (self, light) {
            (Look::Off, false) => include_bytes!("../../icons/tray/dark/off.png"),
            (Look::Local, false) => include_bytes!("../../icons/tray/dark/local.png"),
            (Look::Tun, false) => include_bytes!("../../icons/tray/dark/tun.png"),
            (Look::System, false) => include_bytes!("../../icons/tray/dark/system.png"),
            (Look::Off, true) => include_bytes!("../../icons/tray/light/off.png"),
            (Look::Local, true) => include_bytes!("../../icons/tray/light/local.png"),
            (Look::Tun, true) => include_bytes!("../../icons/tray/light/tun.png"),
            (Look::System, true) => include_bytes!("../../icons/tray/light/system.png"),
            (Look::Divert, false) => include_bytes!("../../icons/tray/dark/tun.png"),
            (Look::Divert, true) => include_bytes!("../../icons/tray/light/tun.png"),
        }
    }
}

/// Последнее показанное состояние. Статус опрашивается раз в 1.5 с, и перерисовывать
/// значок на каждый такт незачем — меняем, только когда действительно изменилось.
static SHOWN: Mutex<Option<(Look, ProtectionState, bool)>> = Mutex::new(None);

fn light_taskbar() -> bool {
    crate::system::taskbar::Taskbar::is_light()
}

/// Меню трея. Пересобирается целиком при смене состояния, а не правится по частям:
/// пункт питания один на оба направления (D-060, как и кнопка в шапке), и его подпись —
/// это состояние. Пересборка трёх пунктов раз в несколько минут дешевле, чем хранить
/// ссылку на пункт в ещё одном глобальном месте.
fn menu<R: Runtime>(
    app: &AppHandle<R>,
    running: bool,
    protection: ProtectionState,
) -> tauri::Result<Menu<R>> {
    let power = MenuItem::with_id(
        app,
        POWER,
        if running {
            "Отключить"
        } else {
            "Подключить"
        },
        true,
        None::<&str>,
    )?;
    let show = MenuItem::with_id(app, SHOW, "Показать окно", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, QUIT, "Выход", true, None::<&str>)?;
    if !matches!(
        protection,
        ProtectionState::Disabled | ProtectionState::Unsupported
    ) {
        let disable_ks =
            MenuItem::with_id(app, DISABLE_KS, "Выключить Kill Switch", true, None::<&str>)?;
        Menu::with_items(app, &[&power, &disable_ks, &show, &quit])
    } else {
        Menu::with_items(app, &[&power, &show, &quit])
    }
}

pub struct Tray;

impl Tray {
    /// Что делает пункт питания, приходит снаружи: значок — это индикатор, которым правит
    /// `connect`, и знать про `connect` в ответ он не должен (иначе модули ссылаются друг
    /// на друга по кругу). Указатель на функцию, а не абстракция: реализация
    /// ровно одна, и живёт она там, где собирается приложение.
    pub fn build<R: Runtime>(
        app: &AppHandle<R>,
        power: fn(&AppHandle<R>),
        disable_kill_switch: fn(&AppHandle<R>),
    ) -> tauri::Result<()> {
        let mut tray = TrayIconBuilder::with_id(TRAY_ID)
            .tooltip(Look::Off.tooltip(ProtectionState::Disabled))
            .menu(&menu(app, false, ProtectionState::Disabled)?)
            // Левая кнопка показывает окно, меню — по правой. Иначе основное действие
            // («покажи окно») требовало бы двух нажатий вместо одного.
            .show_menu_on_left_click(false)
            .on_menu_event(move |app, event| match event.id().as_ref() {
                // Питание доступно, не открывая окна: закрытый крестиком клиент живёт
                // в трее (D-046), и включать VPN из него — то же основное действие.
                POWER => power(app),
                DISABLE_KS => disable_kill_switch(app),
                SHOW => Tray::show(app),
                QUIT => {
                    if app
                        .try_state::<crate::app::state::AppState>()
                        .is_some_and(|s| s.kill_switch.blocks_after_exit(&s))
                    {
                        Tray::show(app);
                        let _ = app.emit("umiray://confirm-quit", ());
                    } else {
                        app.exit(0);
                    }
                }
                _ => {}
            })
            .on_tray_icon_event(|tray, event| {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
                {
                    Tray::show(tray.app_handle());
                }
            });

        // Свой значок, а не иконка окна: он меняется по режиму, и форма у всех четырёх
        // одна — различается только цвет луча (D-051).
        let light = light_taskbar();
        tray = crate::system::taskbar::Taskbar::build_tray_icon(
            tray,
            Image::from_bytes(Look::Off.png(light))?,
            true,
        );

        tray.build(app)?;
        TRAY_BUILT.store(true, Ordering::SeqCst);
        *SHOWN.lock().unwrap() = Some((Look::Off, ProtectionState::Disabled, light));
        Ok(())
    }

    /// Создан ли значок в трее.
    pub fn is_built() -> bool {
        TRAY_BUILT.load(Ordering::SeqCst)
    }

    /// Зафиксировать, что запуск тихий и окно остаётся скрытым в ожидании готовности трея.
    pub fn mark_silent_launch() {
        PENDING_SILENT_WAIT.store(true, Ordering::SeqCst);
    }

    /// Отменить отложенное решение о показе окна (например, при ручном показе или сбое трея).
    /// Возвращает `true`, если отложенное ожидание действительно было активно.
    pub fn cancel_pending_show() -> bool {
        PENDING_SILENT_WAIT.swap(false, Ordering::SeqCst)
    }

    /// Идёт ли сейчас отложенное ожидание готовности трея.
    pub fn has_pending_silent_wait() -> bool {
        PENDING_SILENT_WAIT.load(Ordering::SeqCst)
    }

    /// Асинхронно проверить готовность трея без блокировки запуска сети (T-213).
    /// При отсутствии трея через 15 секунд показывает окно; ручной показ отменяет ожидание.
    pub fn start_readiness_watch(app: AppHandle) {
        if !Self::has_pending_silent_wait() {
            return;
        }
        tauri::async_runtime::spawn(async move {
            let began = Instant::now();
            let outcome = wait_for_tray_readiness(
                || async {
                    tauri::async_runtime::spawn_blocking(
                        crate::system::taskbar::Taskbar::has_tray_live,
                    )
                    .await
                    .unwrap_or(false)
                },
                || !Self::has_pending_silent_wait(),
                TRAY_WAIT_TIMEOUT,
                TRAY_POLL_INTERVAL,
            )
            .await;

            let ms = began.elapsed().as_millis();
            match outcome {
                TrayWaitOutcome::Ready => {
                    Self::cancel_pending_show();
                    let line = format!("boot · tray-ready · {ms} мс · ок (окно остаётся в трее)");
                    eprintln!("{line}");
                    if let Some(state) = app.try_state::<crate::app::state::AppState>() {
                        state.note("info", &line);
                    }
                }
                TrayWaitOutcome::Cancelled => {
                    let line = format!("boot · tray-ready · {ms} мс · отменён (окно уже показано)");
                    eprintln!("{line}");
                    if let Some(state) = app.try_state::<crate::app::state::AppState>() {
                        state.note("info", &line);
                    }
                }
                TrayWaitOutcome::TimedOut => {
                    if Self::cancel_pending_show() {
                        let line = format!(
                            "boot · tray-ready · {ms} мс · таймаут 15 с — трей не появился, показываем окно"
                        );
                        eprintln!("{line}");
                        if let Some(state) = app.try_state::<crate::app::state::AppState>() {
                            state.note("warning", &line);
                        }
                        Tray::show(&app);
                    }
                }
            }
        });
    }

    /// Показать окно и поднять его наверх. Спрятанное окно ещё и свёрнутым может быть —
    /// одного `show` тогда мало.
    pub fn show<R: Runtime>(app: &AppHandle<R>) {
        Tray::show_with_token(app, None);
    }

    pub fn show_with_token<R: Runtime>(app: &AppHandle<R>, token: Option<&str>) {
        Self::cancel_pending_show();
        if let Some(window) = app.get_webview_window("main") {
            let hidden = !window.is_visible().unwrap_or(true);
            if hidden {
                if let Some(state) = app.try_state::<crate::app::state::AppState>() {
                    crate::system::webview::Webview::arm_gpu_probe(state.settings.get().gpu_mode);
                }
            }
            crate::system::webview::Webview::present(&window, token);
            if hidden {
                let floating = app
                    .try_state::<crate::app::state::AppState>()
                    .is_some_and(|s| s.settings.get().window_floating);
                crate::system::placement::on_show(floating);
            }
        }
    }

    /// Привести значок к текущему состоянию.
    ///
    /// Ошибки глотаем: значок в трее — это индикация, и её пропажа не повод завалить
    /// запуск или остановку ядра.
    pub fn refresh<R: Runtime>(app: &AppHandle<R>, look: Look, protection: ProtectionState) {
        let handle = app.clone();
        let light = light_taskbar();
        let _ = app.run_on_main_thread(move || apply(&handle, look, protection, light));
    }
}

fn apply<R: Runtime>(app: &AppHandle<R>, look: Look, protection: ProtectionState, light: bool) {
    let mut shown = SHOWN.lock().unwrap();
    if *shown == Some((look, protection, light)) {
        return;
    }
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    if let Ok(icon) = Image::from_bytes(look.png(light)) {
        crate::system::taskbar::Taskbar::set_tray_icon(&tray, icon, look == Look::Off);
    }
    let _ = tray.set_tooltip(Some(look.tooltip(protection)));
    if let Ok(next) = menu(app, look != Look::Off, protection) {
        let _ = tray.set_menu(Some(next));
    }
    *shown = Some((look, protection, light));
}

/// Опрос готовности трея с немедленной первой проверкой, шагом `interval` и пределом `timeout`.
/// Использует `tokio::time::Instant` ради детерминированных тестов с виртуальным временем.
pub async fn wait_for_tray_readiness<F, Fut, C>(
    mut probe: F,
    mut is_cancelled: C,
    timeout: Duration,
    interval: Duration,
) -> TrayWaitOutcome
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
    C: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if is_cancelled() {
            return TrayWaitOutcome::Cancelled;
        }
        if probe().await {
            return if is_cancelled() {
                TrayWaitOutcome::Cancelled
            } else {
                TrayWaitOutcome::Ready
            };
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return if is_cancelled() {
                TrayWaitOutcome::Cancelled
            } else {
                TrayWaitOutcome::TimedOut
            };
        }
        let remaining = deadline.saturating_duration_since(now);
        tokio::time::sleep(interval.min(remaining)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn every_tray_variant_decodes() {
        for look in [Look::Off, Look::Local, Look::System, Look::Tun] {
            for light in [false, true] {
                let icon = Image::from_bytes(look.png(light)).unwrap();
                assert_eq!((icon.width(), icon.height()), (32, 32));
            }
        }
    }

    #[tokio::test]
    async fn tray_wait_handles_immediate_and_delayed_1s_5s_14s_readiness() {
        assert_eq!(TRAY_WAIT_TIMEOUT, Duration::from_secs(15));
        let budget = Duration::from_millis(150);
        let step = Duration::from_millis(5);
        // 0/10/50/140 мс пропорциональны 0/1/5/14 с при лимите 15 с.
        for delay_ms in [0u64, 10, 50, 140] {
            let start = tokio::time::Instant::now();
            let outcome = wait_for_tray_readiness(
                move || async move { start.elapsed() >= Duration::from_millis(delay_ms) },
                || false,
                budget,
                step,
            )
            .await;
            assert_eq!(
                outcome,
                TrayWaitOutcome::Ready,
                "трей, появившийся при задержке {delay_ms} мс, должен считаться готовым"
            );
        }
    }

    #[tokio::test]
    async fn tray_wait_times_out_when_tray_never_registers() {
        let budget = Duration::from_millis(45);
        let start = tokio::time::Instant::now();
        let outcome = wait_for_tray_readiness(
            || async { false },
            || false,
            budget,
            Duration::from_millis(5),
        )
        .await;
        assert_eq!(outcome, TrayWaitOutcome::TimedOut);
        assert!(start.elapsed() >= budget);
    }

    #[tokio::test]
    async fn manual_show_during_wait_cancels_delayed_reveal() {
        let budget = Duration::from_millis(150);
        let start = tokio::time::Instant::now();
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel_probe = Arc::clone(&cancelled);
        let outcome = wait_for_tray_readiness(
            move || {
                let c = Arc::clone(&cancel_probe);
                async move {
                    if start.elapsed() >= Duration::from_millis(20) {
                        c.store(true, Ordering::SeqCst);
                    }
                    false
                }
            },
            || cancelled.load(Ordering::SeqCst),
            budget,
            Duration::from_millis(5),
        )
        .await;
        assert_eq!(outcome, TrayWaitOutcome::Cancelled);
        assert!(start.elapsed() < budget);
    }
}
