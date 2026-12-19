//! Значок в трее (D-046).
//!
//! Существует ради одного: закрытие окна больше не выключает VPN. Раньше крестик означал
//! `RunEvent::Exit`, а тот гасит ядро — то есть закрыть окно клиента значило отключиться.
//! Теперь крестик прячет окно, а выход — отдельный пункт меню. Питание тоже здесь
//! и одним пунктом на оба направления (D-091): у спрятанного клиента это то же основное
//! действие, что и кнопка в шапке.

use std::sync::Mutex;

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
        *SHOWN.lock().unwrap() = Some((Look::Off, ProtectionState::Disabled, light));
        Ok(())
    }

    /// Показать окно и поднять его наверх. Спрятанное окно ещё и свёрнутым может быть —
    /// одного `show` тогда мало.
    pub fn show<R: Runtime>(app: &AppHandle<R>) {
        Tray::show_with_token(app, None);
    }

    pub fn show_with_token<R: Runtime>(app: &AppHandle<R>, token: Option<&str>) {
        if let Some(window) = app.get_webview_window("main") {
            let hidden = !window.is_visible().unwrap_or(true);
            crate::system::webview::Webview::present(&window, token);
            if hidden
                && app
                    .try_state::<crate::app::state::AppState>()
                    .is_some_and(|s| s.settings.get().window_floating)
            {
                crate::system::niri::on_show();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_tray_variant_decodes() {
        for look in [Look::Off, Look::Local, Look::System, Look::Tun] {
            for light in [false, true] {
                let icon = Image::from_bytes(look.png(light)).unwrap();
                assert_eq!((icon.width(), icon.height()), (32, 32));
            }
        }
    }
}
