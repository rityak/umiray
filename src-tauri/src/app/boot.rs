//! Фаза `app`: запуск клиента (D-101).
//!
//! Порядок этих шагов несущий, а снаружи был невидим: восемь вызовов в одном замыкании,
//! у большинства — комментарий «почему именно здесь». Теперь это список, и причина стоит
//! при записи, а не при строке кода.
//!
//! Отменить фазу не может ни один шаг, и это её свойство, а не поблажка: клиент обязан
//! подняться. Не построился значок в трее — окно всё равно открыто; не убрался залипший
//! прокси — тем более не повод не запускаться. Раньше `tray` уносил с собой весь `setup`.
//!
//! `main.rs` от этого остаётся тем, чем должен быть: сборкой приложения и списком команд.

use std::time::Instant;

use tauri::{AppHandle, Manager};

use crate::app::connect::Connection;
use crate::app::data::DataDir;
use crate::app::lifecycle::Lifecycle;
use crate::app::migrate::Migration;
use crate::app::settings;
use crate::app::state::AppState;
use crate::app::tick::Clock;
use crate::app::tray::Tray;
use crate::paths;

pub struct Boot;

impl Boot {
    /// У debug отдельны mutex одиночного запуска, хранилище WebView и имя окна (D-150).
    pub fn context() -> tauri::Context<tauri::Wry> {
        let mut context = tauri::generate_context!();
        if cfg!(debug_assertions) {
            let config = context.config_mut();
            config.identifier = "com.umiray.client.dev".into();
            config.product_name = Some(paths::APP_NAME.into());
            // Повышенный процесс WebView2 эту переменную не слушает (защита от правки
            // пользователем), а флаги из кода — слушает: так проверки по CDP достают и окно
            // от администратора (GOTCHAS). Умолчания wry при своих флагах пропадают — вернуть.
            let flags = std::env::var("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS")
                .ok()
                .map(|own| {
                    format!("--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection {own}")
                });
            for window in &mut config.app.windows {
                window.title = paths::APP_NAME.into();
                window.additional_browser_args = flags.clone();
            }
            if let Some(updater) = config.plugins.0.get_mut("updater") {
                updater["pubkey"] = "".into();
            }
        }
        context
    }

    /// Пройти запуск. Отказ никого не отменяет — только уезжает в лог.
    pub fn run(app: &AppHandle) -> crate::error::Result<()> {
        // После single-instance и до чтения настроек. Ошибка копирования отменяет запуск:
        // пустой клиент поверх недокопированной подписки выглядел бы потерей данных.
        DataDir::migrate()?;
        if let Err(why) = crate::core::qd::Qd::repair_legacy_binary_path() {
            eprintln!("перенос старого бинаря qd не удался: {why}");
        }
        if let Err(why) = Migration::run() {
            eprintln!("миграция не удалась: {why}");
        }
        app.manage(AppState::new());
        // Первая строка журнала — номер версии. Без него разбор чужого лога начинается
        // с вопроса «а какая это сборка»; строка стоит ровно один `println!`.
        eprintln!(
            "{}: запуск · версия {}",
            paths::APP_NAME,
            env!("CARGO_PKG_VERSION")
        );
        // Вторая — что эта ОС умеет (D-174): «почему у меня нет кнопки» на Linux решается
        // этой строкой в «Логах», а не перепиской о дистрибутиве.
        let features = format!(
            "возможности системы: {:?}",
            crate::system::features::Features::supported()
        );
        eprintln!("{}: {features}", paths::APP_NAME);
        app.state::<AppState>().note("info", &features);
        if crate::system::webview::Webview::gpu_fallback_triggered() {
            let note = "самопроверка WebView: прошлый запуск не завершил отрисовку — GPU-ускорение отключено";
            eprintln!("{}: {note}", paths::APP_NAME);
            let state = app.state::<AppState>();
            state.note("warning", note);
            let mode = crate::system::webview::GpuMode::Off;
            if state.settings.update(|s| s.gpu_mode = mode).is_ok() {
                crate::system::webview::Webview::write_gpu_mode(mode);
            }
        }
        for step in STEPS {
            let began = Instant::now();
            let outcome = (step.run)(app);
            let (level, text) =
                Lifecycle::line("app", step.id, step.label, began.elapsed(), &outcome);
            eprintln!("{text}");
            if outcome.is_err() {
                app.state::<AppState>().note(level, &text);
            }
        }
        Ok(())
    }
}

/// Неудача шага — строка для человека. Своего варианта `AppError` тут не заводим:
/// вариант существует под действие, которое предложит окно (D-028), а окну на запуске
/// предлагать нечего — оно про эти шаги не знает вовсе.
type Done = Result<(), String>;

struct Step {
    id: &'static str,
    label: &'static str,
    run: fn(&AppHandle) -> Done,
}

/// Список запуска. Новый шаг — одна запись здесь, и место в списке — это и есть решение
/// о том, когда он выполнится.
const STEPS: &[Step] = &[
    Step {
        id: "window",
        label: "окно",
        run: window,
    },
    Step {
        id: "replace",
        label: "приём просьбы уступить место",
        run: replace,
    },
    Step {
        id: "sweep",
        label: "уборка осиротевшего ядра",
        run: sweep,
    },
    Step {
        id: "sources",
        label: "восстановление источников",
        run: sources,
    },
    Step {
        id: "tick",
        label: "часы",
        run: clock,
    },
    Step {
        id: "watch",
        label: "надзор за ядром",
        run: watch,
    },
    Step {
        id: "wake",
        label: "наблюдатель за сетью",
        run: netwatch,
    },
    Step {
        id: "session",
        label: "выход по просьбе системы",
        run: session,
    },
    Step {
        id: "tray",
        label: "значок в трее",
        run: icon,
    },
    Step {
        id: "autostart",
        label: "флаг записи автозапуска",
        run: autostart_flag,
    },
    Step {
        id: "system-proxy",
        label: "возврат системного прокси",
        run: proxy,
    },
    Step {
        id: "kill-switch",
        label: "подготовка Kill Switch",
        run: reconcile_startup,
    },
    Step {
        id: "autoconnect",
        label: "автоподключение",
        run: autoconnect,
    },
];

/// Решение о начальной видимости окна до асинхронной проверки трея (T-213).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InitialWindow {
    Show,
    HiddenAwaitTray,
}

fn decide_initial_window(launch: settings::Launch, by_system: bool) -> InitialWindow {
    match launch {
        settings::Launch::Window => InitialWindow::Show,
        settings::Launch::Tray => InitialWindow::HiddenAwaitTray,
        // Ярлык — окном, вход в систему — в трей (D-129, T-213).
        settings::Launch::Smart => {
            if by_system {
                InitialWindow::HiddenAwaitTray
            } else {
                InitialWindow::Show
            }
        }
    }
}

/// Окно показываем сами и первым делом: в конфиге оно объявлено скрытым, чтобы «тихий
/// запуск» не мигал им по дороге в трей (D-088). При тихом запуске не блокируемся на
/// синхронной проверке трея: значок создаётся дальше, а готовность трея проверяется
/// асинхронно по D-Bus (T-213).
fn window(app: &AppHandle) -> Done {
    let state = app.state::<AppState>();
    let current = state.settings.get();
    let by_system = crate::system::autostart::Autostart::by_system();
    let decision = decide_initial_window(current.launch, by_system);
    let shown = decision == InitialWindow::Show;
    let reason = if by_system { "autostart" } else { "manual" };
    let compositor = crate::system::taskbar::Taskbar::compositor();
    let decision_str = if shown { "show" } else { "hidden-await-tray" };
    let summary = format!(
        "boot · start · причина={reason} композитор={compositor} режим={:?} окно={decision_str} ядро={:?} автоподключение={} killswitch={}",
        current.launch,
        current.engine,
        current.auto_connect,
        current.kill_switch,
    );
    eprintln!("{summary}");
    state.note("info", &summary);

    let Some(window) = app.get_webview_window("main") else {
        return Err("окна main нет в конфиге приложения".into());
    };
    // Запуск в трей — страница тоже невидима: иначе она опрашивала бы бэкенд до первого
    // показа окна (`system::webview`).
    crate::system::webview::Webview::set_visible(&window, shown);
    if !shown {
        Tray::mark_silent_launch();
        return Ok(());
    }
    crate::system::webview::Webview::arm_gpu_probe(current.gpu_mode);
    window.show().map_err(|why| why.to_string())?;
    crate::system::placement::on_show(current.window_floating);
    Ok(())
}

/// Прибираемся после падения, и ядро — первым: осиротевшее держит порт, а в TUN ещё
/// и весь трафик машины (D-059). Место обязано быть именно здесь: вторую копию приложения
/// плагин одиночного запуска гасит раньше `setup`, иначе она убила бы ядро первой.
/// Повышенный клиент обязан слышать новую версию, запущенную без прав (B-030).
fn replace(app: &AppHandle) -> Done {
    if crate::system::instance::Instance::hear_lower(&app.config().identifier) {
        Ok(())
    } else {
        Err(
            "окно одиночного запуска не нашлось — новая версия не сможет попросить уступить место"
                .into(),
        )
    }
}

fn sweep(app: &AppHandle) -> Done {
    let state = app.state::<AppState>();
    for id in crate::core::EngineId::ALL {
        for binary in state.engine(id).binaries() {
            crate::core::process::CoreProcess::sweep(&binary);
        }
    }
    Ok(())
}

fn clock(app: &AppHandle) -> Done {
    Clock::spawn(app.clone());
    Ok(())
}

/// Ядро, умершее не по нашей команде, поднимается заново (D-057).
fn watch(app: &AppHandle) -> Done {
    Connection::watch(app.clone());
    Ok(())
}

/// Сеть сменилась под ногами — узлы перепроверяются сами (D-112). Рядом с надзором
/// за ядром: оба про то, что случилось без нашего ведома.
fn netwatch(app: &AppHandle) -> Done {
    crate::app::wake::Wake::watch(app.clone());
    Ok(())
}

/// Выключение машины и `kill` — тот же выход, что из трея: ядро гасится, прокси
/// и запрет снимаются (`RunEvent::Exit` в `main`).
fn session(app: &AppHandle) -> Done {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        crate::system::session::Session::ended().await;
        app.exit(0);
    });
    Ok(())
}

/// Что делает пункт питания, трей не знает: действие приходит отсюда, из места сборки
/// приложения. Если при тихом запуске значок не построился — показываем окно сразу;
/// если построился — запускаем асинхронное ожидание готовности хоста трея (T-213).
fn icon(app: &AppHandle) -> Done {
    match Tray::build(app, Connection::toggle, Connection::disable_kill_switch) {
        Ok(()) => {
            if Tray::has_pending_silent_wait() {
                Tray::start_readiness_watch(app.clone());
            }
            Ok(())
        }
        Err(why) => {
            if Tray::cancel_pending_show() {
                let note =
                    format!("boot · tray · ошибка создания значка ({why}) — показываем окно сразу");
                eprintln!("{note}");
                app.state::<AppState>().note("warning", &note);
                Tray::show(app);
            }
            Err(why.to_string())
        }
    }
}

/// Запись в `Run` из прошлой сборки получает флаг, по которому `smart` узнаёт вход
/// в систему (D-129). Без этого у включивших автозапуск раньше окно всплывало бы при входе.
fn autostart_flag(_app: &AppHandle) -> Done {
    crate::system::autostart::Autostart::refresh().map_err(|why| why.to_string())
}

/// После показа окна по порядку выполняем: сверку Kill Switch, подготовку служебной сети,
/// захват нативного QD на время работы umiray и (если включено) автоподключение с повторами.
/// Постановка фоновой задачи и фактическое подтверждение подключения разделены в журнале (T-212, T-218).
fn autoconnect(app: &AppHandle) -> Done {
    let engine = app.state::<AppState>().settings.get().engine;
    let scheduled = format!("boot · autoconnect · фоновая задача поставлена (ядро={engine:?})");
    eprintln!("{scheduled}");
    app.state::<AppState>().note("info", &scheduled);

    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        if let Err(why) = state.kill_switch.reconcile_on_boot(&app, &state).await {
            let line = format!("boot · kill-switch · сверка не удалась: {why}");
            eprintln!("{line}");
            state.note("error", &line);
        } else {
            let ks = state.kill_switch.status(&state);
            let route = crate::system::service_net::ServiceNetwork::route();
            let line = format!(
                "boot · kill-switch · состояние={:?} verified={} сервис={}",
                ks.state,
                ks.verified,
                route.as_str()
            );
            eprintln!("{line}");
            state.note("info", &line);
        }
        if let Err(why) = state.native_qd.acquire_on_boot(&state).await {
            let line = format!("boot · native-qd · захват не удался: {why}");
            eprintln!("{line}");
            state.note("warning", &line);
        }
        state.connection.shown(&app, &state);
        if !state.settings.get().auto_connect {
            return;
        }
        if let Some(delay) = crate::system::elevation::Elevation::autoconnect_delay() {
            tokio::time::sleep(delay).await;
        }
        if state.connection.is_shutting_down() {
            return;
        }
        state.connection.run_autoconnect(&app, &state).await;
    });
    Ok(())
}

/// Снимок прежней настройки остаётся в файле только в одном случае: мы включили прокси
/// и не успели его вернуть. Это и есть лекарство от «прокси залип», которого боялся D-008;
/// снимка нет — шаг ничего не делает.
fn proxy(app: &AppHandle) -> Done {
    let state = app.state::<AppState>();
    state.proxy.release(&state).map_err(|why| why.to_string())
}

/// Записывает `KILLSWITCH.txt` и снимает только оставшийся снимок при выключенном тумблере.
/// Включённый постоянный Kill Switch при запуске **не** снимается (D-207).
fn reconcile_startup(app: &AppHandle) -> Done {
    let _ = crate::app::killswitch::KillSwitch::write_guide();
    let state = app.state::<AppState>();
    let released = if !state.settings.get().kill_switch {
        state.kill_switch.release_stale(&state)
    } else {
        Ok(())
    };
    crate::app::leftovers::Leftovers::mark(&state);
    released.map_err(|why| why.to_string())
}

fn sources(_app: &AppHandle) -> Done {
    crate::nodes::sources::SourceStore::repair_all().map_err(|why| why.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Тот же разбор регистрации, что у фазы `core`: повторный `id` — единственное,
    /// что не ловится типами.
    #[test]
    fn every_step_has_its_own_id() {
        let mut seen = Vec::new();
        for step in STEPS {
            assert!(!seen.contains(&step.id), "два шага с id {}", step.id);
            seen.push(step.id);
        }
    }

    /// Окно — первое: шаг, упавший раньше него, оставил бы пользователя без окна, а именно
    /// этого фаза и не должна допускать.
    #[test]
    fn the_window_comes_first() {
        assert_eq!(STEPS.first().map(|step| step.id), Some("window"));
    }

    #[test]
    fn stale_os_state_is_cleaned_before_autoconnect() {
        let ids = STEPS.iter().map(|step| step.id).collect::<Vec<_>>();
        let at = |id| ids.iter().position(|seen| *seen == id).unwrap();
        assert!(at("sources") < at("autoconnect"));
        assert!(at("system-proxy") < at("autoconnect"));
        assert!(at("kill-switch") < at("autoconnect"));
    }
    #[test]
    fn initial_window_matrix_matches_t213_spec() {
        assert_eq!(
            decide_initial_window(settings::Launch::Smart, true),
            InitialWindow::HiddenAwaitTray
        );
        assert_eq!(
            decide_initial_window(settings::Launch::Smart, false),
            InitialWindow::Show
        );
        assert_eq!(
            decide_initial_window(settings::Launch::Tray, true),
            InitialWindow::HiddenAwaitTray
        );
        assert_eq!(
            decide_initial_window(settings::Launch::Tray, false),
            InitialWindow::HiddenAwaitTray
        );
        assert_eq!(
            decide_initial_window(settings::Launch::Window, true),
            InitialWindow::Show
        );
        assert_eq!(
            decide_initial_window(settings::Launch::Window, false),
            InitialWindow::Show
        );
    }

    #[test]
    fn debug_has_its_own_instance_and_cannot_install_stable_updates() {
        let context = Boot::context();
        let config = context.config();
        if cfg!(debug_assertions) {
            assert_eq!(config.identifier, "com.umiray.client.dev");
            assert_eq!(config.app.windows[0].title, "umiray-dev");
            assert_eq!(config.plugins.0["updater"]["pubkey"], "");
            assert_eq!(paths::CORE_NAME.trim_end_matches(".exe"), "mihomo-dev");
        } else {
            assert_eq!(config.identifier, "com.umiray.client");
            assert_ne!(config.plugins.0["updater"]["pubkey"], "");
            assert_eq!(paths::CORE_NAME.trim_end_matches(".exe"), "mihomo");
        }
        #[cfg(windows)]
        assert_eq!(crate::system::task::NAME, paths::APP_NAME);
    }
}
