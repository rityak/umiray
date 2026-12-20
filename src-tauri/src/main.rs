#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod atomic;
mod collections;
mod commands;
mod config;
mod core;
mod db;
mod diag;
mod error;
mod http;
// Проверка слоёв (D-155): подсистема знает только нижние. В сборку не входит.
#[cfg(test)]
mod layers;
// Живые проверки: настоящий каталог, настоящее ядро, настоящая сеть. В сборку не входят.
// Пока только Windows: реестр, брандмауэр и планировщик в них — её.
mod lists;
#[cfg(all(test, windows))]
mod live;
mod nodes;
mod paths;
mod render;
mod slug;
mod stamp;
mod system;
mod yaml;

use tauri::Manager;

use app::state::AppState;
use app::tray;

fn main() {
    // Помощник Linux разбирает свои аргументы до любых действий основного клиента.
    #[cfg(target_os = "linux")]
    if system::launch::Launch::handoff() {
        return;
    }
    let mut context = app::boot::Boot::context();
    // Аварийное снятие kill switch из командной строки (без окна и без копирования бинаря):
    // работает даже если интерфейс/WebView сломались или включён автозапуск.
    if app::leftovers::Leftovers::asked_killswitch_off() {
        std::process::exit(app::leftovers::Leftovers::force_killswitch_off());
    }
    // Удаление зовёт клиента прибраться (B-044) — и только: ни переноса, ни задачи, ни окна.
    if std::env::args().any(|arg| arg == app::maintenance::UNINSTALL) {
        app::maintenance::Maintenance::uninstall(&context.config().identifier);
        return;
    }
    // Клиент работает только из каталога данных (D-171): сборка из другого места кладёт
    // себя туда и запускает копию — до того, как задача и плагин одиночного запуска
    // увидели бы не тот бинарь.
    if system::install::Installation::handoff(&context.config().identifier) {
        return;
    }
    // Клиент должен работать с правами, а работает без них — поднимаем себя задачей
    // планировщика и уходим (D-087). Самым первым делом: вторая копия появится через
    // мгновение, и успей эта объявиться плагином одиночного запуска, новая просто
    // показала бы ей окно и умерла — то есть повышения так и не случилось бы.
    #[cfg(not(target_os = "linux"))]
    if system::launch::Launch::handoff() {
        return;
    }
    // Вход в систему после смерти клиента вместе с сеансом: вернуть сеть и уйти (D-175).
    if app::leftovers::Leftovers::asked() {
        app::leftovers::Leftovers::restore();
        return;
    }
    system::webview::Webview::prepare(&mut context);
    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(app::updates::Updates::default())
        // Вторая копия не поднимается: она показывает окно уже работающей. Без этого
        // трей ломает обычный сценарий — «закрыл окно, запустил ярлык снова» (D-046).
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            // Новая версия просит уступить место (B-027): выход штатный, как из трея.
            if system::instance::Instance::asked_to_leave(&args) {
                app.exit(0);
                return;
            }
            // Повторный `--autostart` сохраняет текущую видимость окна (T-213).
            if args.iter().any(|arg| arg == system::autostart::AT_LOGON) {
                eprintln!("instance · повторный --autostart · видимость окна сохранена");
                return;
            }
            let token = args
                .iter()
                .find_map(|arg| arg.strip_prefix("--activation-token="));
            tray::Tray::show_with_token(app, token);
        }))
        .setup(|app| {
            // Порядок шагов запуска — список, а не порядок строк здесь (D-101).
            app::boot::Boot::run(app.handle())?;
            Ok(())
        })
        .on_window_event(|window, event| {
            // Крестик прячет окно, а не выключает VPN (D-046). Выход — из меню трея,
            // и он по-прежнему гасит ядро.
            match event {
                tauri::WindowEvent::CloseRequested { api, .. } => {
                    api.prevent_close();
                    // Крестик прячет окно, а не выключает VPN (D-046): даже в тайлинге
                    // клиент продолжает работать в фоне, а повторный запуск вернёт окно.
                    if system::taskbar::Taskbar::has_tray_live()
                        || !system::taskbar::Taskbar::can_minimize()
                    {
                        let _ = window.hide();
                    } else {
                        let _ = window.minimize();
                    }
                }
                // Свернули или развернули обратно — ниже решится, видно ли страницу.
                // Разворот из панели задач приходит не всегда размером, но всегда фокусом.
                tauri::WindowEvent::Resized(_) | tauri::WindowEvent::Focused(_) => {}
                _ => return,
            }
            // Спрятанное в трей и свёрнутое окно страница сама не замечает
            // (`system::webview`); показ из трея включает её обратно в `tray::show`.
            let shown =
                window.is_visible().unwrap_or(true) && !window.is_minimized().unwrap_or(false);
            if let Some(webview) = window.app_handle().get_webview_window(window.label()) {
                system::webview::Webview::set_visible(&webview, shown);
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::core::core_status,
            commands::core::core_logs,
            commands::settings::settings_get,
            commands::settings::settings_update,
            commands::client::client_geo_get,
            commands::client::client_geo_set,
            commands::client::client_ping_get,
            commands::client::client_ping_set,
            commands::client::client_mask_get,
            commands::client::client_mask_set,
            commands::client::client_health_get,
            commands::client::client_health_set,
            commands::client::client_health_interval_get,
            commands::client::client_health_interval_set,
            commands::diag::diag_apply,
            commands::advanced::advanced_get,
            commands::advanced::advanced_set,
            commands::config::config_list,
            commands::config::config_read,
            commands::config::config_write,
            commands::config::config_reset,
            commands::mode::mode_set,
            commands::config::config_assembled,
            commands::groups::groups_parse,
            commands::groups::groups_render,
            commands::groups::groups_references,
            commands::groups::groups_rename,
            commands::groups::groups_auto_get,
            commands::groups::groups_auto_set,
            commands::groups::groups_auto_exclude,
            commands::rulesets::rulesets_list,
            commands::rulesets::rulesets_read,
            commands::rulesets::rulesets_create,
            commands::rulesets::rulesets_delete,
            commands::udp::udp_get,
            commands::udp::udp_set,
            commands::rulesets::rulesets_write,
            commands::lists::lists_list,
            commands::lists::lists_catalog,
            commands::lists::lists_fetch,
            commands::lists::lists_add_url,
            commands::lists::lists_refresh,
            commands::lists::lists_ensure,
            commands::lists::geo_files,
            commands::lists::geo_update,
            commands::rules::rules_parse,
            commands::rules::rules_render,
            commands::rules::rules_processes,
            commands::rules::rules_process_icon,
            commands::rules::rules_process_icon_for,
            commands::core::core_install,
            commands::core::core_build_set,
            commands::sources::sources_list,
            commands::sources::sources_add,
            commands::sources::sources_add_proxy,
            commands::sources::sources_add_proxy_text,
            commands::sources::sources_proxy_yaml,
            commands::sources::sources_add_file,
            commands::sources::sources_add_warp,
            commands::sources::sources_refresh,
            commands::sources::sources_refresh_all,
            commands::sources::sources_delete,
            commands::sources::sources_rename,
            commands::sources::sources_read,
            commands::sources::sources_write,
            commands::nodes::nodes_list,
            commands::nodes::nodes_ping,
            commands::direction::direction_set,
            commands::direction::direction_take_match,
            commands::direction::routing_set,
            commands::direction::routing_ads_set,
            commands::connection::connection_snapshot,
            commands::presets::presets_list,
            commands::presets::presets_create,
            commands::presets::presets_select,
            commands::presets::presets_rename,
            commands::presets::presets_delete,
            commands::nodes::nodes_code,
            commands::nodes::nodes_code_set,
            commands::nodes::nodes_entry_set,
            commands::nodes::nodes_delete,
            commands::nodes::nodes_reset,
            commands::system::system_relaunch_elevated,
            commands::system::system_kill_switch_set,
            commands::system::system_kill_switch_options_set,
            commands::system::system_kill_switch_verify,
            commands::system::system_quit,
            commands::system::system_autostart_set,
            commands::system::system_always_admin_set,
            commands::system::system_reset,
            commands::system::system_export,
            commands::system::system_device,
            commands::system::system_language,
            commands::system::system_features,
            commands::system::system_webview_ready,
            commands::system::system_environment,
            commands::system::system_window_minimize,
            commands::system::system_open_github,
            commands::updates::updates_check,
            commands::updates::updates_install,
            commands::core::core_start,
            commands::core::core_stop,
            commands::core::core_switch,
            commands::qd::qd_status,
            commands::qd::qd_call,
            commands::qd::qd_adopt,
            commands::qd::qd_remove,
            commands::qd::qd_rules_export,
            commands::qd::qd_rules_import,
            commands::qd::qd_rules_restore,
            commands::qd::qd_rules_dismiss_backup,
            commands::qd::qd_resolve_pending,
            commands::qd::qd_stop_external,
            commands::core::core_restart,
            commands::core::core_traffic,
            commands::core::core_flush_fake_ip
        ])
        .build(context)
        .expect("не удалось собрать приложение")
        .run(|app, event| {
            // Гасим ядро сами и снимаем системный прокси. Клетка (D-058) прибила бы его
            // и так, но штатный выход обязан закрывать процесс, а не расстреливать.
            if let tauri::RunEvent::Exit = event {
                system::webview::Webview::mark_ready();
                let state = app.state::<AppState>();
                // Выход приходит на главный поток, а остановка и возврат нативного QD асинхронны.
                let _ = tauri::async_runtime::block_on(
                    state.connection.shutdown_for_exit(app, &state, false),
                );
            }
        });
}
