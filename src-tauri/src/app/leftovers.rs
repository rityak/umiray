//! Что клиент оставил в системе — прокси и запрет — и как это вернуть, если клиента
//! больше нет (D-175).
//!
//! Обычно возвращает сам клиент: при выходе и при следующем запуске (`boot`). Но выход
//! из сеанса на Linux убивает его вместе с дисплеем, без `RunEvent::Exit` (B-053), и без
//! автозапуска следующий запуск может не наступить вовсе: браузер без интернета, а с kill
//! switch — машина без сети. Поэтому пока снимок есть, в автозапуске лежит запись
//! `--restore`: вход в систему возвращает сеть и запись убирает.

use crate::app::state::AppState;
use crate::system::autostart::{Autostart, RESTORE};
use crate::system::killswitch::Firewall;

/// Аварийный флаг командной строки: принудительно снять kill switch и системный прокси
/// без запуска окна, даже если включён автозапуск или потеряна база настроек.
pub const KILLSWITCH_OFF: &str = "--killswitch-off";

pub struct Leftovers;

impl Leftovers {
    /// Запись при входе есть ровно тогда, когда есть что возвращать. Зовётся после каждой
    /// записи снимка прокси или запрета.
    pub fn mark(state: &AppState) {
        let settings = state.settings.get();
        let held = settings.proxy_backup.is_some()
            || (!settings.kill_switch && settings.kill_switch_backup.is_some());
        if let Err(why) = Autostart::set_restore(held) {
            eprintln!("запись возврата сети при входе: {why}");
        }
    }

    pub fn asked() -> bool {
        std::env::args().any(|arg| arg == RESTORE)
    }

    pub fn asked_killswitch_off() -> bool {
        std::env::args().any(|arg| arg == KILLSWITCH_OFF)
    }

    /// Вход в систему после смерти клиента: вернуть прокси и запрет и выйти без окна.
    /// С автозапуском клиент поднимется сам и вернёт то же шагами запуска — второй
    /// процесс над теми же снимками только спорил бы с ним.
    pub fn restore() {
        if Autostart::enabled() {
            return;
        }
        let state = AppState::new();
        if let Err(why) = state.proxy.release(&state) {
            eprintln!("возврат системного прокси: {why}");
        }
        // Постоянный Kill Switch (D-207) переживает выход из сеанса и перезагрузку.
        if !state.settings.get().kill_switch {
            if let Err(why) = state.kill_switch.release_stale(&state) {
                eprintln!("снятие запрета: {why}");
            }
        }
        // Снимков могло не быть вовсе (клиент успел вернуть сам) — запись тогда лишняя.
        Self::mark(&state);
    }

    /// Принудительное аварийное снятие kill switch (и прокси) по `--killswitch-off`.
    /// Работает даже если база настроек повреждена/пуста или включён автозапуск.
    pub fn force_killswitch_off() -> i32 {
        let state = AppState::new();
        let mut ok = true;

        if let Err(why) = state.proxy.release(&state) {
            eprintln!("возврат системного прокси: {why}");
        }

        let backup = state.settings.get().kill_switch_backup.unwrap_or_default();

        match Firewall::release(&backup) {
            Ok(()) => {
                let _ = state.settings.update(|settings| {
                    settings.kill_switch = false;
                    settings.kill_switch_backup = None;
                });
                Self::mark(&state);
                println!("umiray: kill switch снят, выход в сеть восстановлен.");
            }
            Err(why) => {
                eprintln!("umiray: не удалось снять kill switch: {why}");
                ok = false;
            }
        }
        if ok {
            0
        } else {
            1
        }
    }
}
