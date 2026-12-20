//! qd как ядро клиента (D-154): его обвязка — процесс, потом туннель — и контракт.
//!
//! Процесс, рукопожатие и API — `core/qd.rs`. Ни конфига, ни порта у qd нет: входной
//! узел он выбирает сам, трафик перехватывает по приложениям.

use std::path::PathBuf;

use serde::Serialize;
use serde_json::Value;

use crate::app::engine::{Capture, Engine, EngineState, Job};
use crate::app::lifecycle::Lifecycle;
use crate::app::lifecycle::{Hook, Phase, When};
use crate::app::state::AppState;
use crate::core::process::LogRing;
use crate::core::qd::{
    read_qdr_file, sanitize_qd_text, validate_link, PendingConflict, Qd, RulesImportOutcome,
};
use crate::core::EngineId;
use crate::error::{AppError, Result};
use crate::system::elevation::Elevation;

/// Запуск qd: поднять процесс — отдельным шагом, чтобы по журналу было видно, что не
/// встало, сам qd или его туннель, — потом туннель.
const START: &[Hook<()>] = &[
    Hook {
        phase: Phase::Start,
        when: When::Before,
        id: "process",
        label: "запуск qd",
        run: process,
    },
    Hook {
        phase: Phase::Start,
        when: When::Before,
        id: "connect",
        label: "подключение qd",
        run: connect,
    },
];

impl Engine for Qd {
    fn start<'a>(&'a self, state: &'a AppState) -> Job<'a> {
        Box::pin(
            async move { Lifecycle::run(START, Phase::Start, state, &mut (), self.log()).await },
        )
    }

    fn stop(&self) -> Job<'_> {
        Box::pin(self.disconnect())
    }

    fn state(&self) -> EngineState {
        let status = self.status();
        EngineState {
            on: status.on,
            wanted: status.wanted,
            started: status.started,
            capture: status.on.then_some(Capture::Divert),
            recovering: status.recovering,
        }
    }

    fn refresh(&self) -> Job<'_> {
        Box::pin(Qd::refresh(self))
    }

    fn log(&self) -> &LogRing {
        Qd::log(self)
    }

    fn binary(&self) -> PathBuf {
        Qd::binary()
    }

    fn kill_switch_policy_kind(&self) -> Option<crate::system::killswitch::PolicyKind> {
        if !self.state().on {
            return None;
        }
        crate::system::killswitch::QD_DEVICE.map(|device| {
            crate::system::killswitch::PolicyKind::Qd {
                core: Qd::binary().display().to_string(),
                device: device.to_string(),
                mark: crate::system::killswitch::QD_MARK,
            }
        })
    }

    fn kill_switch_connect_policy_kind(&self) -> crate::system::killswitch::PolicyKind {
        if crate::system::killswitch::QD_DEVICE.is_some() {
            crate::system::killswitch::PolicyKind::Connecting {
                core: Qd::binary().display().to_string(),
                mark: crate::system::killswitch::QD_MARK,
            }
        } else {
            crate::system::killswitch::PolicyKind::Blocked
        }
    }

    fn installing_blocked(&self) -> bool {
        let status = self.status();
        status.on || status.wanted
    }

    fn install(&self) -> Job<'_, String> {
        Box::pin(Qd::install(self))
    }
}

/// Для поднятия туннеля нужен захваченный нативный QD, предварительное разрешение доменов
/// входных узлов через служебный DNS (T-216) и процесс с правами (на Linux — через брокер/polkit).
fn process<'a>(state: &'a AppState, _: &'a mut ()) -> Job<'a> {
    Box::pin(async move {
        state.native_qd.ensure_owned_for_connect(state).await?;
        let settings = state.settings.get();
        let ks_active = settings.kill_switch && settings.kill_switch_persistent_ack;
        if ks_active || cfg!(target_os = "linux") {
            if let Err(why) = state.qd.sync_private_hosts(true).await {
                if ks_active {
                    return Err(why);
                }
            }
        }
        state.qd.ensure_privileged().await
    })
}

fn connect<'a>(state: &'a AppState, _: &'a mut ()) -> Job<'a> {
    Box::pin(async move {
        let _ = state.qd.sync_private_hosts(false).await;
        state.qd.connect().await
    })
}

/// Что есть только у qd и нужно его разделам (D-155): его состояние, прокси к API
/// и файлы правил. Питание, лог и установка — общие, через контракт ядра.
pub struct QdPanel;

/// Состояние qd для его разделов: скачан ли, есть ли права, жив ли процесс, что говорит сам.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QdStatus {
    present: bool,
    elevated: bool,
    running: bool,
    state: Option<Value>,
    problem: Option<String>,
    conflict: bool,
    pending: bool,
    pending_conflict: Option<PendingConflict>,
    has_rules_backup: bool,
    last_verified: Option<u64>,
}

/// Что стало со ссылкой qd (D-161, P2 #7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Adopted {
    /// Версия qd, если его пришлось скачать ради этой ссылки.
    pub downloaded: Option<String>,
    /// Ссылка ждёт первого подъёма qd: сейчас нет прав, и принять её некому.
    pub pending: bool,
    /// Результат импорта неизвестен (`GET /state` не ответил после отказа `POST /import`):
    /// бинарь и база сохранены, клиент предлагает повторно прочитать состояние без повторного импорта.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub uncertain: bool,
    /// Очищенное от секретов пояснение при `uncertain=true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Разделение трёх исходов проверки состояния qd после сбоя `POST /import` (P2 #7):
/// - `Some(true)`: подписка уже записана (или частично записана) — сохраняем бинарь и базу;
/// - `Some(false)`: база точно пуста — при свежей загрузке можно откатить бинарь;
/// - `None`: состояние неизвестно (API перестал отвечать) — сохраняем бинарь и базу и
///   возвращаем неопределённый результат, чтобы пользователь перечитал `state` без повторного импорта.
async fn finalize_adopt_failure<F, Fut>(
    downloaded: Option<String>,
    err: AppError,
    imported_state: Option<bool>,
    rollback_download: F,
) -> Result<Adopted>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    match imported_state {
        Some(true) => Err(err),
        Some(false) => {
            if downloaded.is_some() {
                let _ = rollback_download().await;
            }
            Err(err)
        }
        None => Ok(Adopted {
            downloaded,
            pending: false,
            uncertain: true,
            detail: Some(sanitize_qd_text(&err.to_string())),
        }),
    }
}

const RULES_FILTER: &[(&str, &str)] = &[("Правила qd (*.qdr)", "*.qdr"), ("Все файлы", "*.*")];

impl QdPanel {
    /// Ссылка `qd://` из любого поля добавления (D-161): qd скачивается, если его нет,
    /// и принимает ссылку. Без прав qd не встаёт — ссылка ждёт его первого подъёма.
    pub async fn adopt(&self, state: &AppState, link: &str) -> Result<Adopted> {
        let link = validate_link(link)?;
        let _transition = state.connection.lock().await;
        let downloaded = if state.qd.present() {
            None
        } else {
            Some(state.qd.install().await?)
        };
        let pending = match state.qd.import_uri(&link).await {
            Err(AppError::NeedsElevation { .. }) => {
                state.qd.hold(&link)?;
                true
            }
            Ok(_) => false,
            Err(err) => {
                let imported = state.qd.has_imported_subscription().await;
                return finalize_adopt_failure(downloaded, err, imported, || state.qd.remove())
                    .await;
            }
        };
        Ok(Adopted {
            downloaded,
            pending,
            uncertain: false,
            detail: None,
        })
    }

    /// Выключить qd — удалить бинарь (D-161). Работающий не трогаем, как и при замене
    /// (D-137); вид возвращается к mihomo, иначе кнопка питания поднимала бы пустоту.
    pub async fn remove(&self, state: &AppState) -> Result<()> {
        let _transition = state.connection.lock().await;
        let now = Engine::state(&state.qd);
        if now.on || now.wanted {
            return Err(AppError::invalid(
                "Сначала отключите qd: работающее ядро нельзя удалить",
            ));
        }
        state.qd.remove().await?;
        state
            .settings
            .update(|settings| settings.engine = EngineId::Mihomo)
    }

    /// Спросить состояние — значит поднять процесс, если он нужен и может встать:
    /// разделы qd без него пусты. На Windows чтение никогда не перехватывает сторонний qd (P1 #4).
    pub async fn status(&self, state: &AppState) -> QdStatus {
        let present = state.qd.present();
        let elevated = Elevation::is_elevated();
        let external = Elevation::detect_external_qd(&Qd::binary(), state.qd.pid());
        if external.is_none() {
            state.native_qd.clear_conflict();
        }
        let (reply, problem, conflict) = if let Some(msg) = state.native_qd.conflict() {
            (None, Some(msg), true)
        } else if present && (elevated || Elevation::can_run_qd_unprivileged()) {
            if !Elevation::can_run_qd_unprivileged()
                && !state.qd.running()
                && Elevation::detect_external_qd(&Qd::binary(), state.qd.pid()).is_some()
            {
                (None, Some(Elevation::qd_already_running_hint()), true)
            } else {
                match state.qd.poll_state().await {
                    Ok(value) => (Some(value), None, false),
                    Err(why) => {
                        let is_conflict = Qd::is_external_conflict(&why);
                        (None, Some(why.to_string()), is_conflict)
                    }
                }
            }
        } else {
            (None, None, false)
        };
        QdStatus {
            present,
            elevated,
            running: state.qd.running(),
            state: reply,
            problem,
            conflict,
            pending: state.qd.pending().is_some(),
            pending_conflict: state.qd.pending_conflict(),
            has_rules_backup: state.qd.has_rules_backup(),
            last_verified: state.qd.status().last_verified,
        }
    }

    /// Сохранить правила файлом `.qdr` через окно сохранения. Пусто — человек передумал.
    pub async fn export_rules(&self, state: &AppState) -> Result<Option<String>> {
        let exported = state.qd.export_rules().await?;
        let code = exported
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let name = exported
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("rules.qdr")
            .to_string();
        let picked = tauri::async_runtime::spawn_blocking(move || {
            crate::system::pick::FileDialog::save(
                "Сохранить правила qd",
                RULES_FILTER,
                &name,
                "qdr",
            )
        })
        .await
        .map_err(|e| AppError::io(format!("Окно сохранения не открылось: {e}")))?;
        let Some(path) = picked else {
            return Ok(None);
        };
        std::fs::write(&path, code)
            .map_err(|e| AppError::io(format!("Не удалось записать {}: {e}", path.display())))?;
        Ok(Some(path.display().to_string()))
    }

    /// Загрузить правила из файла `.qdr` с предварительной проверкой и резервной копией (P1 #3).
    /// Пусто — человек передумал.
    pub async fn import_rules(&self, state: &AppState) -> Result<Option<RulesImportOutcome>> {
        let picked = tauri::async_runtime::spawn_blocking(|| {
            crate::system::pick::FileDialog::file("Загрузить правила qd", RULES_FILTER)
        })
        .await
        .map_err(|e| AppError::io(format!("Окно выбора файла не открылось: {e}")))?;
        let Some(path) = picked else {
            return Ok(None);
        };
        let code = read_qdr_file(&path)?;
        let _transition = state.connection.lock().await;
        let outcome = state.qd.import_rules_safe(&code).await?;
        Ok(Some(outcome))
    }

    /// Восстановить маршруты из резервной копии после частичного сбоя импорта `.qdr` (P2 #4).
    pub async fn restore_rules(&self, state: &AppState) -> Result<Value> {
        let _transition = state.connection.lock().await;
        state.qd.restore_rules_backup().await
    }

    /// Явный отказ пользователя от сохранённой резервной копии маршрутов `.qdr` (P2 #4).
    pub async fn dismiss_rules_backup(&self, state: &AppState) -> Result<()> {
        let _transition = state.connection.lock().await;
        state.qd.dismiss_rules_backup()
    }

    /// Явно разрешить конфликт отложенной ссылки `qd://` (`"keep"` | `"replace"` | `"retry"`) (P1 #5).
    pub async fn resolve_pending(&self, state: &AppState, action: &str) -> Result<Value> {
        let _transition = state.connection.lock().await;
        state.qd.resolve_pending(action).await
    }

    /// Закрыть сторонний (нативный) клиент qd и зафиксировать владение до полного выхода.
    pub async fn stop_external(&self, state: &AppState) -> Result<bool> {
        state.native_qd.acquire_now(state).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::lifecycle::tests::ids_are_unique;

    #[test]
    fn every_step_has_its_own_id() {
        ids_are_unique(START);
    }

    #[test]
    fn a_qd_that_never_ran_captures_nothing() {
        let state = Engine::state(&Qd::new());
        assert!(!state.on && !state.wanted && state.capture.is_none());
    }

    /// P2 #7: разделение трёх исходов `has_imported_subscription()` для ранее установленного
    /// и только что загруженного бинаря:
    /// - `Some(true)` сохраняет бинарь и базу;
    /// - `Some(false)` откатывает только свежее скачивание;
    /// - `None` (потеря ответа / таймаут state) сохраняет бинарь и базу и возвращает
    ///   неопределённый исход `uncertain=true` без удаления, сброса и повторного импорта.
    #[tokio::test]
    async fn adopt_failure_separates_imported_empty_and_unknown_outcomes() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        for downloaded in [None, Some("v0.4.5-alpha".to_string())] {
            // 1. Some(true): подписка записана -> бинарь НЕ удаляется.
            let removals = Arc::new(AtomicUsize::new(0));
            let r = removals.clone();
            let res = finalize_adopt_failure(
                downloaded.clone(),
                AppError::invalid("partial write"),
                Some(true),
                move || async move {
                    r.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                },
            )
            .await;
            assert!(res.is_err());
            assert_eq!(removals.load(Ordering::Relaxed), 0);

            // 2. Some(false): база подтверждённо пуста -> удаляется только свежескачанный бинарь.
            let removals = Arc::new(AtomicUsize::new(0));
            let r = removals.clone();
            let res = finalize_adopt_failure(
                downloaded.clone(),
                AppError::invalid("rejected"),
                Some(false),
                move || async move {
                    r.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                },
            )
            .await;
            assert!(res.is_err());
            assert_eq!(
                removals.load(Ordering::Relaxed),
                usize::from(downloaded.is_some())
            );

            // 3. None: state не ответил -> бинарь и база сохраняются, возвращается uncertain=true,
            // секреты `qd://` в detail замаскированы.
            let removals = Arc::new(AtomicUsize::new(0));
            let r = removals.clone();
            let adopted = finalize_adopt_failure(
                downloaded.clone(),
                AppError::network("timeout sending qd://secretkey@example.invalid:443"),
                None,
                move || async move {
                    r.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                },
            )
            .await
            .expect("unknown state must keep access and report uncertain outcome");
            assert_eq!(removals.load(Ordering::Relaxed), 0);
            assert!(adopted.uncertain);
            assert!(!adopted.pending);
            assert_eq!(adopted.downloaded, downloaded);
            let detail = adopted.detail.unwrap_or_default();
            assert!(!detail.contains("secretkey"));
            assert!(detail.contains("qd://***"));
        }
    }
}
