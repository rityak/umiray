//! Владение нативным клиентом QD на весь жизненный цикл umiray (D-207).
//!
//! При запуске umiray приостанавливает активный нативный QD и запоминает факт владения.
//! Отключение VPN, смена ядер (`QD ↔ Miray`) и сворачивание в трей службу не возвращают.
//! Освобождение выполняется только при полном выходе из umiray или при удалении.

use std::sync::Mutex;

use crate::app::state::AppState;
use crate::core::qd::Qd;
use crate::error::{AppError, Result};
use crate::system::elevation::Elevation;

#[derive(Default)]
struct Inner {
    acquired: bool,
    service_paused: bool,
    attempted_boot: bool,
    conflict: Option<String>,
}

pub struct NativeQdSession {
    session_id: String,
    inner: Mutex<Inner>,
}

impl Default for NativeQdSession {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeQdSession {
    pub fn new() -> Self {
        let pid = std::process::id();
        let nonce = getrandom::u64().unwrap_or(pid as u64);
        Self {
            session_id: format!("umiray-{pid}-{nonce:016x}"),
            inner: Mutex::new(Inner::default()),
        }
    }

    #[cfg(test)]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Приостановлена ли сейчас нативная служба QD по вине этой сессии umiray.
    pub fn paused(&self) -> bool {
        self.inner.lock().unwrap().service_paused
    }

    /// Есть ли неразрешённый конфликт владения нативным QD (например, отказ polkit).
    pub fn conflict(&self) -> Option<String> {
        self.inner.lock().unwrap().conflict.clone()
    }

    /// Сбросить устаревший конфликт (например, пользователь вручную закрыл сторонний QD).
    pub fn clear_conflict(&self) {
        self.inner.lock().unwrap().conflict = None;
    }

    /// Однократный захват нативного QD при старте приложения (без повторов из фонового опроса).
    pub async fn acquire_on_boot(&self, state: &AppState) -> Result<bool> {
        {
            let mut inner = self.inner.lock().unwrap();
            if inner.attempted_boot || inner.acquired {
                return Ok(inner.acquired);
            }
            inner.attempted_boot = true;
        }
        self.acquire_now(state).await
    }

    /// Убедиться перед запуском встроенного QD, что сторонний экземпляр не занимает ресурсы.
    pub async fn ensure_owned_for_connect(&self, state: &AppState) -> Result<()> {
        let own_binary = Qd::binary();
        let own_pid = state.qd.pid();
        if Elevation::detect_external_qd(&own_binary, own_pid).is_none() {
            return Ok(());
        }
        if let Some(reason) = self.conflict() {
            return Err(AppError::invalid(reason));
        }
        self.acquire_now(state).await.map(|_| ())
    }

    /// Явный захват (по старту, кнопке «Закрыть qd» или перед подключением встроенного QD).
    pub async fn acquire_now(&self, state: &AppState) -> Result<bool> {
        let session_id = self.session_id.clone();
        let own_binary = Qd::binary();
        let res = tauri::async_runtime::spawn_blocking(move || {
            Elevation::acquire_native_qd(&session_id, &own_binary)
        })
        .await
        .map_err(|e| AppError::io(format!("Захват нативного QD прерван: {e}")))?;

        match res {
            Ok((acquired, service_paused)) => {
                let mut inner = self.inner.lock().unwrap();
                if acquired {
                    inner.acquired = true;
                    inner.service_paused |= service_paused;
                    inner.conflict = None;
                    state
                        .qd
                        .log()
                        .note("info", "нативный QD приостановлен на время работы umiray");
                }
                Ok(acquired)
            }
            Err(why) => {
                let msg = format!(
                    "Не удалось приостановить нативный QD: {why}. Закройте его или дайте права для продолжения."
                );
                let mut inner = self.inner.lock().unwrap();
                inner.conflict = Some(msg.clone());
                state.qd.log().note("warning", &msg);
                Err(why)
            }
        }
    }

    /// Вернуть ранее приостановленный нативный QD — только при полном выходе из umiray.
    pub async fn release_on_exit(&self, state: &AppState) -> Result<()> {
        let (should_release, session_id) = {
            let inner = self.inner.lock().unwrap();
            let windows_verify =
                cfg!(windows) && inner.conflict.is_none() && state.qd.was_ever_started();
            (
                inner.acquired || inner.service_paused || windows_verify,
                self.session_id.clone(),
            )
        };
        if !should_release {
            return Ok(());
        }
        let res =
            tauri::async_runtime::spawn_blocking(move || Elevation::release_native_qd(&session_id))
                .await
                .map_err(|e| AppError::io(format!("Возврат нативного QD прерван: {e}")))?;

        if res.is_ok() {
            let mut inner = self.inner.lock().unwrap();
            inner.acquired = false;
            inner.service_paused = false;
            inner.conflict = None;
            state
                .qd
                .log()
                .note("info", "управление нативным QD возвращено системе");
        } else if let Err(ref why) = res {
            state
                .qd
                .log()
                .note("warning", &format!("не удалось вернуть нативный QD: {why}"));
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_id_is_unique_and_safe_for_systemd_unit_name() {
        let a = NativeQdSession::new();
        let b = NativeQdSession::new();
        assert_ne!(a.session_id(), b.session_id());
        assert!(a.session_id().len() <= 64);
        assert!(a
            .session_id()
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'));
        assert!(!a.paused());
        assert!(a.conflict().is_none());
    }
}
