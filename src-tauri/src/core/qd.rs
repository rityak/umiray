//! Ядро qd (github.com/jaywehosl/qd): процесс, его рукопожатие и прокси к локальному API,
//! плюс доставка бинаря. Устройство процесса и API — QD.md.

mod contract;
mod storage;

use std::process::{Child, ChildStdin, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;

pub use contract::{classify_call, validate_link, QdRoute};

use crate::core::process::{CoreProcess, LogRing};
use crate::db::{Db, Table};
use crate::error::{AppError, Result};
use crate::http::Http;
use crate::paths::Paths;
use crate::system::elevation::Elevation;

const READY_TIMEOUT: Duration = Duration::from_secs(15);
const STOP_GRACE: Duration = Duration::from_secs(5);
const SPAWN_ABORT_GRACE: Duration = Duration::from_millis(500);
const SWEEP_WAIT: Duration = Duration::from_secs(2);
const STATE_TIMEOUT: Duration = Duration::from_secs(5);
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HELLO: &str = "{\"qdEmbedded\"";

const REPO: &str = "https://github.com/jaywehosl/qd";
#[cfg(windows)]
const ASSET: &str = "qd-core-windows-amd64.exe";
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const ASSET: &str = "qd-client-linux-amd64.tar.gz";
#[cfg(not(any(windows, all(target_os = "linux", target_arch = "x86_64"))))]
const ASSET: &str = "";
const MAX_BINARY: usize = 128 * 1024 * 1024;
#[cfg(target_os = "linux")]
const MAX_EXTRACTED: u64 = 256 * 1024 * 1024;

type LifecycleGuard<'a> = tokio::sync::MutexGuard<'a, ()>;

/// Работающий процесс. Всё, что знаем о туннеле, живёт здесь же: умер процесс — вместе
/// с ним ушло и «подключено», и новый процесс начинает с «не подключено».
struct Live {
    child: Child,
    stdin: Option<ChildStdin>,
    api: String,
    token: String,
    connected: bool,
    started: Option<u64>,
    privileged: bool,
    /// Номер поколения процесса: устаревший ответ или ошибка от прежнего процесса не трогает новый.
    generation: u64,
    /// Поднимал ли именно этот привилегированный процесс туннель (T-199 #6).
    had_tunnel: bool,
    /// Подтверждено ли состояние последним опросом API (T-199 #13).
    verified: bool,
}

/// Что qd делает сейчас — для обвязки клиента (D-154).
pub struct Status {
    /// Туннель поднят, процесс жив и последнее состояние подтверждено API.
    pub on: bool,
    /// Туннель **должен** быть поднят: ставит `connect`, снимает `disconnect` или `reset` (D-057).
    pub wanted: bool,
    pub started: Option<u64>,
    /// Привилегированный процесс, уже державший туннель, жив, а туннель потерян или API
    /// временно не ответил — это не падение процесса, надзор не перезапускает его (D-057, T-199 #6).
    pub recovering: bool,
    /// Отметка (секунды эпохи) последнего подтверждённого ответа API qd (T-199 #13).
    pub last_verified: Option<u64>,
}

pub struct Qd {
    /// Один переход жизненного цикла процесса за раз: охватывает запуск, смену прав,
    /// подключение/отключение, сброс, остановку, удаление и замену бинаря.
    lifecycle: tokio::sync::Mutex<()>,
    live: Mutex<Option<Live>>,
    /// Последняя ошибка запуска процесса: не даёт фоновому опросу `qd_status` каждые 1.5 с
    /// бесконечно повторять падающий запуск. Сбрасывается явным действием.
    blocked: Mutex<Option<(std::time::Instant, String)>>,
    /// Время последнего подтверждённого ответа API (сохраняется при обрыве, пока `wanted`).
    last_verified: Mutex<Option<u64>>,
    log: LogRing,
    wanted: AtomicBool,
    next_gen: AtomicU64,
}

impl Default for Qd {
    fn default() -> Self {
        Self::new()
    }
}

impl Qd {
    pub fn new() -> Self {
        Self {
            lifecycle: tokio::sync::Mutex::new(()),
            live: Mutex::new(None),
            blocked: Mutex::new(None),
            last_verified: Mutex::new(None),
            log: LogRing::default(),
            wanted: AtomicBool::new(false),
            next_gen: AtomicU64::new(1),
        }
    }

    /// Бинарь qd. Где он лежит, знает только qd (D-155).
    pub fn binary() -> std::path::PathBuf {
        Paths::qd()
    }

    /// Исправить столкновение путей из v1.13.0 на Linux release: бинарь раньше писался
    /// в `<root>/qd` на место каталога базы `qd/`. Переносим этот ELF-файл на `Paths::qd()`,
    /// чтобы не перекачивать его и освободить место под папку базы.
    pub fn repair_legacy_binary_path() -> Result<()> {
        storage::repair_legacy_binary(&Paths::qd_dir(), &Paths::qd())
    }

    pub fn present(&self) -> bool {
        Self::binary().is_file()
    }

    /// Жив ли процесс. Туннель при этом может быть и опущен: разделы qd поднимают
    /// непривилегированный процесс ради API, не подключаясь.
    pub fn running(&self) -> bool {
        self.endpoint().is_some()
    }

    /// Остался ли живой привилегированный процесс qd (например, если остановка не подтвердила выход).
    pub fn has_live_privileged(&self) -> bool {
        let mut live = self.live.lock().unwrap();
        alive(&mut live) && live.as_ref().is_some_and(|held| held.privileged)
    }

    pub fn status(&self) -> Status {
        let mut live = self.live.lock().unwrap();
        let alive = alive(&mut live);
        // Если закрыли stdin и не подтвердили выход, оставляем доступной остановку.
        // Когда процесс всё-таки завершится, надзор не станет его воскрешать.
        let stopping = live.as_ref().is_some_and(|held| held.stdin.is_none());
        let wanted = stopping || self.wanted.load(Ordering::Relaxed);
        let (on, started, recovering) = match live.as_ref() {
            Some(held) if alive => {
                let on = !stopping && held.connected && held.verified;
                let recovering = stopping || (wanted && held.privileged && held.had_tunnel && !on);
                (on, on.then_some(held.started).flatten(), recovering)
            }
            _ => (false, None, false),
        };
        let last_verified = *self.last_verified.lock().unwrap();
        Status {
            on,
            wanted,
            started,
            recovering,
            last_verified,
        }
    }

    pub fn log(&self) -> &LogRing {
        &self.log
    }

    /// Гарантировать, что процесс qd запущен с правами, нужными для поднятия туннеля.
    pub async fn ensure_privileged(&self) -> Result<()> {
        self.clear_blocked();
        let guard = self.lifecycle.lock().await;
        self.ensure_locked(&guard, true).await.map(drop)
    }

    /// Поднять туннель: процесс с правами, потом `connect`. Состояние после —
    /// из ответа qd, а не из нашего желания. При отказе привилегированный процесс
    /// на Linux не остаётся работать в фоне (T-199 #3).
    pub async fn connect(&self) -> Result<()> {
        self.clear_blocked();
        let guard = self.lifecycle.lock().await;
        let (api, token, gen) = self.ensure_locked(&guard, true).await?;
        let outcome = async {
            request(&api, &token, "POST", "/client/api/connect", None, None).await?;
            let state = request(
                &api,
                &token,
                "GET",
                "/client/api/state",
                None,
                Some(STATE_TIMEOUT),
            )
            .await?;
            let up = state
                .get("connected")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            self.heard_generation(gen, up);
            if !up {
                return Err(AppError::CoreFailed {
                    message: "qd не подтвердил поднятие туннеля".into(),
                    log: self.log.tail(20),
                });
            }
            Ok(())
        }
        .await;
        if let Err(err) = outcome {
            if Elevation::can_run_qd_unprivileged() {
                self.stop_live_locked(&guard).await?;
            }
            return Err(err);
        }
        self.wanted.store(true, Ordering::Relaxed);
        Ok(())
    }

    pub fn blocked_reason(&self) -> Option<String> {
        self.blocked
            .lock()
            .unwrap()
            .as_ref()
            .filter(|(at, _)| at.elapsed() < Duration::from_secs(8))
            .map(|(_, reason)| reason.clone())
    }

    pub fn clear_blocked(&self) {
        *self.blocked.lock().unwrap() = None;
    }

    /// Опустить туннель и остановить процесс qd: привилегированный процесс не должен
    /// оставаться живым вне активного туннеля (T-199 #3).
    pub async fn disconnect(&self) -> Result<()> {
        let guard = self.lifecycle.lock().await;
        self.wanted.store(false, Ordering::Relaxed);
        let mut disconnect_err = None;
        if let Some((api, token, _, gen)) = self.endpoint() {
            match request(
                &api,
                &token,
                "POST",
                "/client/api/disconnect",
                None,
                Some(DISCONNECT_TIMEOUT),
            )
            .await
            {
                Ok(obj) => {
                    let up = obj
                        .get("connected")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    self.heard_generation(gen, up);
                }
                Err(err) => {
                    self.mark_unverified_generation(gen);
                    disconnect_err = Some(err);
                }
            }
        }
        self.stop_live_locked(&guard).await?;
        *self.last_verified.lock().unwrap() = None;
        if let Some(err) = disconnect_err {
            self.log.note(
                "warning",
                &format!("disconnect API не ответил ({err}), процесс qd остановлен"),
            );
        }
        Ok(())
    }

    /// Освежить «подключено» из ответа qd — туннель мог упасть и без нас. Процесс ради
    /// этого не поднимаем. Ошибка опроса снимает подтверждение состояния (T-199 #13).
    pub async fn refresh(&self) -> Result<()> {
        let Some((api, token, _, gen)) = self.endpoint() else {
            return Ok(());
        };
        match request(
            &api,
            &token,
            "GET",
            "/client/api/state",
            None,
            Some(STATE_TIMEOUT),
        )
        .await
        {
            Ok(obj) => {
                if let Some(up) = obj.get("connected").and_then(Value::as_bool) {
                    self.heard_generation(gen, up);
                    Ok(())
                } else {
                    self.mark_unverified_generation(gen);
                    Err(AppError::network("qd вернул состояние без флага connected"))
                }
            }
            Err(err) => {
                self.mark_unverified_generation(gen);
                Err(err)
            }
        }
    }

    /// Опрос `/client/api/state` для панели qd: без повышения прав (T-199 #3, #19),
    /// не перехватывает перезапуск после падения у надзора (T-199 #6) и не оставляет
    /// старый `connected=true` при ошибке опроса (T-199 #13).
    pub async fn poll_state(&self) -> Result<Value> {
        let (api, token, gen) = self.ensure_unprivileged().await?;
        match request(
            &api,
            &token,
            "GET",
            "/client/api/state",
            None,
            Some(STATE_TIMEOUT),
        )
        .await
        {
            Ok(obj) => {
                if let Some(up) = obj.get("connected").and_then(Value::as_bool) {
                    self.heard_generation(gen, up);
                    Ok(obj)
                } else {
                    self.mark_unverified_generation(gen);
                    Err(AppError::network("qd вернул состояние без флага connected"))
                }
            }
            Err(err) => {
                self.mark_unverified_generation(gen);
                Err(err)
            }
        }
    }

    /// Выполнить проверенный контрактом запрос к локальному API qd без повышения прав.
    pub async fn call_api(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
        let (api, token, gen) = self.ensure_unprivileged().await?;
        let obj = request(&api, &token, method, path, body, None).await?;
        if let Some(up) = obj.get("connected").and_then(Value::as_bool) {
            self.heard_generation(gen, up);
        }
        if path == "/client/api/about" {
            let _guard = self.lifecycle.lock().await;
            if self
                .endpoint()
                .is_none_or(|(_, _, _, current)| current != gen)
            {
                return Ok(obj);
            }
            if let Some(tag) = obj.get("tag").and_then(Value::as_str) {
                self.set_label(Some(tag));
            }
        }
        Ok(obj)
    }

    pub async fn export_rules(&self) -> Result<Value> {
        self.call_api("GET", "/client/api/routing/export", None)
            .await
    }

    pub async fn import_rules(&self, code: &str) -> Result<Value> {
        self.call_api(
            "POST",
            "/client/api/routing/import",
            Some(serde_json::json!({ "code": code })),
        )
        .await
    }

    /// Импортировать ссылку `qd://` без автоматического сброса (T-199 #8, D-206).
    /// Если подписка уже занята — возвращает явный отказ с объяснением, ничего не стирая.
    pub async fn import_uri(&self, link: &str) -> Result<Value> {
        let normalized = validate_link(link)?;
        self.clear_blocked();
        let guard = self.lifecycle.lock().await;
        let (api, token, gen) = self.ensure_locked(&guard, false).await?;
        let obj = import_link_only(&api, &token, &normalized).await?;
        if let Some(up) = obj.get("connected").and_then(Value::as_bool) {
            self.heard_generation(gen, up);
        }
        self.clear_pending()?;
        if let Some(label) = label_from_link(&normalized) {
            self.set_label(Some(&label));
        }
        if let Ok(about) = request(&api, &token, "GET", "/client/api/about", None, None).await {
            if let Some(tag) = about.get("tag").and_then(Value::as_str) {
                self.set_label(Some(tag));
            }
        }
        Ok(obj)
    }

    /// Явный сброс qd (`POST /client/api/reset`): при `subscription=true` синхронизирует
    /// `wanted`, состояние туннеля, метку подписки, `pending` и останавливает
    /// привилегированный процесс (T-199 #3, #8).
    pub async fn reset(&self, subscription: bool) -> Result<Value> {
        self.clear_blocked();
        let guard = self.lifecycle.lock().await;
        let (api, token, gen) = self.ensure_locked(&guard, false).await?;
        let obj = request(
            &api,
            &token,
            "POST",
            "/client/api/reset",
            Some(serde_json::json!({ "subscription": subscription })),
            None,
        )
        .await?;
        if subscription {
            self.wanted.store(false, Ordering::Relaxed);
            self.set_label(None);
            let cleared = self.clear_pending();
            {
                let mut live = self.live.lock().unwrap();
                if let Some(held) = live.as_mut().filter(|held| held.generation == gen) {
                    held.connected = false;
                    held.had_tunnel = false;
                    held.started = None;
                    held.verified = true;
                }
            }
            *self.last_verified.lock().unwrap() = None;
            if self.has_live_privileged() && Elevation::can_run_qd_unprivileged() {
                self.stop_live_locked(&guard).await?;
            }
            cleared?;
        } else if let Some(up) = obj.get("connected").and_then(Value::as_bool) {
            self.heard_generation(gen, up);
        }
        Ok(obj)
    }

    /// Кэшированное название подписки qd (из `#label` ссылки или `about.tag`), чтобы чип и группа
    /// в «Сети» показывали его сразу, не поднимая процесс qd без надобности.
    pub fn label(&self) -> Option<String> {
        if let Some(link) = self.pending() {
            return label_from_link(&link);
        }
        Db::get(Table::State, LABEL, "")
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn set_label(&self, label: Option<&str>) {
        let clean = label.map(str::trim).filter(|s| !s.is_empty());
        let _ = match clean {
            Some(value) => Db::put(Table::State, LABEL, "", value),
            None => Db::remove(Table::State, LABEL, ""),
        };
    }

    /// Ссылка, которую сейчас некому принять: на Windows без прав qd не встаёт (D-161).
    /// Валидируется заранее и уходит в qd при первом подъёме без авто-сброса.
    pub fn hold(&self, link: &str) -> Result<()> {
        let normalized = validate_link(link)?;
        if Db::get(Table::State, PENDING, "")?.is_some_and(|current| current != normalized) {
            return Err(AppError::invalid("Уже есть ссылка qd, ожидающая импорта"));
        }
        Db::put(Table::State, PENDING, "", &normalized)
    }

    pub fn pending(&self) -> Option<String> {
        Db::get(Table::State, PENDING, "")
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn clear_pending(&self) -> Result<()> {
        Db::remove(Table::State, PENDING, "")
    }

    /// Удалить бинарь (D-161). Процесс гасим под замком жизненного цикла, чтобы параллельный
    /// опрос не успел поднять его между остановкой и удалением файла. Каталог `qd/` остаётся.
    pub async fn remove(&self) -> Result<()> {
        let guard = self.lifecycle.lock().await;
        self.shutdown_locked(&guard).await?;
        match std::fs::remove_file(Self::binary()) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(AppError::io(format!("Не удалось удалить qd: {e}")))
            }
            _ => Ok(()),
        }
    }

    /// Погасить процесс совсем: закрыть stdin — qd выходит сам, — через `STOP_GRACE` убить.
    #[cfg(all(windows, test))]
    pub async fn shutdown(&self) -> Result<()> {
        let guard = self.lifecycle.lock().await;
        self.shutdown_locked(&guard).await
    }

    async fn shutdown_locked(&self, guard: &LifecycleGuard<'_>) -> Result<()> {
        self.wanted.store(false, Ordering::Relaxed);
        self.stop_live_locked(guard).await?;
        *self.last_verified.lock().unwrap() = None;
        Ok(())
    }

    pub async fn install(&self) -> Result<String> {
        use crate::system::features::{Feature, Features};
        if !Features::has(Feature::Qd) || ASSET.is_empty() {
            return Err(AppError::invalid("qd на этой системе не поддерживается"));
        }
        let (tag, payload) =
            crate::core::release::Release::fetch(REPO, ASSET, MAX_BINARY, "qd").await?;
        let binary = extract_binary(&payload)?;

        let guard = self.lifecycle.lock().await;
        self.shutdown_locked(&guard).await?;
        self.clear_blocked();
        Paths::ensure_root()?;
        Self::repair_legacy_binary_path()?;
        let dest = Paths::qd();
        crate::atomic::AtomicFile::write(&dest, &binary)
            .map_err(|e| AppError::io(format!("Не удалось записать qd: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| AppError::io(format!("qd не стал исполняемым: {e}")))?;
        }
        Ok(tag)
    }

    /// qd подтвердил, поднят ли туннель. Применяется только к тому же поколению процесса.
    fn heard_generation(&self, generation: u64, up: bool) {
        let now = crate::stamp::Stamp::now();
        let mut updated = false;
        if let Some(held) = self.live.lock().unwrap().as_mut() {
            if held.generation == generation {
                if up && !held.connected {
                    held.started = now;
                }
                held.connected = up;
                held.verified = true;
                if up && held.privileged {
                    held.had_tunnel = true;
                }
                if !up {
                    held.started = None;
                }
                updated = true;
            }
        }
        if updated {
            *self.last_verified.lock().unwrap() = now;
        }
    }

    /// Опрос API не удался: снимаем признак подтверждённого состояния только у того же поколения.
    fn mark_unverified_generation(&self, generation: u64) {
        if let Some(held) = self.live.lock().unwrap().as_mut() {
            if held.generation == generation {
                held.verified = false;
            }
        }
    }

    /// Адрес API живого процесса, флаг привилегий и поколение.
    fn endpoint(&self) -> Option<(String, String, bool, u64)> {
        let mut live = self.live.lock().unwrap();
        if !alive(&mut live) {
            return None;
        }
        live.as_ref().map(|held| {
            (
                held.api.clone(),
                held.token.clone(),
                held.privileged,
                held.generation,
            )
        })
    }

    async fn ensure_unprivileged(&self) -> Result<(String, String, u64)> {
        let guard = self.lifecycle.lock().await;
        self.ensure_locked(&guard, false).await
    }

    async fn ensure_locked(
        &self,
        guard: &LifecycleGuard<'_>,
        need_privileged: bool,
    ) -> Result<(String, String, u64)> {
        if let Some((api, token, privileged, gen)) = self.endpoint() {
            if self
                .live
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|held| held.stdin.is_none())
            {
                return Err(AppError::invalid("Остановка qd ещё не завершена"));
            }
            if !need_privileged || privileged {
                return Ok((api, token, gen));
            }
            // Нужен туннель, а процесс работает от обычного пользователя — останавливаем перед заменой.
            self.stop_live_locked(guard).await?;
        }
        // Если туннель был запрошен (`wanted=true`), а процесс умер — не перехватываем
        // автоподъём у надзора запуском непривилегированного процесса (T-199 #6).
        if !need_privileged && self.wanted.load(Ordering::Relaxed) {
            return Err(AppError::CoreFailed {
                message: "Процесс qd завершился — идёт восстановление подключения".into(),
                log: self.log.tail(20),
            });
        }
        if !self.present() {
            return Err(AppError::invalid("qd ещё не скачан"));
        }
        // Обычный опрос и чтение API никогда не запрашивают root/pkexec, если ОС умеет
        // запускать qd от пользователя (T-199 #3, #19).
        let use_privileged = need_privileged || !Elevation::can_run_qd_unprivileged();
        if use_privileged && !Elevation::is_elevated() {
            return Err(AppError::NeedsElevation {
                message: Elevation::qd_missing(),
            });
        }
        if !need_privileged {
            if let Some(reason) = self.blocked_reason() {
                return Err(AppError::io(reason));
            }
        }
        let started = match self.spawn(use_privileged).await {
            Ok(live) => {
                self.clear_blocked();
                live
            }
            Err(err) => {
                if !need_privileged {
                    *self.blocked.lock().unwrap() =
                        Some((std::time::Instant::now(), err.to_string()));
                }
                return Err(err);
            }
        };
        let found = (
            started.api.clone(),
            started.token.clone(),
            started.generation,
        );
        *self.live.lock().unwrap() = Some(started);
        adopt_pending(&found.0, &found.1, found.2, self).await;
        Ok(found)
    }

    async fn spawn(&self, privileged: bool) -> Result<Live> {
        Paths::ensure_root()?;
        Self::repair_legacy_binary_path()?;
        std::fs::create_dir_all(Paths::qd_dir())
            .map_err(|e| AppError::io(format!("Не удалось создать папку qd: {e}")))?;

        let state_path = Paths::qd_dir().join("client.db");
        if !privileged {
            storage::ensure_writable_db(&state_path)?;
        } else {
            let binary = Paths::qd();
            if tokio::task::spawn_blocking(move || Elevation::takeover_external_qd(&binary))
                .await
                .unwrap_or(false)
            {
                self.log
                    .note("info", "остановлен сторонний клиент QuickDive");
            }
        }
        let mut command = if privileged {
            Elevation::privileged_qd(&Paths::qd(), &state_path)
        } else {
            Elevation::unprivileged_qd(&Paths::qd(), &state_path)
        };
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = CoreProcess::spawn(command, false, "qd")?;

        let mut hello = match child.stdout.take() {
            Some(out) => self.log.pump_until(out, HELLO),
            None => tokio::sync::oneshot::channel().1,
        };
        if let Some(err) = child.stderr.take() {
            self.log.pump(err);
        }
        let stdin = child.stdin.take();

        // Пока открыт системный диалог авторизации polkit (pkexec), таймер запуска не тикает.
        let pid = child.id();
        let mut waited = Duration::ZERO;
        let step = Duration::from_millis(100);
        let said = loop {
            match tokio::time::timeout(step, &mut hello).await {
                Ok(Ok(line)) => break handshake(&line),
                Ok(Err(_)) => {
                    let msg = wait_exit_status(&mut child, SPAWN_ABORT_GRACE)
                        .await
                        .and_then(Elevation::refused)
                        .unwrap_or_else(|| "qd не ответил при запуске".into());
                    break Err(msg);
                }
                Err(_) => {
                    if let Ok(Some(status)) = child.try_wait() {
                        break Err(Elevation::refused(status)
                            .unwrap_or_else(|| "qd не ответил при запуске".into()));
                    }
                    if !Elevation::waiting_for_auth(pid) {
                        waited += step;
                        if waited >= READY_TIMEOUT {
                            break Err("qd не ответил при запуске".into());
                        }
                    }
                }
            }
        };
        let (api, token) = match said {
            Ok(found) => found,
            Err(why) => {
                drop(stdin);
                let binary = Self::binary();
                let _ = tokio::task::spawn_blocking(move || {
                    if !stop_child_bounded(&mut child, privileged, SPAWN_ABORT_GRACE, &binary) {
                        // Не блокируем остановку вечным `wait`; добираем статус в фоновой нити.
                        std::thread::spawn(move || {
                            let _ = child.wait();
                        });
                    }
                })
                .await;
                return Err(AppError::CoreFailed {
                    message: why,
                    log: self.log.tail(20),
                });
            }
        };
        let generation = self.next_gen.fetch_add(1, Ordering::Relaxed);
        Ok(Live {
            child,
            stdin,
            api,
            token,
            connected: false,
            started: None,
            privileged,
            generation,
            had_tunnel: false,
            verified: false,
        })
    }

    async fn stop_live_locked(&self, _guard: &LifecycleGuard<'_>) -> Result<()> {
        let taken = self.live.lock().unwrap().take();
        let Some(mut held) = taken else {
            return Ok(());
        };
        drop(held.stdin.take());
        let binary = Self::binary();
        let was_privileged = held.privileged;
        let remaining = tokio::task::spawn_blocking(move || {
            if stop_child_bounded(&mut held.child, was_privileged, STOP_GRACE, &binary) {
                None
            } else {
                Some(held)
            }
        })
        .await
        .map_err(|e| AppError::io(format!("Остановка qd прервана: {e}")))?;

        match remaining {
            None => Ok(()),
            Some(still_alive) => {
                // Процесс не подтвердил выход: возвращаем запись, чтобы клиент не считал
                // ядро остановленным и не поднял второе ядро рядом с живым qd (T-199 #5, #7).
                let mut live = self.live.lock().unwrap();
                if live.is_none() {
                    *live = Some(still_alive);
                }
                Err(AppError::CoreFailed {
                    message: "Не удалось остановить процесс qd в отведённое время".into(),
                    log: self.log.tail(20),
                })
            }
        }
    }
}

/// На Linux нельзя считать убийство посредника подтверждением выхода самого qd.
/// Сначала ждём штатной остановки, затем просим помощник убрать оставшееся ядро.
fn stop_child_bounded(
    child: &mut Child,
    was_privileged: bool,
    grace: Duration,
    binary: &std::path::Path,
) -> bool {
    if !was_privileged || !Elevation::can_run_qd_unprivileged() {
        return CoreProcess::finish(child, grace);
    }
    if !CoreProcess::wait_exit(child, grace) {
        Elevation::sweep_qd(binary);
        return CoreProcess::wait_exit(child, SWEEP_WAIT);
    }
    true
}

/// Один запрос к API живого qd. Ответ `{success, obj, msg}` → `obj` или отказ словами qd.
async fn request(
    api: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
    timeout: Option<Duration>,
) -> Result<Value> {
    // Мимо системного прокси: в System там может стоять mihomo (GOTCHAS).
    let client = Http::direct()?;
    let url = format!("{api}{path}");
    let request = match method {
        "GET" => client.get(&url),
        "POST" => client.post(&url),
        _ => {
            return Err(AppError::invalid(format!(
                "qd: метод {method} не поддержан"
            )))
        }
    };
    let mut request = request.header("X-QD-Token", token);
    if let Some(limit) = timeout {
        request = request.timeout(limit);
    }
    if let Some(body) = body {
        request = request.json(&body);
    }
    let reply: Value = request
        .send()
        .await
        .map_err(|e| AppError::network(format!("qd не ответил: {e}")))?
        .json()
        .await
        .map_err(|e| AppError::network(format!("qd ответил не JSON: {e}")))?;
    if reply.get("success").and_then(Value::as_bool) == Some(true) {
        return Ok(reply.get("obj").cloned().unwrap_or(Value::Null));
    }
    let message = reply
        .get("msg")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .unwrap_or("qd отказал без объяснения");
    Err(AppError::invalid(message.to_string()))
}

/// Ссылка qd, ждущая его подъёма (D-161): строка в таблице состояния (D-170).
const PENDING: &str = "qd-pending";
/// Кэшированное название подписки qd (из `#label` ссылки или `about.tag`).
const LABEL: &str = "qd-label";

/// Извлечь имя подписки из фрагмента `#label` ссылки `qd://...#label`.
pub fn label_from_link(link: &str) -> Option<String> {
    let (_, raw) = link.trim().split_once('#')?;
    let decoded = percent_decode(raw);
    let clean = decoded.trim();
    (!clean.is_empty()).then(|| clean.to_string())
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Импортировать ссылку в qd **без** автоматического сброса (T-199 #8, D-206):
/// если подписка уже занята, возвращаем понятный отказ и не трогаем текущие данные qd.
async fn import_link_only(api: &str, token: &str, link: &str) -> Result<Value> {
    let body = serde_json::json!({ "uri": link.trim() });
    let obj = match request(api, token, "POST", "/client/api/import", Some(body), None).await {
        Ok(obj) => obj,
        Err(err) if contract::is_subscription_in_use(&err) => {
            return Err(contract::subscription_in_use_error());
        }
        Err(err) => return Err(err),
    };
    let _ = request(
        api,
        token,
        "POST",
        "/client/api/subscription/refresh",
        None,
        None,
    )
    .await;
    Ok(obj)
}

/// Отдать qd ссылку, которая ждала его подъёма — без авто-сброса. Если ссылка невалидна
/// или подписка в qd уже занята, устаревший `pending` очищается, а кэш метки синхронизируется
/// с фактической подпиской qd (T-199 #8).
async fn adopt_pending(api: &str, token: &str, gen: u64, qd: &Qd) {
    let Some(link) = qd.pending() else {
        return;
    };
    let normalized = match validate_link(&link) {
        Ok(valid) => valid,
        Err(err) => {
            if let Err(e) = qd.clear_pending() {
                qd.log.note("warning", &e.to_string());
            }
            qd.log
                .note("warning", &format!("отложенная ссылка qd отклонена: {err}"));
            return;
        }
    };
    match import_link_only(api, token, &normalized).await {
        Ok(obj) => {
            if let Err(e) = qd.clear_pending() {
                qd.log.note("warning", &e.to_string());
            }
            if let Some(up) = obj.get("connected").and_then(Value::as_bool) {
                qd.heard_generation(gen, up);
            }
            if let Some(label) = label_from_link(&normalized) {
                qd.set_label(Some(&label));
            }
            sync_label_from_about(api, token, qd).await;
        }
        Err(err @ AppError::Invalid(_)) => {
            // Устаревшая отложенная ссылка (например, подписка уже занята): сбрасывать
            // существующую подписку нельзя, убираем pending и возвращаем фактическую метку.
            if let Err(e) = qd.clear_pending() {
                qd.log.note("warning", &e.to_string());
            }
            qd.log.note(
                "warning",
                &format!("отложенная ссылка qd не применена: {err}"),
            );
            sync_label_from_about(api, token, qd).await;
        }
        Err(err) => {
            qd.log.note(
                "warning",
                &format!("отложенная ссылка qd не отправлена: {err}"),
            );
        }
    }
}

async fn sync_label_from_about(api: &str, token: &str, qd: &Qd) {
    if let Ok(about) = request(api, token, "GET", "/client/api/about", None, None).await {
        let tag = about.get("tag").and_then(Value::as_str);
        qd.set_label(tag);
    }
}

#[cfg(windows)]
fn extract_binary(payload: &[u8]) -> Result<Vec<u8>> {
    if !payload.starts_with(b"MZ") {
        return Err(AppError::invalid(
            "Скачанный qd не похож на программу Windows",
        ));
    }
    Ok(payload.to_vec())
}

#[cfg(target_os = "linux")]
fn extract_binary(payload: &[u8]) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut tar = Vec::new();
    flate2::read::GzDecoder::new(payload)
        .take(MAX_EXTRACTED + 1)
        .read_to_end(&mut tar)
        .map_err(|e| AppError::invalid(format!("Архив qd не распаковался: {e}")))?;
    if tar.is_empty() || tar.len() as u64 > MAX_EXTRACTED {
        return Err(AppError::invalid("Архив qd имеет неожиданный размер"));
    }
    let binary = extract_tar_member(&tar, "qd-client")
        .ok_or_else(|| AppError::invalid("В архиве qd не найден бинарь qd-client"))?;
    if !binary.starts_with(b"\x7fELF") {
        return Err(AppError::invalid("В архиве qd файл без заголовка ELF"));
    }
    Ok(binary)
}

#[cfg(not(any(windows, target_os = "linux")))]
fn extract_binary(_payload: &[u8]) -> Result<Vec<u8>> {
    Err(AppError::invalid("qd на этой системе не поддерживается"))
}

/// Извлечь файл с именем `target` (или `<dir>/<target>`) из POSIX ustar/tar-потока.
#[cfg(target_os = "linux")]
fn extract_tar_member(tar: &[u8], target: &str) -> Option<Vec<u8>> {
    let mut offset = 0usize;
    let mut gnu_long_name: Option<String> = None;
    while offset + 512 <= tar.len() {
        let header = &tar[offset..offset + 512];
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let typeflag = header[156];
        let size = parse_tar_octal(&header[124..136])?;
        let data_start = offset + 512;
        let data_end = data_start.checked_add(size)?;
        if data_end > tar.len() {
            return None;
        }
        let padded = (size + 511) & !511;
        let next = data_start.checked_add(padded)?;

        if typeflag == b'L' {
            let raw = &tar[data_start..data_end];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            gnu_long_name = Some(String::from_utf8_lossy(&raw[..end]).into_owned());
            offset = next;
            continue;
        }

        let name = if let Some(long) = gnu_long_name.take() {
            long
        } else {
            let base = cstr(&header[0..100]);
            let prefix = cstr(&header[345..500]);
            if prefix.is_empty() {
                base
            } else {
                format!("{prefix}/{base}")
            }
        };

        let is_file = matches!(typeflag, 0 | b'0');
        let matches_name = name == target || name.ends_with(&format!("/{target}"));
        if is_file && matches_name {
            return Some(tar[data_start..data_end].to_vec());
        }
        offset = next;
    }
    None
}

#[cfg(target_os = "linux")]
fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[cfg(target_os = "linux")]
fn parse_tar_octal(bytes: &[u8]) -> Option<usize> {
    let text = cstr(bytes);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Some(0);
    }
    usize::from_str_radix(trimmed, 8).ok()
}

/// Жив ли процесс; мёртвый заодно забываем.
fn alive(live: &mut Option<Live>) -> bool {
    let alive = live
        .as_mut()
        .is_some_and(|held| matches!(held.child.try_wait(), Ok(None)));
    if !alive {
        *live = None;
    }
    alive
}

/// Строка рукопожатия → адрес API и токен, или причина, по которой qd не встал.
/// `{"qdEmbedded":{"api":…,"token":…}}` либо `{"qdEmbedded":{"error":…}}`.
fn handshake(line: &str) -> std::result::Result<(String, String), String> {
    handshake_with(line, Elevation::qd_already_running_hint)
}

fn handshake_with(
    line: &str,
    already_running_hint: impl FnOnce() -> String,
) -> std::result::Result<(String, String), String> {
    let said = serde_json::from_str::<Value>(line)
        .ok()
        .and_then(|value| value.get("qdEmbedded").cloned())
        .unwrap_or(Value::Null);
    if let Some(why) = said.get("error").and_then(Value::as_str) {
        if why
            .to_ascii_lowercase()
            .contains("another qd client is already running")
        {
            return Err(already_running_hint());
        }
        return Err(format!("qd не запустился: {why}"));
    }
    let field = |name: &str| {
        said.get(name)
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
            .map(str::to_string)
    };
    match (field("api"), field("token")) {
        (Some(api), Some(token)) => Ok((api, token)),
        _ => Err("qd прислал неполные данные запуска".into()),
    }
}

/// Дождаться кода завершения дочернего процесса после закрытия stdout: `--helper-proxy`
/// может закрыть дескриптор на долю миллисекунды раньше, чем ядро отдаст его exit status.
async fn wait_exit_status(child: &mut Child, limit: Duration) -> Option<std::process::ExitStatus> {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;

    #[cfg(unix)]
    fn dummy_child() -> Child {
        std::process::Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    #[cfg(windows)]
    fn dummy_child() -> Child {
        std::process::Command::new(r"C:\Windows\System32\PING.EXE")
            .args(["-n", "30", "127.0.0.1"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    fn attach_live(
        qd: &Qd,
        api: String,
        privileged: bool,
        connected: bool,
        had_tunnel: bool,
        verified: bool,
    ) -> u64 {
        let mut child = dummy_child();
        let stdin = child.stdin.take();
        let gen = qd.next_gen.fetch_add(1, Ordering::Relaxed);
        *qd.live.lock().unwrap() = Some(Live {
            child,
            stdin,
            api,
            token: "test-token".into(),
            connected,
            started: connected.then_some(1000),
            privileged,
            generation: gen,
            had_tunnel,
            verified,
        });
        gen
    }

    fn kill_live(qd: &Qd) {
        if let Some(mut held) = qd.live.lock().unwrap().take() {
            drop(held.stdin.take());
            let _ = held.child.kill();
            let _ = held.child.wait();
        }
    }

    type ApiCalls = Arc<Mutex<Vec<(String, String)>>>;

    /// Миниатюрный локальный HTTP-сервер, имитирующий API qd на петле (без сети).
    fn spawn_mock_qd(
        handler: impl Fn(&str, &str, &str) -> String + Send + Sync + 'static,
    ) -> (String, ApiCalls) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let seen = calls.clone();
        let handler = Arc::new(handler);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut buf = [0u8; 8192];
                let Ok(n) = stream.read(&mut buf) else {
                    continue;
                };
                if n == 0 {
                    continue;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let first = raw.lines().next().unwrap_or_default();
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let path = parts.next().unwrap_or_default().to_string();
                let body = raw
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b)
                    .unwrap_or_default();
                seen.lock().unwrap().push((method.clone(), path.clone()));
                let payload = handler(&method, &path, body);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        (format!("http://{addr}"), calls)
    }

    #[test]
    fn the_handshake_gives_the_api_or_the_reason() {
        assert_eq!(
            handshake(r#"{"qdEmbedded":{"api":"http://127.0.0.1:5000","token":"t"}}"#),
            Ok(("http://127.0.0.1:5000".into(), "t".into()))
        );
        assert_eq!(
            handshake(r#"{"qdEmbedded":{"error":"another client runs"}}"#),
            Err("qd не запустился: another client runs".into())
        );
        assert_eq!(
            handshake_with(
                r#"{"qdEmbedded":{"error":"another qd client is already running on this machine"}}"#,
                || "hint".into()
            ),
            Err("hint".into())
        );
        assert!(handshake(r#"{"qdEmbedded":{"api":"http://x"}}"#).is_err());
        assert!(handshake("garbage").is_err());
    }

    #[test]
    fn extracts_label_from_qd_link_fragment() {
        assert_eq!(
            label_from_link("qd://abc@example.com:443?k=123#rityak").as_deref(),
            Some("rityak")
        );
        assert_eq!(
            label_from_link("qd://abc@example.com:443#My%20Sub").as_deref(),
            Some("My Sub")
        );
        assert_eq!(label_from_link("qd://abc@example.com:443"), None);
        assert_eq!(label_from_link("qd://abc@example.com:443#"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn extracts_qd_client_elf_from_tar_gz() {
        use std::io::Write;
        let mut tar = Vec::new();
        let make_header = |name: &str, size: usize, kind: u8| {
            let mut h = [0u8; 512];
            h[..name.len()].copy_from_slice(name.as_bytes());
            let sz = format!("{size:011o}\0");
            h[124..136].copy_from_slice(sz.as_bytes());
            h[156] = kind;
            h
        };
        let other = b"#!/bin/sh\necho hi\n";
        tar.extend_from_slice(&make_header("qd-client/install.sh", other.len(), b'0'));
        tar.extend_from_slice(other);
        tar.resize((tar.len() + 511) & !511, 0);

        let elf = b"\x7fELF-fake-qd-client";
        tar.extend_from_slice(&make_header("qd-client/qd-client", elf.len(), b'0'));
        tar.extend_from_slice(elf);
        tar.resize((tar.len() + 511) & !511, 0);
        tar.extend_from_slice(&[0u8; 1024]);

        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar).unwrap();
        let archive = gz.finish().unwrap();

        assert_eq!(extract_binary(&archive).unwrap(), elf);
        assert!(extract_binary(b"not a gzip").is_err());
    }

    /// Туннель упал, привилегированный процесс с поднятым ранее туннелем жив — qd поднимает
    /// его сам (D-057). Умер процесс — это падение. Свежий непривилегированный процесс API
    /// не маскирует падение (T-199 #6).
    #[test]
    fn recovering_distinguishes_tunnel_drop_from_process_crash_and_fresh_api_process() {
        let qd = Qd::new();
        qd.wanted.store(true, Ordering::Relaxed);

        // 1. Привилегированный процесс, уже державший туннель, потерял туннель без смерти.
        attach_live(&qd, String::new(), true, false, true, true);
        let lost = qd.status();
        assert!(
            !lost.on && lost.recovering && lost.wanted,
            "привилегированный процесс с had_tunnel жив — туннель вернёт сам qd"
        );

        // 2. Процесс умер — recovering=false, надзор обязан восстановить.
        kill_live(&qd);
        let dead = qd.status();
        assert!(
            dead.wanted && !dead.on && !dead.recovering,
            "процесс умер — это падение"
        );

        // 3. Свежий непривилегированный процесс API не должен маскировать падение (T-199 #6).
        attach_live(&qd, String::new(), false, false, false, true);
        let fresh_api = qd.status();
        assert!(
            fresh_api.wanted && !fresh_api.on && !fresh_api.recovering,
            "непривилегированный процесс без туннеля не считается recovering"
        );
        kill_live(&qd);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn privileged_timeout_is_not_reported_as_success_by_killing_the_proxy() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let stopped = stop_child_bounded(
            &mut child,
            true,
            Duration::ZERO,
            std::path::Path::new("mock-proxy"),
        );
        let _ = child.kill();
        let _ = child.wait();
        assert!(!stopped);
    }

    /// Регрессия Windows CI (E0063): проверяет те же поля `Live` на Windows.
    #[cfg(windows)]
    #[test]
    fn a_live_qd_without_a_tunnel_is_recovering_and_a_dead_one_is_not() {
        let qd = Qd::new();
        qd.wanted.store(true, Ordering::Relaxed);
        let mut child = dummy_child();
        let stdin = child.stdin.take();
        *qd.live.lock().unwrap() = Some(Live {
            child,
            stdin,
            api: String::new(),
            token: String::new(),
            connected: false,
            started: None,
            privileged: true,
            generation: 1,
            had_tunnel: true,
            verified: true,
        });
        let lost = qd.status();
        assert!(
            !lost.on && lost.recovering,
            "процесс жив — туннель вернёт сам qd"
        );

        let mut held = qd.live.lock().unwrap().take().unwrap();
        held.child.kill().unwrap();
        held.child.wait().unwrap();
        *qd.live.lock().unwrap() = Some(held);
        let dead = qd.status();
        assert!(
            dead.wanted && !dead.on && !dead.recovering,
            "процесс умер — это падение"
        );
    }

    /// T-199 #6: если процесс qd умер при `wanted=true`, фоновый опрос `poll_state`
    /// не запускает новый непривилегированный процесс — отдаёт восстановление надзору.
    #[tokio::test]
    async fn poll_does_not_spawn_unprivileged_when_wanted_process_crashed() {
        let qd = Qd::new();
        qd.wanted.store(true, Ordering::Relaxed);
        let err = qd.poll_state().await.unwrap_err();
        assert!(err.to_string().contains("восстановление"));
        assert!(!qd.running());
        let st = qd.status();
        assert!(st.wanted && !st.on && !st.recovering);
    }

    /// T-199 #3: отключение гасит живой процесс qd, чтобы права не сохранялись без туннеля.
    #[tokio::test]
    async fn disconnect_stops_the_live_process() {
        let (api, calls) = spawn_mock_qd(|_, path, _| match path {
            "/client/api/disconnect" => r#"{"success":true,"obj":{"connected":false}}"#.into(),
            _ => r#"{"success":true,"obj":{}}"#.into(),
        });
        let qd = Qd::new();
        qd.wanted.store(true, Ordering::Relaxed);
        attach_live(&qd, api, false, true, true, true);

        qd.disconnect().await.unwrap();

        assert!(
            !qd.running(),
            "после отключения процесс qd должен быть остановлен"
        );
        let st = qd.status();
        assert!(!st.wanted && !st.on && !st.recovering);
        assert!(calls
            .lock()
            .unwrap()
            .iter()
            .any(|(m, p)| m == "POST" && p == "/client/api/disconnect"));
    }

    /// T-199 #13: при ошибке опроса `on` сбрасывается (не смешиваем ошибку с «Подключён»),
    /// `last_verified` сохраняется, а успешный повторный опрос возвращает `on=true`.
    /// Устаревшая ошибка от прежнего поколения не портит новое поколение.
    #[tokio::test]
    async fn poll_failure_drops_verified_connected_and_recovers_on_next_ok() {
        let fail_flag = Arc::new(AtomicBool::new(false));
        let fail_copy = fail_flag.clone();
        let (api, _) = spawn_mock_qd(move |_, path, _| {
            if path == "/client/api/state" && fail_copy.load(Ordering::Relaxed) {
                r#"{"success":false,"msg":"API timeout"}"#.into()
            } else {
                r#"{"success":true,"obj":{"connected":true}}"#.into()
            }
        });
        let qd = Qd::new();
        qd.wanted.store(true, Ordering::Relaxed);
        let gen1 = attach_live(&qd, api, true, true, true, true);

        // 1. Успешный опрос подтверждает состояние.
        qd.poll_state().await.unwrap();
        let ok_status = qd.status();
        assert!(ok_status.on && ok_status.wanted && !ok_status.recovering);
        assert!(ok_status.last_verified.is_some());

        // 2. Ошибка опроса снимает `on`, но сохраняет `wanted`, `last_verified` и `recovering`.
        fail_flag.store(true, Ordering::Relaxed);
        assert!(qd.poll_state().await.is_err());
        let bad_status = qd.status();
        assert!(
            !bad_status.on && bad_status.wanted && bad_status.recovering,
            "при ошибке опроса нельзя рапортовать подтверждённый on=true"
        );
        assert!(bad_status.last_verified.is_some());

        // 3. Повторный успешный опрос возвращает `on=true`.
        fail_flag.store(false, Ordering::Relaxed);
        qd.poll_state().await.unwrap();
        let recovered = qd.status();
        assert!(recovered.on && !recovered.recovering);

        // 4. Устаревшее поколение не портит текущее.
        qd.mark_unverified_generation(gen1 + 999);
        assert!(qd.status().on);
        kill_live(&qd);
    }

    /// T-199 #8: при занятой подписке `import_uri` НЕ вызывает `/client/api/reset`
    /// и возвращает понятный отказ.
    #[tokio::test]
    async fn import_refuses_without_auto_reset_when_subscription_is_in_use() {
        let _sandbox = crate::paths::Sandbox::new("qd-no-auto-reset");
        let (api, calls) = spawn_mock_qd(|_, path, _| {
            match path {
            "/client/api/import" => {
                r#"{"success":false,"msg":"a subscription is already in use: reset the client before adding another one"}"#.into()
            }
            _ => r#"{"success":true,"obj":{}}"#.into(),
        }
        });
        let qd = Qd::new();
        qd.set_label(Some("Existing"));
        attach_live(&qd, api, false, false, false, true);

        let err = qd
            .import_uri("qd://newkey@example.com:443#NewLabel")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("уже добавлена подписка"));
        assert!(
            !calls
                .lock()
                .unwrap()
                .iter()
                .any(|(_, p)| p == "/client/api/reset"),
            "автоматический reset при занятой подписке запрещён"
        );
        assert_eq!(qd.label().as_deref(), Some("Existing"));
        kill_live(&qd);
    }

    /// T-199 #8: отложенная ссылка при занятой подписке не вызывает reset, очищает
    /// устаревший `pending` и синхронизирует метку из `/client/api/about`.
    #[tokio::test]
    async fn adopt_pending_clears_stale_link_without_reset_on_conflict() {
        let _sandbox = crate::paths::Sandbox::new("qd-pending-conflict");
        let (api, calls) = spawn_mock_qd(|_, path, _| {
            match path {
            "/client/api/import" => {
                r#"{"success":false,"msg":"a subscription is already in use: reset the client before adding another one"}"#.into()
            }
            "/client/api/about" => r#"{"success":true,"obj":{"tag":"ActualSub"}}"#.into(),
            _ => r#"{"success":true,"obj":{}}"#.into(),
        }
        });
        let qd = Qd::new();
        qd.hold("qd://pendingkey@example.com:443#PendingSub")
            .unwrap();
        assert!(qd.pending().is_some());

        adopt_pending(&api, "tok", 1, &qd).await;

        assert!(
            !calls
                .lock()
                .unwrap()
                .iter()
                .any(|(_, p)| p == "/client/api/reset"),
            "adopt_pending не вправе выполнять авто-reset"
        );
        assert_eq!(qd.pending(), None, "устаревший pending должен быть очищен");
        assert_eq!(
            qd.label().as_deref(),
            Some("ActualSub"),
            "метка должна отражать фактическую подписку qd"
        );
    }

    #[test]
    fn pending_does_not_replace_subscription_or_another_pending_link() {
        let _sandbox = crate::paths::Sandbox::new("qd-pending-label");
        let qd = Qd::new();
        qd.set_label(Some("Stored"));
        qd.hold("qd://k@example.com#First").unwrap();
        assert!(qd.hold("qd://k@example.com#Second").is_err());
        assert_eq!(qd.label().as_deref(), Some("First"));
        qd.clear_pending().unwrap();
        assert_eq!(qd.label().as_deref(), Some("Stored"));
    }

    /// T-199 #8: явный `reset(true)` синхронизирует `wanted`, метку, `pending` и состояние.
    #[tokio::test]
    async fn explicit_reset_syncs_wanted_label_and_pending() {
        let _sandbox = crate::paths::Sandbox::new("qd-explicit-reset");
        let (api, calls) = spawn_mock_qd(|_, path, _| match path {
            "/client/api/reset" => {
                r#"{"success":true,"obj":{"imported":false,"connected":false}}"#.into()
            }
            _ => r#"{"success":true,"obj":{}}"#.into(),
        });
        let qd = Qd::new();
        qd.wanted.store(true, Ordering::Relaxed);
        qd.hold("qd://k@example.com:443#Sub").unwrap();
        attach_live(&qd, api, true, true, true, true);

        let reply = qd.reset(true).await.unwrap();
        assert_eq!(reply["imported"], false);
        assert!(!qd.status().wanted);
        assert!(!qd.status().on);
        assert_eq!(qd.label(), None);
        assert_eq!(qd.pending(), None);
        if Elevation::can_run_qd_unprivileged() {
            assert!(
                !qd.running(),
                "привилегированный процесс должен быть остановлен после reset(true)"
            );
        }
        assert!(calls
            .lock()
            .unwrap()
            .iter()
            .any(|(m, p)| m == "POST" && p == "/client/api/reset"));
        kill_live(&qd);
    }
}
