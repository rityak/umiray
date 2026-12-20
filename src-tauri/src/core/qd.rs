//! Ядро qd (github.com/jaywehosl/qd): процесс, его рукопожатие и прокси к локальному API,
//! плюс доставка бинаря. Устройство процесса и API — QD.md.

mod contract;
mod rulesfile;
mod storage;

use std::process::{Child, ChildStdin, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub use contract::{classify_call, validate_link, QdRoute};
pub use rulesfile::{
    current_qd_os, diff_routing, read_qdr_file, validate_qdr, NormalizedRouting, RulesDiff,
};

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
const PENDING_RETRY_COOLDOWN: Duration = Duration::from_secs(8);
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

/// Нейтральная причина конфликта или отказа отложенной ссылки `qd://` (P2 #6).
/// Реальные метки подписок передаются отдельными полями и скрываются в UI при `hidden=true`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum PendingConflictReason {
    AlreadySubscribed,
    InvalidLink,
    Rejected,
}

/// Конфликт или отказ при применении отложенной ссылки `qd://` (P1 #5, P2 #6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingConflict {
    pub reason: PendingConflictReason,
    pub existing_label: Option<String>,
    pub pending_label: Option<String>,
    /// Нейтральное пояснение без меток подписок и без секретов `qd://`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub replaceable: bool,
}

impl PendingConflict {
    /// Нейтральный текст ошибки для Rust/API без раскрытия меток подписок (P2 #6).
    pub fn neutral_error(&self) -> String {
        match self.reason {
            PendingConflictReason::AlreadySubscribed => {
                "В qd уже используется другая подписка. Выберите, оставить её или заменить новой ссылкой."
                    .into()
            }
            PendingConflictReason::InvalidLink => match &self.detail {
                Some(detail) => format!("Отложенная ссылка qd отклонена: {detail}"),
                None => "Отложенная ссылка qd отклонена".into(),
            },
            PendingConflictReason::Rejected => match &self.detail {
                Some(detail) => format!("Отложенная ссылка qd не применена: {detail}"),
                None => "Отложенная ссылка qd не применена".into(),
            },
        }
    }
}

/// Результат импорта файла `.qdr` с предварительной проверкой и обнаружением частичной записи (P1 #2, P2 #4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RulesImportOutcome {
    pub rules: usize,
    pub partial: bool,
    pub diffs: Vec<RulesDiff>,
    pub can_restore: bool,
    pub error: Option<String>,
}

/// Постоянная резервная копия маршрутов `.qdr`, хранимая в `umiray.db` (P2 #4).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredRulesBackup {
    code: String,
    expected: NormalizedRouting,
    subscription_fingerprint: String,
    partial_pending: bool,
}

pub struct Qd {
    /// Один переход жизненного цикла процесса за раз: охватывает запуск, смену прав,
    /// подключение/отключение, сброс, остановку, удаление и замену бинаря.
    lifecycle: tokio::sync::Mutex<()>,
    /// Последовательный доступ к чтению/записи/импорту/восстановлению маршрутов qd (P1 #3).
    routing_lock: tokio::sync::Mutex<()>,
    live: Mutex<Option<Live>>,
    /// Последняя ошибка запуска процесса: не даёт фоновому опросу `qd_status` каждые 1.5 с
    /// бесконечно повторять падающий запуск. Сбрасывается явным действием.
    blocked: Mutex<Option<(Instant, String)>>,
    /// Время последнего подтверждённого ответа API (сохраняется при обрыве, пока `wanted`).
    last_verified: Mutex<Option<u64>>,
    /// Неразрешённый конфликт/отказ отложенной ссылки `qd://` (P1 #5, P2 #6).
    pending_conflict: Mutex<Option<PendingConflict>>,
    /// Пауза между автоматическими повторами отложенного импорта при временной ошибке.
    pending_retry_after: Mutex<Option<Instant>>,
    /// Срок актуальности последнего обновления приватного `/etc/hosts` для QD (T-216).
    hosts_sync: Mutex<Option<(Instant, Vec<String>)>>,
    log: LogRing,
    wanted: AtomicBool,
    ever_started: AtomicBool,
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
            routing_lock: tokio::sync::Mutex::new(()),
            live: Mutex::new(None),
            blocked: Mutex::new(None),
            last_verified: Mutex::new(None),
            pending_conflict: Mutex::new(None),
            pending_retry_after: Mutex::new(None),
            hosts_sync: Mutex::new(None),
            log: LogRing::default(),
            wanted: AtomicBool::new(false),
            ever_started: AtomicBool::new(false),
            next_gen: AtomicU64::new(1),
        }
    }

    /// Запускался ли встроенный процесс QD в этой сессии приложения.
    pub fn was_ever_started(&self) -> bool {
        self.ever_started.load(Ordering::Relaxed)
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

    /// PID собственного живого дочернего процесса qd (если запущен).
    pub fn pid(&self) -> Option<u32> {
        let mut live = self.live.lock().unwrap();
        if !alive(&mut live) {
            return None;
        }
        live.as_ref().map(|held| held.child.id())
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

    /// Действующие доменные имена входных узлов и подписки из `client.db` + отложенной ссылки.
    pub fn entry_domains(&self) -> Vec<String> {
        let mut domains = storage::read_entry_domains(&Paths::qd_dir().join("client.db"));
        if let Some(pending) = self.pending() {
            for host in storage::extract_domains_from_uri(&pending) {
                let clean = host.trim().to_ascii_lowercase();
                if !clean.is_empty()
                    && clean != "localhost"
                    && clean.parse::<std::net::IpAddr>().is_err()
                    && !domains.contains(&clean)
                {
                    domains.push(clean);
                }
            }
        }
        domains.sort();
        domains.dedup();
        domains
    }

    /// Есть ли сохранённая база подписки QD или отложенная ссылка (для T-218).
    pub fn has_saved_config(&self) -> bool {
        if self.pending().is_some() {
            return true;
        }
        !storage::read_entry_domains(&Paths::qd_dir().join("client.db")).is_empty()
            || self.label().is_some()
            || Paths::qd_dir().join("client.db").is_file()
    }

    /// Разрешить домены входных узлов QD через `ServiceNetwork` и обновить приватный
    /// `/etc/hosts` встроенного QD (T-216). Без адресов и доменов в журнале.
    pub async fn sync_private_hosts(&self, force: bool) -> Result<()> {
        let domains = self.entry_domains();
        if domains.is_empty() {
            return Ok(());
        }
        if !force {
            let cached = self.hosts_sync.lock().unwrap();
            if let Some((expires_at, prev_domains)) = cached.as_ref() {
                if *expires_at > Instant::now() && *prev_domains == domains {
                    return Ok(());
                }
            }
        }
        let began = Instant::now();
        match crate::system::service_net::ServiceNetwork::prepare_qd_hosts(&domains).await {
            Ok((resolved_domains, total_ips, ttl_secs)) => {
                let valid_for = Duration::from_secs(u64::from(ttl_secs.clamp(30, 3600)));
                *self.hosts_sync.lock().unwrap() = Some((Instant::now() + valid_for, domains));
                let line = format!(
                    "qd-dns · {} мс · ок (доменов: {resolved_domains}, адресов: {total_ips}, ttl: {ttl_secs} с)",
                    began.elapsed().as_millis()
                );
                eprintln!("{line}");
                self.log.note("info", &line);
                Ok(())
            }
            Err(why) => {
                let line = format!(
                    "qd-dns · {} мс · отказ — {why}",
                    began.elapsed().as_millis()
                );
                eprintln!("{line}");
                self.log.note("warning", &line);
                Err(why)
            }
        }
    }

    /// Гарантировать, что процесс qd запущен с правами, нужными для поднятия туннеля.
    pub async fn ensure_privileged(&self) -> Result<()> {
        if let Some(conflict) = self.pending_conflict() {
            return Err(AppError::invalid(conflict.neutral_error()));
        }
        self.clear_blocked();
        let guard = self.lifecycle.lock().await;
        self.ensure_locked(&guard, true, true).await.map(drop)
    }

    /// Поднять туннель: процесс с правами, потом `connect`. Состояние после —
    /// из ответа qd, а не из нашего желания. При отказе привилегированный процесс
    /// на Linux не остаётся работать в фоне (T-199 #3).
    pub async fn connect(&self) -> Result<()> {
        if let Some(conflict) = self.pending_conflict() {
            return Err(AppError::invalid(conflict.neutral_error()));
        }
        self.clear_blocked();
        let guard = self.lifecycle.lock().await;
        let (api, token, gen) = self.ensure_locked(&guard, true, true).await?;
        let outcome = async {
            if let Some(conflict) = self.pending_conflict() {
                return Err(AppError::invalid(conflict.neutral_error()));
            }
            if self.pending().is_some() {
                adopt_pending(&api, &token, gen, self, true).await?;
            }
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
            #[cfg(target_os = "linux")]
            if !wait_for_qd0_up(Duration::from_secs(3)).await {
                self.heard_generation(gen, false);
                return Err(AppError::CoreFailed {
                    message: "qd сообщил о подключении, но интерфейс qd0 не поднялся".into(),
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
    /// Операции с `/client/api/routing` сериализуются через `routing_lock`, чтобы GET и POST
    /// не пересекались с импортом и восстановлением `.qdr` (P1 #3).
    pub async fn call_api(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
        let _routing = if path.starts_with("/client/api/routing") {
            Some(self.routing_lock.lock().await)
        } else {
            None
        };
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

    pub fn pending_conflict(&self) -> Option<PendingConflict> {
        self.pending_conflict.lock().unwrap().clone()
    }

    pub fn has_rules_backup(&self) -> bool {
        load_rules_backup().is_some_and(|b| b.partial_pending)
    }

    /// Явный отказ пользователя от сохранённой резервной копии маршрутов `.qdr` (P2 #4).
    pub fn dismiss_rules_backup(&self) -> Result<()> {
        clear_rules_backup()
    }

    /// Проверяет, вызвана ли ошибка конфликтом со сторонним клиентом qd (P1 #4).
    pub fn is_external_conflict(err: &AppError) -> bool {
        let text = err.to_string();
        text == Elevation::qd_already_running_hint()
            || text.contains("другой клиент qd")
            || text.contains("qd-client.service")
    }

    /// Узнать из уже запущенного процесса qd, записана ли в базе подписка (без нового запуска).
    pub async fn has_imported_subscription(&self) -> Option<bool> {
        let (api, token, _, _) = self.endpoint()?;
        let state = request(
            &api,
            &token,
            "GET",
            "/client/api/state",
            None,
            Some(STATE_TIMEOUT),
        )
        .await
        .ok()?;
        state.get("imported").and_then(Value::as_bool)
    }

    pub async fn export_rules(&self) -> Result<Value> {
        self.call_api("GET", "/client/api/routing/export", None)
            .await
    }

    /// Безопасный импорт файла `.qdr` (P1 #2, P1 #3, P2 #4):
    /// 1. Проверяет формат, лимиты, ОС, нормализованные домены и роли всех секций до любых запросов.
    /// 2. Сохраняет проверенный штатный экспорт в `umiray.db` (с отпечатком текущей подписки);
    ///    если экспорт пуст, повреждён или не сохранился — останавливает импорт до POST.
    /// 3. Не перезаписывает уже ожидающую рабочую копию после прежней частичной ошибки.
    /// 4. При отказе сравнивает состояние по целям и ролям и сохраняет копию для восстановления.
    pub async fn import_rules_safe(&self, code: &str) -> Result<RulesImportOutcome> {
        validate_qdr(code, current_qd_os())?;
        let _routing = self.routing_lock.lock().await;
        let (api, token, _gen) = self.ensure_unprivileged().await?;
        let fingerprint = subscription_fingerprint(&api, &token).await?;
        let before_routing =
            request(&api, &token, "GET", "/client/api/routing", None, None).await?;

        // Не затираем единственную рабочую копию, если предыдущий импорт завершился частично.
        let existing_pending = load_rules_backup()
            .filter(|b| b.partial_pending && b.subscription_fingerprint == fingerprint);
        let prepared_backup = if let Some(existing) = existing_pending {
            existing
        } else {
            let exported = request(
                &api,
                &token,
                "GET",
                "/client/api/routing/export",
                None,
                None,
            )
            .await?;
            let backup_code = exported
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim()
                .to_string();
            if backup_code.is_empty() || validate_qdr(&backup_code, current_qd_os()).is_err() {
                return Err(AppError::invalid(
                    "Не удалось получить корректную резервную копию текущих маршрутов перед импортом — импорт отменён",
                ));
            }
            let fresh = StoredRulesBackup {
                code: backup_code,
                expected: NormalizedRouting::from_view(&before_routing),
                subscription_fingerprint: fingerprint,
                partial_pending: false,
            };
            save_rules_backup(&fresh)?;
            fresh
        };
        let had_pending_backup = prepared_backup.partial_pending;

        match request(
            &api,
            &token,
            "POST",
            "/client/api/routing/import",
            Some(serde_json::json!({ "code": code })),
            None,
        )
        .await
        {
            Ok(obj) => {
                let _ = clear_rules_backup();
                let rules = obj.get("rules").and_then(Value::as_u64).unwrap_or(0) as usize;
                Ok(RulesImportOutcome {
                    rules,
                    partial: false,
                    diffs: Vec::new(),
                    can_restore: false,
                    error: None,
                })
            }
            Err(err) => {
                let err_text = sanitize_qd_text(&err.to_string());
                match request(&api, &token, "GET", "/client/api/routing", None, None).await {
                    Ok(after_routing) => {
                        let diffs = diff_routing(&before_routing, &after_routing);
                        if diffs.is_empty() && !had_pending_backup {
                            let _ = clear_rules_backup();
                            Err(err)
                        } else {
                            let mut pending_backup = prepared_backup;
                            pending_backup.partial_pending = true;
                            let persisted = save_rules_backup(&pending_backup).is_ok();
                            Ok(RulesImportOutcome {
                                rules: 0,
                                partial: true,
                                diffs,
                                can_restore: persisted || had_pending_backup,
                                error: Some(err_text),
                            })
                        }
                    }
                    Err(_) => {
                        let mut pending_backup = prepared_backup;
                        pending_backup.partial_pending = true;
                        let persisted = save_rules_backup(&pending_backup).is_ok();
                        Ok(RulesImportOutcome {
                            rules: 0,
                            partial: true,
                            diffs: vec![RulesDiff::VerifyFailed],
                            can_restore: persisted || had_pending_backup,
                            error: Some(err_text),
                        })
                    }
                }
            }
        }
    }

    /// Восстановить маршруты из постоянной резервной копии в `umiray.db` (P2 #4).
    /// Проверяет совпадение подписки до записи и подтверждает восстановленные маршруты
    /// повторным `GET /client/api/routing` по MATCH, целям и ролям до удаления копии.
    pub async fn restore_rules_backup(&self) -> Result<Value> {
        let _routing = self.routing_lock.lock().await;
        let backup = load_rules_backup()
            .filter(|b| b.partial_pending)
            .ok_or_else(|| AppError::invalid("Нет сохранённой резервной копии маршрутов qd"))?;
        validate_qdr(&backup.code, current_qd_os()).map_err(|_| {
            AppError::invalid("Сохранённая резервная копия маршрутов qd повреждена")
        })?;
        let (api, token, _gen) = self.ensure_unprivileged().await?;
        let current_fp = subscription_fingerprint(&api, &token).await?;
        if current_fp != backup.subscription_fingerprint {
            return Err(AppError::invalid(
                "Резервная копия маршрутов относится к другой подписке qd и не может быть применена к текущей",
            ));
        }
        let res = request(
            &api,
            &token,
            "POST",
            "/client/api/routing/import",
            Some(serde_json::json!({ "code": backup.code })),
            None,
        )
        .await?;
        let after = request(&api, &token, "GET", "/client/api/routing", None, None)
            .await
            .map_err(|e| {
                AppError::network(format!(
                    "Не удалось подтвердить восстановление маршрутов (копия сохранена для повтора): {e}"
                ))
            })?;
        let actual = NormalizedRouting::from_view(&after);
        if !backup.expected.matches(&actual) {
            return Err(AppError::invalid(
                "После восстановления маршруты в qd не совпали с резервной копией — копия сохранена для повторной попытки",
            ));
        }
        clear_rules_backup()?;
        Ok(res)
    }

    /// Импортировать ссылку `qd://` без автоматического сброса (T-199 #8, D-206, P1 #1).
    /// Если подписка уже занята — возвращает явный отказ с объяснением, ничего не стирая.
    /// Если API неожиданно отказал, проверяем, не осталась ли на диске частично записанная подписка.
    pub async fn import_uri(&self, link: &str) -> Result<Value> {
        let normalized = validate_link(link)?;
        self.clear_blocked();
        let guard = self.lifecycle.lock().await;
        let (api, token, gen) = self.ensure_locked(&guard, false, false).await?;
        let obj = match import_link_only(&api, &token, &normalized).await {
            Ok(obj) => obj,
            Err(err) if contract::is_subscription_in_use(&err) => return Err(err),
            Err(err) => {
                if let Ok(state) = request(
                    &api,
                    &token,
                    "GET",
                    "/client/api/state",
                    None,
                    Some(STATE_TIMEOUT),
                )
                .await
                {
                    if state.get("imported").and_then(Value::as_bool) == Some(true) {
                        return Err(AppError::invalid(format!(
                            "Импорт не завершился ({err}), но qd уже успел записать часть данных подписки. Удалите подписку qd в разделе источников и попробуйте снова."
                        )));
                    }
                }
                return Err(err);
            }
        };
        if let Some(up) = obj.get("connected").and_then(Value::as_bool) {
            self.heard_generation(gen, up);
        }
        self.clear_pending()?;
        let _ = clear_rules_backup();
        *self.pending_conflict.lock().unwrap() = None;
        *self.pending_retry_after.lock().unwrap() = None;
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

    /// Подготовить WAL-консистентный снимок `client.db` перед разрушительной заменой подписки.
    /// Сначала снимает снимок напрямую через SQLite `VACUUM INTO` (работает поверх живого WAL).
    /// Если база заблокирована или недоступна текущему пользователю, гасит наш процесс qd,
    /// возвращает права через `ensure_writable_db` и повторяет снимок. При неудаче возвращает
    /// ошибку — `reset(true)` не вызывается, прежняя подписка A остаётся на месте.
    async fn prepare_db_snapshot(
        &self,
        guard: &LifecycleGuard<'_>,
        db_path: &std::path::Path,
    ) -> Result<storage::DbSnapshot> {
        match storage::snapshot_db(db_path) {
            Ok(snap) => Ok(snap),
            Err(first_err) => {
                if !db_path.exists() {
                    return Err(first_err);
                }
                if self.running() {
                    let _ = self.stop_live_locked(guard).await;
                }
                storage::ensure_writable_db(db_path)?;
                storage::snapshot_db(db_path)
            }
        }
    }

    /// Разрешить конфликт или повторно применить отложенную ссылку `qd://` (P1 #5):
    /// - `"keep"` — оставить текущую подписку и отменить отложенную ссылку;
    /// - `"replace"` — явно сбросить текущую подписку и импортировать отложенную;
    /// - `"retry"` — повторить попытку импорта без сброса (после временной ошибки).
    pub async fn resolve_pending(&self, action: &str) -> Result<Value> {
        self.clear_blocked();
        match action {
            "keep" => {
                self.clear_pending()?;
                *self.pending_conflict.lock().unwrap() = None;
                *self.pending_retry_after.lock().unwrap() = None;
                if let Some((api, token, _, _)) = self.endpoint() {
                    sync_label_from_about(&api, &token, self).await;
                    if let Ok(state) = request(
                        &api,
                        &token,
                        "GET",
                        "/client/api/state",
                        None,
                        Some(STATE_TIMEOUT),
                    )
                    .await
                    {
                        return Ok(state);
                    }
                }
                Ok(serde_json::json!({ "kept": true }))
            }
            "replace" => {
                let Some(link) = self.pending() else {
                    *self.pending_conflict.lock().unwrap() = None;
                    return Err(AppError::invalid("Отложенная ссылка qd уже отсутствует"));
                };
                // Повторно проверяем весь URI до любых разрушительных операций (P1 #1).
                let normalized = validate_link(&link)?;
                let guard = self.lifecycle.lock().await;
                let db_path = Paths::qd_dir().join("client.db");
                let prev_label = Db::get(Table::State, LABEL, "")
                    .ok()
                    .flatten()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let prev_conflict = self.pending_conflict();

                // Подготавливаем WAL-консистентный снимок базы A ДО reset(true).
                // Если безопасный откат подготовить нельзя — оставляем A на месте без reset.
                let snapshot = self.prepare_db_snapshot(&guard, &db_path).await?;

                let (api, token, gen) = self.ensure_locked(&guard, false, false).await?;
                request(
                    &api,
                    &token,
                    "POST",
                    "/client/api/reset",
                    Some(serde_json::json!({ "subscription": true })),
                    None,
                )
                .await?;
                self.wanted.store(false, Ordering::Relaxed);
                self.set_label(None);
                *self.last_verified.lock().unwrap() = None;
                {
                    let mut live = self.live.lock().unwrap();
                    if let Some(held) = live.as_mut().filter(|held| held.generation == gen) {
                        held.connected = false;
                        held.had_tunnel = false;
                        held.started = None;
                        held.verified = true;
                    }
                }
                match import_link_only(&api, &token, &normalized).await {
                    Ok(obj) => {
                        drop(snapshot);
                        let _ = clear_rules_backup();
                        if let Some(up) = obj.get("connected").and_then(Value::as_bool) {
                            self.heard_generation(gen, up);
                        }
                        self.clear_pending()?;
                        *self.pending_conflict.lock().unwrap() = None;
                        *self.pending_retry_after.lock().unwrap() = None;
                        if let Some(label) = label_from_link(&normalized) {
                            self.set_label(Some(&label));
                        }
                        sync_label_from_about(&api, &token, self).await;
                        Ok(obj)
                    }
                    Err(import_err) => {
                        let clean_err = sanitize_qd_text(&import_err.to_string());
                        // Гасим процесс qd, чтобы закрыть хендлы SQLite/WAL, и откатываем A из снимка.
                        let stop_res = self.stop_live_locked(&guard).await;
                        let restore_res =
                            stop_res.and_then(|()| storage::restore_db(&snapshot, &db_path));
                        drop(snapshot);
                        self.set_label(prev_label.as_deref());
                        // Сохраняем конфликт, чтобы connect() не подключился к A без выбора пользователя.
                        let restored_conflict = prev_conflict.unwrap_or(PendingConflict {
                            reason: PendingConflictReason::AlreadySubscribed,
                            existing_label: prev_label,
                            pending_label: label_from_link(&normalized),
                            detail: None,
                            replaceable: true,
                        });
                        *self.pending_conflict.lock().unwrap() = Some(restored_conflict);
                        match restore_res {
                            Ok(()) => {
                                self.log.note(
                                    "warning",
                                    &format!(
                                        "замена подписки qd не удалась ({clean_err}); прежняя подписка и правила восстановлены"
                                    ),
                                );
                                Err(AppError::invalid(format!(
                                    "Не удалось записать новую подписку qd ({clean_err}). Прежняя подписка, настройки и маршруты восстановлены."
                                )))
                            }
                            Err(restore_err) => {
                                self.log.note(
                                    "error",
                                    &format!(
                                        "замена подписки qd не удалась ({clean_err}) и восстановление базы сорвалось: {restore_err}"
                                    ),
                                );
                                Err(AppError::io(format!(
                                    "Не удалось записать новую подписку qd ({clean_err}), а восстановление прежней базы завершилось ошибкой: {restore_err}"
                                )))
                            }
                        }
                    }
                }
            }
            "retry" => {
                *self.pending_retry_after.lock().unwrap() = None;
                let guard = self.lifecycle.lock().await;
                let (api, token, gen) = self.ensure_locked(&guard, false, false).await?;
                adopt_pending(&api, &token, gen, self, true).await?;
                request(
                    &api,
                    &token,
                    "GET",
                    "/client/api/state",
                    None,
                    Some(STATE_TIMEOUT),
                )
                .await
            }
            _ => Err(AppError::invalid(format!(
                "Неизвестное действие для отложенной ссылки qd: {action}"
            ))),
        }
    }

    /// Явный сброс qd (`POST /client/api/reset`): при `subscription=true` синхронизирует
    /// `wanted`, состояние туннеля, метку подписки, `pending` и останавливает
    /// привилегированный процесс (T-199 #3, #8).
    pub async fn reset(&self, subscription: bool) -> Result<Value> {
        self.clear_blocked();
        let guard = self.lifecycle.lock().await;
        let (api, token, gen) = self.ensure_locked(&guard, false, false).await?;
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
            *self.pending_conflict.lock().unwrap() = None;
            *self.pending_retry_after.lock().unwrap() = None;
            let _ = clear_rules_backup();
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
        if self.pending_conflict().is_none() {
            if let Some(link) = self.pending() {
                return label_from_link(&link);
            }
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
        *self.pending_conflict.lock().unwrap() = None;
        *self.pending_retry_after.lock().unwrap() = None;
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

    /// Погасить процесс совсем (включая непривилегированный API-процесс при выходе).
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
        self.ensure_locked(&guard, false, false).await
    }

    async fn ensure_locked(
        &self,
        guard: &LifecycleGuard<'_>,
        need_privileged: bool,
        allow_takeover: bool,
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
                if self.pending().is_some() && self.pending_conflict().is_none() {
                    if let Err(err) = adopt_pending(&api, &token, gen, self, need_privileged).await
                    {
                        if need_privileged {
                            return Err(err);
                        }
                    }
                }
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
        let started = match self.spawn(use_privileged, allow_takeover).await {
            Ok(live) => {
                self.clear_blocked();
                live
            }
            Err(err) => {
                if !need_privileged && !Self::is_external_conflict(&err) {
                    *self.blocked.lock().unwrap() = Some((Instant::now(), err.to_string()));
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
        self.ever_started.store(true, Ordering::Relaxed);
        if let Err(err) = adopt_pending(&found.0, &found.1, found.2, self, need_privileged).await {
            if need_privileged {
                if Elevation::can_run_qd_unprivileged() {
                    let _ = self.stop_live_locked(guard).await;
                }
                return Err(err);
            }
        }
        Ok(found)
    }

    async fn spawn(&self, privileged: bool, allow_takeover: bool) -> Result<Live> {
        Paths::ensure_root()?;
        Self::repair_legacy_binary_path()?;
        std::fs::create_dir_all(Paths::qd_dir())
            .map_err(|e| AppError::io(format!("Не удалось создать папку qd: {e}")))?;

        let state_path = Paths::qd_dir().join("client.db");
        if !privileged {
            storage::ensure_writable_db(&state_path)?;
        } else {
            let binary = Paths::qd();
            let took_over = tokio::task::spawn_blocking(move || {
                prepare_privileged_spawn(
                    allow_takeover,
                    || Elevation::detect_external_qd(&binary, None).is_some(),
                    || Elevation::takeover_external_qd(&binary),
                    || Elevation::sweep_own_qd(&binary),
                )
            })
            .await
            .map_err(|e| AppError::io(format!("Проверка процесса qd прервана: {e}")))??;
            if took_over {
                self.log.note("info", "остановлен сторонний клиент qd");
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
/// Постоянная резервная копия маршрутов `.qdr` до подтверждения восстановления (P2 #4).
const RULES_BACKUP: &str = "qd-rules-backup";

/// Убрать встроенные секреты `qd://...` из текста ошибки перед записью в журнал или UI (P1 #1, P2 #6).
pub fn sanitize_qd_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = find_qd_scheme(rest) {
        out.push_str(&rest[..pos]);
        out.push_str("qd://***");
        let after = &rest[pos + 5..];
        let end = after
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '}' | ',' | ';')
            })
            .unwrap_or(after.len());
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn find_qd_scheme(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes.len() < 5 {
        return None;
    }
    for i in 0..=bytes.len() - 5 {
        if bytes[i..i + 5].eq_ignore_ascii_case(b"qd://") {
            return Some(i);
        }
    }
    None
}

fn load_rules_backup() -> Option<StoredRulesBackup> {
    let raw = Db::get(Table::State, RULES_BACKUP, "").ok().flatten()?;
    serde_json::from_str(&raw).ok()
}

fn save_rules_backup(backup: &StoredRulesBackup) -> Result<()> {
    let body = serde_json::to_string(backup)
        .map_err(|e| AppError::io(format!("Не удалось сериализовать копию маршрутов qd: {e}")))?;
    Db::put(Table::State, RULES_BACKUP, "", &body)
}

fn clear_rules_backup() -> Result<()> {
    Db::remove(Table::State, RULES_BACKUP, "")
}

/// Отпечаток текущей подписки qd без секретов (SHA-256 от `createdAt`, `tag`, `label`, `allowExit`
/// и отсортированных имён узлов), связывающий резервную копию маршрутов с подпиской (P2 #4).
async fn subscription_fingerprint(api: &str, token: &str) -> Result<String> {
    let state = request(
        api,
        token,
        "GET",
        "/client/api/state",
        None,
        Some(STATE_TIMEOUT),
    )
    .await?;
    if state.get("imported").and_then(Value::as_bool) != Some(true) {
        return Err(AppError::invalid("В qd сейчас нет активной подписки"));
    }
    let about = request(
        api,
        token,
        "GET",
        "/client/api/about",
        None,
        Some(STATE_TIMEOUT),
    )
    .await
    .unwrap_or(Value::Null);
    let nodes = request(
        api,
        token,
        "GET",
        "/client/api/nodes",
        None,
        Some(STATE_TIMEOUT),
    )
    .await
    .unwrap_or(Value::Null);
    let created_at = about.get("createdAt").and_then(Value::as_i64).unwrap_or(0);
    let tag = about.get("tag").and_then(Value::as_str).unwrap_or("");
    let label = about.get("label").and_then(Value::as_str).unwrap_or("");
    let allow_exit = state
        .get("allowExit")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut node_names: Vec<&str> = nodes
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n.get("name").and_then(Value::as_str))
        .collect();
    node_names.sort_unstable();
    let mut hasher = Sha256::new();
    hasher.update(created_at.to_le_bytes());
    hasher.update(b"\0");
    hasher.update(tag.as_bytes());
    hasher.update(b"\0");
    hasher.update(label.as_bytes());
    hasher.update(b"\0");
    hasher.update([u8::from(allow_exit)]);
    for name in node_names {
        hasher.update(b"\0");
        hasher.update(name.as_bytes());
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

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

/// Разделяет необходимость прав (Windows) и разрешение останавливать сторонний qd (P1 #4).
/// При `allow_takeover=false` (опрос, чтение, маршруты, импорт) внешний клиент не получает
/// сигналов выхода и не завершается — возвращается явный конфликт; чистится только свой
/// осиротевший бинарь, если внешнего клиента нет.
fn prepare_privileged_spawn(
    allow_takeover: bool,
    detect_external: impl FnOnce() -> bool,
    takeover: impl FnOnce() -> bool,
    sweep_own: impl FnOnce(),
) -> Result<bool> {
    if allow_takeover {
        return Ok(takeover());
    }
    if detect_external() {
        return Err(AppError::invalid(Elevation::qd_already_running_hint()));
    }
    sweep_own();
    Ok(false)
}

/// Импортировать ссылку в qd **без** автоматического сброса (T-199 #8, D-206, P2 #12):
/// если подписка уже занята, возвращаем понятный отказ и не трогаем текущие данные qd.
/// Отдельный `subscription/refresh` после `import` не вызываем: `Import` в qd уже запускает
/// фоновую проверку статуса подписки у провайдера.
async fn import_link_only(api: &str, token: &str, link: &str) -> Result<Value> {
    let body = serde_json::json!({ "uri": link.trim() });
    match request(api, token, "POST", "/client/api/import", Some(body), None).await {
        Ok(obj) => Ok(obj),
        Err(err) if contract::is_subscription_in_use(&err) => {
            Err(contract::subscription_in_use_error())
        }
        Err(err) => Err(err),
    }
}

/// Отдать qd ссылку, которая ждала его подъёма — без авто-сброса (P1 #5).
/// При конфликте `ErrSubscribed` сохраняет `pending` и записывает `PendingConflict`, чтобы
/// UI показал выбор («оставить текущую» / «заменить») и `connect()` не подключился к старой
/// подписке без согласия пользователя. При временной ошибке ставит паузу повтора.
async fn adopt_pending(api: &str, token: &str, gen: u64, qd: &Qd, force_retry: bool) -> Result<()> {
    if let Some(conflict) = qd.pending_conflict() {
        return Err(AppError::invalid(conflict.neutral_error()));
    }
    let Some(link) = qd.pending() else {
        return Ok(());
    };
    if !force_retry {
        let cooling_down = qd
            .pending_retry_after
            .lock()
            .unwrap()
            .is_some_and(|until| Instant::now() < until);
        if cooling_down {
            return Ok(());
        }
    }
    let pending_label = label_from_link(&link);
    let normalized = match validate_link(&link) {
        Ok(valid) => valid,
        Err(err) => {
            if let Err(e) = qd.clear_pending() {
                qd.log.note("warning", &sanitize_qd_text(&e.to_string()));
            }
            let detail = sanitize_qd_text(&err.to_string());
            let conflict = PendingConflict {
                reason: PendingConflictReason::InvalidLink,
                existing_label: qd.label(),
                pending_label,
                detail: Some(detail),
                replaceable: false,
            };
            let neutral = conflict.neutral_error();
            *qd.pending_conflict.lock().unwrap() = Some(conflict);
            qd.log.note("warning", &neutral);
            return Err(AppError::invalid(neutral));
        }
    };
    match import_link_only(api, token, &normalized).await {
        Ok(obj) => {
            if let Err(e) = qd.clear_pending() {
                qd.log.note("warning", &sanitize_qd_text(&e.to_string()));
            }
            let _ = clear_rules_backup();
            *qd.pending_conflict.lock().unwrap() = None;
            *qd.pending_retry_after.lock().unwrap() = None;
            if let Some(up) = obj.get("connected").and_then(Value::as_bool) {
                qd.heard_generation(gen, up);
            }
            if let Some(label) = label_from_link(&normalized) {
                qd.set_label(Some(&label));
            }
            sync_label_from_about(api, token, qd).await;
            Ok(())
        }
        Err(err) if contract::is_subscription_in_use(&err) => {
            sync_label_from_about(api, token, qd).await;
            let existing_label = Db::get(Table::State, LABEL, "")
                .ok()
                .flatten()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let conflict = PendingConflict {
                reason: PendingConflictReason::AlreadySubscribed,
                existing_label,
                pending_label,
                detail: None,
                replaceable: true,
            };
            let neutral = conflict.neutral_error();
            *qd.pending_conflict.lock().unwrap() = Some(conflict);
            // В журнал никогда не пишем реальные метки подписок (P2 #6).
            qd.log.note(
                "warning",
                "отложенная ссылка qd ожидает решения: в qd уже есть подписка",
            );
            Err(AppError::invalid(neutral))
        }
        Err(err @ AppError::Invalid(_)) => {
            if let Err(e) = qd.clear_pending() {
                qd.log.note("warning", &sanitize_qd_text(&e.to_string()));
            }
            sync_label_from_about(api, token, qd).await;
            let existing_label = Db::get(Table::State, LABEL, "")
                .ok()
                .flatten()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let detail = sanitize_qd_text(&err.to_string());
            let conflict = PendingConflict {
                reason: PendingConflictReason::Rejected,
                existing_label,
                pending_label,
                detail: Some(detail),
                replaceable: false,
            };
            let neutral = conflict.neutral_error();
            *qd.pending_conflict.lock().unwrap() = Some(conflict);
            qd.log.note("warning", &neutral);
            Err(AppError::invalid(neutral))
        }
        Err(err) => {
            *qd.pending_retry_after.lock().unwrap() = Some(Instant::now() + PENDING_RETRY_COOLDOWN);
            qd.log.note(
                "warning",
                &format!(
                    "отложенная ссылка qd не отправлена: {}",
                    sanitize_qd_text(&err.to_string())
                ),
            );
            Err(err)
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

#[cfg(target_os = "linux")]
async fn wait_for_qd0_up(timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(raw) = std::fs::read_to_string("/sys/class/net/qd0/flags") {
            let trimmed = raw.trim();
            let parsed = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                .or_else(|| trimmed.parse::<u32>().ok());
            if parsed.is_some_and(|flags| (flags & 0x1) != 0) {
                return true;
            }
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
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
        let _sandbox = crate::paths::Sandbox::new("qd-disconnect-stops");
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
        let _sandbox = crate::paths::Sandbox::new("qd-poll-failure-recovers");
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

    /// P1 #5: отложенная ссылка при занятой подписке НЕ вызывает reset, сохраняет `pending`
    /// до явного выбора пользователя, фиксирует `PendingConflict` и блокирует `connect()`
    /// по старой подписке A (как если первым стартовал `poll_state`, так и если `connect`).
    #[tokio::test]
    async fn adopt_pending_surfaces_conflict_blocks_connect_and_resolves_explicitly() {
        let _sandbox = crate::paths::Sandbox::new("qd-pending-conflict");
        let reset_done = Arc::new(AtomicBool::new(false));
        let reset_copy = reset_done.clone();
        let (api, calls) = spawn_mock_qd(move |_, path, _| match path {
            "/client/api/import" => {
                if reset_copy.load(Ordering::Relaxed) {
                    r#"{"success":true,"obj":{"imported":true,"connected":false}}"#.into()
                } else {
                    r#"{"success":false,"msg":"a subscription is already in use: reset the client before adding another one"}"#.into()
                }
            }
            "/client/api/reset" => {
                reset_copy.store(true, Ordering::Relaxed);
                r#"{"success":true,"obj":{"imported":false,"connected":false}}"#.into()
            }
            "/client/api/about" => {
                if reset_copy.load(Ordering::Relaxed) {
                    r#"{"success":true,"obj":{"tag":"PendingSub"}}"#.into()
                } else {
                    r#"{"success":true,"obj":{"tag":"ActualSub"}}"#.into()
                }
            }
            "/client/api/state" => {
                r#"{"success":true,"obj":{"imported":true,"connected":false}}"#.into()
            }
            "/client/api/connect" => r#"{"success":true,"obj":{"connected":true}}"#.into(),
            _ => r#"{"success":true,"obj":{}}"#.into(),
        });

        // Сценарий 1: первым стартует poll_state(), затем connect().
        let qd = Qd::new();
        qd.set_label(Some("ActualSub"));
        qd.hold("qd://pendingkey@example.com:443#PendingSub")
            .unwrap();
        attach_live(&qd, api.clone(), true, false, false, true);

        let _ = qd.poll_state().await.unwrap();
        let conflict = qd
            .pending_conflict()
            .expect("конфликт должен быть доступен вне логов");
        assert_eq!(conflict.reason, PendingConflictReason::AlreadySubscribed);
        assert!(conflict.replaceable);
        assert_eq!(conflict.existing_label.as_deref(), Some("ActualSub"));
        assert_eq!(conflict.pending_label.as_deref(), Some("PendingSub"));
        assert_eq!(conflict.detail, None);
        // P2 #6: реальные метки подписок и секреты не попадают ни в журнал, ни в нейтральную ошибку.
        let log_dump = qd.log().tail(50).join("\n");
        assert!(!log_dump.contains("ActualSub"));
        assert!(!log_dump.contains("PendingSub"));
        assert!(!log_dump.contains("pendingkey"));
        assert!(!conflict.neutral_error().contains("ActualSub"));
        assert!(!conflict.neutral_error().contains("PendingSub"));
        assert!(
            qd.pending().is_some(),
            "pending сохраняется до явного выбора keep/replace"
        );
        assert_eq!(
            qd.label().as_deref(),
            Some("ActualSub"),
            "при конфликте метка отражает фактическую подписку A, а не отложенную B"
        );

        // Попытка connect() при неразрешённом конфликте обязана сорваться до POST /connect.
        assert!(qd.connect().await.is_err());
        assert!(
            !calls
                .lock()
                .unwrap()
                .iter()
                .any(|(_, p)| p == "/client/api/connect" || p == "/client/api/reset"),
            "до явного решения не должно быть ни connect, ни reset"
        );

        // Явное «оставить текущую» снимает конфликт и pending.
        qd.resolve_pending("keep").await.unwrap();
        assert!(qd.pending_conflict().is_none());
        assert!(qd.pending().is_none());
        assert_eq!(qd.label().as_deref(), Some("ActualSub"));

        // Сценарий 2: первым стартует connect() без предварительного poll_state().
        calls.lock().unwrap().clear();
        qd.hold("qd://pendingkey@example.com:443#PendingSub")
            .unwrap();
        assert!(qd.connect().await.is_err());
        assert!(qd.pending_conflict().is_some());
        assert!(
            !calls
                .lock()
                .unwrap()
                .iter()
                .any(|(_, p)| p == "/client/api/connect" || p == "/client/api/reset"),
            "connect() при конфликте B поверх A не вызывает connect/reset"
        );

        // Явная замена сбрасывает A и импортирует B (с реальной SQLite client.db для снимка).
        std::fs::create_dir_all(Paths::qd_dir()).unwrap();
        let db_path = Paths::qd_dir().join("client.db");
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode = WAL; CREATE TABLE sub (name TEXT); INSERT INTO sub VALUES ('A');",
            )
            .unwrap();
        }
        attach_live(&qd, api, false, false, false, true);
        qd.resolve_pending("replace").await.unwrap();
        assert!(qd.pending_conflict().is_none());
        assert!(qd.pending().is_none());
        assert_eq!(qd.label().as_deref(), Some("PendingSub"));
        assert!(calls
            .lock()
            .unwrap()
            .iter()
            .any(|(m, p)| m == "POST" && p == "/client/api/reset"));
        kill_live(&qd);
    }

    /// P1 #5: на пустой базе отложенная ссылка применяется без конфликта.
    #[tokio::test]
    async fn adopt_pending_succeeds_on_empty_database() {
        let _sandbox = crate::paths::Sandbox::new("qd-pending-empty-ok");
        let (api, calls) = spawn_mock_qd(|_, path, _| match path {
            "/client/api/import" => {
                r#"{"success":true,"obj":{"imported":true,"connected":false}}"#.into()
            }
            "/client/api/about" => r#"{"success":true,"obj":{"tag":"FreshSub"}}"#.into(),
            _ => r#"{"success":true,"obj":{}}"#.into(),
        });
        let qd = Qd::new();
        qd.hold("qd://fresh@example.com:443#FreshSub").unwrap();
        adopt_pending(&api, "tok", 1, &qd, true).await.unwrap();
        assert!(qd.pending().is_none());
        assert!(qd.pending_conflict().is_none());
        assert_eq!(qd.label().as_deref(), Some("FreshSub"));
        // P2 #12: дублирующий refresh после import больше не отправляется.
        assert!(
            !calls
                .lock()
                .unwrap()
                .iter()
                .any(|(_, p)| p == "/client/api/subscription/refresh"),
            "import_link_only не должен дублировать subscription/refresh"
        );
    }

    /// P1 #4: чтение/опрос/импорт (`allow_takeover=false`) при наличии стороннего qd
    /// не посылают сигнал выхода и не убивают его; при явном подключении (`allow_takeover=true`)
    /// сохраняется предусмотренный D-206 перехват; при отсутствии внешнего qd чистится только
    /// собственный осиротевший бинарь.
    #[test]
    fn prepare_privileged_spawn_never_kills_external_qd_on_read() {
        let mut takeover_calls = 0usize;
        let mut sweep_calls = 0usize;
        let err = prepare_privileged_spawn(
            false,
            || true,
            || {
                takeover_calls += 1;
                true
            },
            || sweep_calls += 1,
        )
        .unwrap_err();
        assert!(Qd::is_external_conflict(&err));
        assert_eq!(takeover_calls, 0, "опрос не вправе завершать сторонний qd");
        assert_eq!(sweep_calls, 0);

        // Нет внешнего qd, чтение — чистим только свой осиротевший бинарь.
        let res = prepare_privileged_spawn(
            false,
            || false,
            || {
                takeover_calls += 1;
                true
            },
            || sweep_calls += 1,
        )
        .unwrap();
        assert!(!res);
        assert_eq!(takeover_calls, 0);
        assert_eq!(sweep_calls, 1);

        // Явное подключение — разрешён перехват D-206.
        let took = prepare_privileged_spawn(
            true,
            || true,
            || {
                takeover_calls += 1;
                true
            },
            || sweep_calls += 1,
        )
        .unwrap();
        assert!(took);
        assert_eq!(takeover_calls, 1);
    }

    /// P1 #1: невалидный параметр `k` отклоняется до любого вызова API; если же API
    /// неожиданно отказал после частичной записи в БД, ошибка сообщает об этом без авто-сброса.
    #[tokio::test]
    async fn import_uri_rejects_bad_network_key_before_api_and_reports_partial_write() {
        let _sandbox = crate::paths::Sandbox::new("qd-bad-k-and-partial");
        let (api, calls) = spawn_mock_qd(|_, path, _| match path {
            "/client/api/import" => {
                r#"{"success":false,"msg":"unexpected backend failure"}"#.into()
            }
            "/client/api/state" => {
                r#"{"success":true,"obj":{"imported":true,"connected":false}}"#.into()
            }
            _ => r#"{"success":true,"obj":{}}"#.into(),
        });
        let qd = Qd::new();
        attach_live(&qd, api, false, false, false, true);

        // 1. Битый ?k=zz отклоняется локально — ноль обращений к API.
        let err = qd
            .import_uri("qd://demo@example.invalid:443?k=zz")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Сетевой ключ"));
        assert!(calls.lock().unwrap().is_empty());

        // 2. Неожиданный отказ API после частичной записи в БД не сбрасывает БД сам,
        // а сообщает пользователю, что часть подписки записана и как очистить её явно.
        let valid_k = "0123456789abcdef".repeat(4);
        let err = qd
            .import_uri(&format!("qd://demo@example.invalid:443?k={valid_k}"))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("часть данных подписки"));
        assert!(!calls
            .lock()
            .unwrap()
            .iter()
            .any(|(_, p)| p == "/client/api/reset"));
        kill_live(&qd);
    }

    /// P1 #3: битый `.qdr` отклоняется до обращения к API; если же ядро отказало на середине
    /// и успело изменить маршруты, возвращается `partial: true` с конкретными отличиями и
    /// рабочей резервной копией (которая сохраняется при отказе восстановления для повтора).
    #[tokio::test]
    async fn import_rules_safe_validates_detects_partial_and_restores_backup() {
        let _sandbox = crate::paths::Sandbox::new("qd-rules-import-safe");
        use flate2::write::DeflateEncoder;
        use flate2::Compression;
        use std::io::Write as _;

        let encode = |val: serde_json::Value| {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(val.to_string().as_bytes()).unwrap();
            let raw = enc.finish().unwrap();
            format!(
                "qdr1.{}",
                base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, raw)
            )
        };
        let os = current_qd_os();
        let backup_code = encode(serde_json::json!({
            "os": os,
            "d": "tunnel",
            "r": [["demo", "/bin/demo", "direct"]]
        }));
        let valid_new = encode(serde_json::json!({
            "os": os,
            "d": "direct",
            "r": []
        }));

        let mutated = Arc::new(AtomicBool::new(false));
        let restore_fail = Arc::new(AtomicBool::new(true));
        let m_copy = mutated.clone();
        let r_copy = restore_fail.clone();
        let b_copy = backup_code.clone();

        let (api, calls) = spawn_mock_qd(move |method, path, body| match (method, path) {
            ("GET", "/client/api/state") => {
                r#"{"success":true,"obj":{"imported":true,"connected":false,"allowExit":true}}"#
                    .into()
            }
            ("GET", "/client/api/about") => {
                r#"{"success":true,"obj":{"tag":"SubA","label":"SubA","createdAt":1700000000000}}"#
                    .into()
            }
            ("GET", "/client/api/nodes") => {
                r#"{"success":true,"obj":[{"id":1,"name":"example.invalid:443"}]}"#.into()
            }
            ("GET", "/client/api/routing/export") => {
                serde_json::json!({"success":true,"obj":{"code": b_copy, "name": "backup.qdr"}})
                    .to_string()
            }
            ("GET", "/client/api/routing") => {
                if m_copy.load(Ordering::Relaxed) {
                    r#"{"success":true,"obj":{"defaultRole":"direct","rules":[],"domains":[],"bundles":[]}}"#.into()
                } else {
                    r#"{"success":true,"obj":{"defaultRole":"tunnel","rules":[{"id":1,"process":"demo","path":"/bin/demo","role":"direct"}],"domains":[],"bundles":[]}}"#.into()
                }
            }
            ("POST", "/client/api/routing/import") => {
                if body.contains(&b_copy) {
                    if r_copy.load(Ordering::Relaxed) {
                        r#"{"success":false,"msg":"temporary restore failure"}"#.into()
                    } else {
                        m_copy.store(false, Ordering::Relaxed);
                        r#"{"success":true,"obj":{"rules":1}}"#.into()
                    }
                } else {
                    m_copy.store(true, Ordering::Relaxed);
                    r#"{"success":false,"msg":"mid-import failure"}"#.into()
                }
            }
            _ => r#"{"success":true,"obj":{}}"#.into(),
        });

        let qd = Qd::new();
        attach_live(&qd, api, false, false, false, true);

        // 1. Битый файл отсекается до любых вызовов API.
        assert!(qd.import_rules_safe("garbage").await.is_err());
        assert!(calls.lock().unwrap().is_empty());

        // 2. Валидный файл, на котором ядро отказало после частичной записи.
        let outcome = qd.import_rules_safe(&valid_new).await.unwrap();
        assert!(outcome.partial);
        assert!(outcome.can_restore);
        assert!(!outcome.diffs.is_empty());
        assert!(qd.has_rules_backup());

        // 3. Первая попытка восстановления отказала — копия сохранена для повтора.
        assert!(qd.restore_rules_backup().await.is_err());
        assert!(qd.has_rules_backup());

        // 4. Повторная попытка восстановления прошла — копия очищена.
        restore_fail.store(false, Ordering::Relaxed);
        qd.restore_rules_backup().await.unwrap();
        assert!(!qd.has_rules_backup());
        kill_live(&qd);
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

    /// P1 #1: невалидный pending (`%ZZ` или обрезанный escape) и невозможность снять снимок
    /// блокируют `replace` с нулём вызовов `reset`; при отказе записи B после `reset`
    /// SQLite-база подписки A (включая WAL-кадры, настройки и правила) восстанавливается,
    /// `connect()` остаётся заблокирован без выбора пользователя, а ключи не попадают в журнал.
    #[tokio::test]
    async fn resolve_pending_replace_rejects_bad_uri_and_restores_db_on_post_reset_failure() {
        let _sandbox = crate::paths::Sandbox::new("qd-replace-safe-restore");
        std::fs::create_dir_all(Paths::qd_dir()).unwrap();
        let db_path = Paths::qd_dir().join("client.db");

        // 1. Плохой pending с %ZZ (из regression.patch) записан напрямую в state — 0 вызовов reset.
        let (api_bad, calls_bad) = spawn_mock_qd(|_, _, _| {
            r#"{"success":true,"obj":{"imported":true,"connected":false}}"#.into()
        });
        let qd_bad = Qd::new();
        Db::put(
            Table::State,
            PENDING,
            "",
            "qd://%ZZ@example.invalid:443#BadSub",
        )
        .unwrap();
        attach_live(&qd_bad, api_bad, false, false, false, true);
        assert!(qd_bad.resolve_pending("replace").await.is_err());
        assert!(
            calls_bad.lock().unwrap().is_empty(),
            "при синтаксической ошибке %ZZ не должно быть ни одного вызова API/reset"
        );
        kill_live(&qd_bad);
        qd_bad.clear_pending().unwrap();

        // 2. Валидная B, но client.db отсутствует — безопасное восстановление невозможно -> 0 reset.
        let (api_nodb, calls_nodb) = spawn_mock_qd(|_, _, _| {
            r#"{"success":true,"obj":{"imported":true,"connected":false}}"#.into()
        });
        let qd_nodb = Qd::new();
        qd_nodb
            .hold("qd://validkeyB@example.invalid:443#SubB")
            .unwrap();
        attach_live(&qd_nodb, api_nodb, false, false, false, true);
        assert!(qd_nodb.resolve_pending("replace").await.is_err());
        assert!(
            !calls_nodb
                .lock()
                .unwrap()
                .iter()
                .any(|(_, p)| p == "/client/api/reset"),
            "без подготовленного снимка client.db вызов reset запрещён"
        );
        kill_live(&qd_nodb);
        qd_nodb.clear_pending().unwrap();

        // 3. Валидная B, настоящая WAL-база A на диске; mock reset очищает БД, import B падает ->
        // база A восстанавливается вместе с правилами и настройками, connect() заблокирован, ключей в логе нет.
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 CREATE TABLE subscription (label TEXT NOT NULL, secret TEXT NOT NULL);
                 CREATE TABLE rules (process TEXT NOT NULL, role TEXT NOT NULL);
                 INSERT INTO subscription VALUES ('SubA_SecretLabel', 'keyA');
                 INSERT INTO rules VALUES ('firefox', 'direct');",
            )
            .unwrap();
        }
        let db_for_mock = db_path.clone();
        let (api_fail, calls_fail) = spawn_mock_qd(move |_, path, _| {
            match path {
            "/client/api/reset" => {
                // Имитируем реальный QD reset(true): очищаем таблицы в client.db.
                let conn = rusqlite::Connection::open(&db_for_mock).unwrap();
                conn.execute_batch("DELETE FROM subscription; DELETE FROM rules;")
                    .unwrap();
                r#"{"success":true,"obj":{"imported":false,"connected":false}}"#.into()
            }
            "/client/api/import" => {
                r#"{"success":false,"msg":"disk full while writing qd://supersecretB@example.invalid:443"}"#.into()
            }
            _ => r#"{"success":true,"obj":{}}"#.into(),
        }
        });

        let qd = Qd::new();
        qd.set_label(Some("SubA_SecretLabel"));
        qd.hold("qd://supersecretB@example.invalid:443#SubB_SecretLabel")
            .unwrap();
        attach_live(&qd, api_fail, false, false, false, true);

        let err = qd.resolve_pending("replace").await.unwrap_err();
        assert!(
            err.to_string().contains("восстановлены"),
            "ошибка должна подтверждать восстановление A: {err}"
        );
        assert!(
            calls_fail
                .lock()
                .unwrap()
                .iter()
                .any(|(_, p)| p == "/client/api/reset"),
            "reset выполнялся после подготовки снимка"
        );
        // Проверяем client.db как после перезапуска клиента: подписка A и её правила на месте.
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let sub_label: String = conn
            .query_row("SELECT label FROM subscription", [], |r| r.get(0))
            .unwrap();
        let rule_role: String = conn
            .query_row(
                "SELECT role FROM rules WHERE process = 'firefox'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(sub_label, "SubA_SecretLabel");
        assert_eq!(rule_role, "direct");
        drop(conn);

        // connect() заблокирован до явного выбора пользователя, ключи и метки не попали в журнал.
        assert!(qd.pending_conflict().is_some());
        assert!(qd.connect().await.is_err());
        let log_dump = qd.log().tail(50).join("\n");
        assert!(!log_dump.contains("supersecretB"));
        assert!(!log_dump.contains("SubA_SecretLabel"));
        assert!(!log_dump.contains("SubB_SecretLabel"));
        kill_live(&qd);
    }

    /// P1 #2 + P2 #4: `.qdr` с `localhost` не уходит в POST; пустой экспорт останавливает импорт;
    /// копия переживает перезапуск (`Qd::new()`), не затирается повторным импортом, сохраняется
    /// при несовпадении GET после POST restore, очищается после подтверждённого restore и
    /// отвергает восстановление в другую подписку.
    #[tokio::test]
    async fn rules_backup_persists_across_restart_verifies_restore_and_guards_subscription_switch()
    {
        let _sandbox = crate::paths::Sandbox::new("qd-rules-backup-persistent");
        use flate2::write::DeflateEncoder;
        use flate2::Compression;
        use std::io::Write as _;

        let encode = |val: serde_json::Value| {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(val.to_string().as_bytes()).unwrap();
            let raw = enc.finish().unwrap();
            format!(
                "qdr1.{}",
                base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, raw)
            )
        };
        let os = current_qd_os();
        let localhost_bad = encode(serde_json::json!({
            "os": os,
            "d": "direct",
            "r": [],
            "n": [["localhost", "direct"]]
        }));
        let backup_good = encode(serde_json::json!({
            "os": os,
            "d": "tunnel",
            "r": [["demo", "/bin/demo", "direct"]]
        }));
        let incoming_1 = encode(serde_json::json!({"os": os, "d": "direct", "r": []}));
        let incoming_2 =
            encode(serde_json::json!({"os": os, "d": "direct", "n": [["a.example", "direct"]]}));

        let export_empty = Arc::new(AtomicBool::new(true));
        let mutated = Arc::new(AtomicBool::new(false));
        let restore_mismatch = Arc::new(AtomicBool::new(true));
        let sub_created = Arc::new(AtomicU64::new(1_700_000_000_000));

        let ee = export_empty.clone();
        let mu = mutated.clone();
        let rm = restore_mismatch.clone();
        let sc = sub_created.clone();
        let bg = backup_good.clone();

        let (api, calls) = spawn_mock_qd(move |method, path, body| {
            match (method, path) {
            ("GET", "/client/api/state") => {
                r#"{"success":true,"obj":{"imported":true,"connected":false,"allowExit":true}}"#.into()
            }
            ("GET", "/client/api/about") => {
                serde_json::json!({"success":true,"obj":{"tag":"SubA","createdAt":sc.load(Ordering::Relaxed)}}).to_string()
            }
            ("GET", "/client/api/nodes") => {
                r#"{"success":true,"obj":[{"id":1,"name":"node-a.invalid:443"}]}"#.into()
            }
            ("GET", "/client/api/routing/export") => {
                if ee.load(Ordering::Relaxed) {
                    r#"{"success":true,"obj":{"code":"","name":"empty.qdr"}}"#.into()
                } else {
                    serde_json::json!({"success":true,"obj":{"code":bg,"name":"backup.qdr"}}).to_string()
                }
            }
            ("GET", "/client/api/routing") => {
                if mu.load(Ordering::Relaxed) {
                    r#"{"success":true,"obj":{"defaultRole":"direct","rules":[{"id":9,"process":"demo","path":"/bin/demo","role":"tunnel"}],"domains":[],"bundles":[]}}"#.into()
                } else {
                    r#"{"success":true,"obj":{"defaultRole":"tunnel","rules":[{"id":42,"process":"demo","path":"/bin/demo","role":"direct","matched":5}],"domains":[],"bundles":[]}}"#.into()
                }
            }
            ("POST", "/client/api/routing/import") => {
                if body.contains(&bg) {
                    if !rm.load(Ordering::Relaxed) {
                        mu.store(false, Ordering::Relaxed);
                    }
                    r#"{"success":true,"obj":{"rules":1}}"#.into()
                } else {
                    mu.store(true, Ordering::Relaxed);
                    r#"{"success":false,"msg":"mid-import error"}"#.into()
                }
            }
            _ => r#"{"success":true,"obj":{}}"#.into(),
        }
        });

        let qd = Qd::new();
        attach_live(&qd, api.clone(), false, false, false, true);

        // 1. P1 #2: файл с localhost отклоняется до любых обращений к QD.
        assert!(qd.import_rules_safe(&localhost_bad).await.is_err());
        assert!(calls.lock().unwrap().is_empty());

        // 2. Пустой экспорт останавливает импорт до POST /routing/import.
        assert!(qd.import_rules_safe(&incoming_1).await.is_err());
        assert!(!calls
            .lock()
            .unwrap()
            .iter()
            .any(|(m, p)| m == "POST" && p == "/client/api/routing/import"));

        // 3. Валидный экспорт -> частичная ошибка со сменой роли при равном числе правил (1 -> 1).
        export_empty.store(false, Ordering::Relaxed);
        let outcome = qd.import_rules_safe(&incoming_1).await.unwrap();
        assert!(outcome.partial);
        assert!(outcome.can_restore);
        assert!(outcome.diffs.iter().any(|d| matches!(
            d,
            RulesDiff::ProcessRoleChanged { target, before, after }
            if target == "/bin/demo" && before == "direct" && after == "tunnel"
        )));

        // 4. Повторный неудачный импорт НЕ затирает единственную рабочую копию.
        let second = qd.import_rules_safe(&incoming_2).await.unwrap();
        assert!(second.partial);
        let saved_before_restart = load_rules_backup().unwrap();
        assert_eq!(saved_before_restart.code, backup_good);

        // 5. Имитируем перезапуск клиента (новый Qd::new()): копия всё ещё доступна из umiray.db!
        kill_live(&qd);
        let qd_restarted = Qd::new();
        assert!(qd_restarted.has_rules_backup());
        attach_live(&qd_restarted, api, false, false, false, true);

        // 6. Смена подписки (другой createdAt) запрещает восстановление в чужую подписку.
        calls.lock().unwrap().clear();
        sub_created.store(1_700_999_999_999, Ordering::Relaxed);
        assert!(qd_restarted.restore_rules_backup().await.is_err());
        assert!(!calls
            .lock()
            .unwrap()
            .iter()
            .any(|(m, p)| m == "POST" && p == "/client/api/routing/import"));
        assert!(qd_restarted.has_rules_backup());

        // 7. На той же подписке: POST restore вернул Ok, но GET не совпал -> копия остаётся!
        sub_created.store(1_700_000_000_000, Ordering::Relaxed);
        assert!(qd_restarted.restore_rules_backup().await.is_err());
        assert!(qd_restarted.has_rules_backup());

        // 8. Повторное восстановление подтверждается по GET -> копия удаляется.
        restore_mismatch.store(false, Ordering::Relaxed);
        qd_restarted.restore_rules_backup().await.unwrap();
        assert!(!qd_restarted.has_rules_backup());

        // 9. Явный отказ пользователя от копии удаляет её без POST.
        save_rules_backup(&StoredRulesBackup {
            code: backup_good,
            expected: NormalizedRouting::from_view(&serde_json::json!({})),
            subscription_fingerprint: "any".into(),
            partial_pending: true,
        })
        .unwrap();
        assert!(qd_restarted.has_rules_backup());
        qd_restarted.dismiss_rules_backup().unwrap();
        assert!(!qd_restarted.has_rules_backup());
        kill_live(&qd_restarted);
    }

    /// P2 #7: потеря ответа после записи подписки -> `GET /state` недоступен (`None`) ->
    /// повторная проверка `poll_state` подтверждает `imported=true` без удалений, сбросов и повторного импорта.
    #[tokio::test]
    async fn lost_reply_then_state_failure_then_retry_confirms_imported_without_reimport_or_reset()
    {
        let _sandbox = crate::paths::Sandbox::new("qd-adopt-unknown-then-confirmed");
        let state_ready = Arc::new(AtomicBool::new(false));
        let sr = state_ready.clone();
        let (api, calls) = spawn_mock_qd(move |method, path, _| match (method, path) {
            ("POST", "/client/api/import") => {
                // Имитируем обрыв ответа после записи подписки.
                r#"{"success":false,"msg":"connection reset after write"}"#.into()
            }
            ("GET", "/client/api/state") => {
                if sr.load(Ordering::Relaxed) {
                    r#"{"success":true,"obj":{"imported":true,"connected":false}}"#.into()
                } else {
                    // Имитируем отказ/недоступность state сразу после сбоя import.
                    r#"{"success":false,"msg":"state temporarily unavailable"}"#.into()
                }
            }
            _ => r#"{"success":true,"obj":{}}"#.into(),
        });

        let qd = Qd::new();
        attach_live(&qd, api, false, false, false, true);

        let err = qd
            .import_uri("qd://demo@example.invalid:443#Demo")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("connection reset"));
        // Первый опрос state недоступен -> None (неизвестный результат, а не Some(false)).
        assert_eq!(qd.has_imported_subscription().await, None);

        // Затем QD отвечает: повторная проверка state подтверждает imported=true.
        state_ready.store(true, Ordering::Relaxed);
        let state = qd.poll_state().await.unwrap();
        assert_eq!(state["imported"], true);

        let recorded = calls.lock().unwrap();
        assert_eq!(
            recorded
                .iter()
                .filter(|(m, p)| m == "POST" && p == "/client/api/import")
                .count(),
            1,
            "повторного импорта быть не должно"
        );
        assert!(
            !recorded.iter().any(|(_, p)| p == "/client/api/reset"),
            "автоматического сброса быть не должно"
        );
        kill_live(&qd);
    }
}
