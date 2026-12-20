//! Внутренний сервис служебной сети `ServiceNetwork` (D-208, T-215, T-216, T-217).
//!
//! Обслуживает клиентские загрузки (подписки, ядра QD/Miray/mihomo, удалённые списки,
//! геобазы, проверка и загрузка обновлений приложения) и служебный DNS отдельно от
//! локальных API ядер, WebView и произвольной диагностики.
//!
//! Маршрутизация определяется исключительно подтверждённым состоянием защиты Kill Switch
//! и настройкой `killSwitchAllowServiceTraffic`:
//! - `Disabled`/`Unsupported` -> обычная сеть;
//! - `Blocked`/`Connecting` -> изолированный прямой доступ (cgroup v2 + Quad9 DoH на Linux)
//!   при включённой опции, иначе отказ;
//! - `Protected` -> через VPN (ошибка ресурса никогда не даёт прямого повтора);
//! - `Switching`/`Applying` -> ожидание завершения перехода;
//! - `Recovering` -> прямой доступ после подтверждения потери туннеля при включённой опции;
//! - `Degraded` -> запрет прямого выхода до восстановления проверенной политики.

pub mod dns;
#[cfg(target_os = "linux")]
pub mod worker;

use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use crate::error::{AppError, Result};
use crate::http::{Download, USER_AGENT};
use crate::system::killswitch::ProtectionState;
use dns::{DnsAnswer, DnsCache};

#[cfg(target_os = "linux")]
use std::io::{BufRead, BufReader};
#[cfg(target_os = "linux")]
use std::process::{Child, ChildStdin, Stdio};
#[cfg(target_os = "linux")]
use std::time::Instant;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
const SWITCH_WAIT_BUDGET: Duration = Duration::from_secs(12);
const SWITCH_WAIT_STEP: Duration = Duration::from_millis(100);

/// Действующий маршрут служебных запросов клиента.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceRoute {
    Normal,
    DirectIsolated,
    Vpn,
    Suspended,
    Blocked,
    Denied,
}

impl ServiceRoute {
    pub fn as_str(self) -> &'static str {
        match self {
            ServiceRoute::Normal => "normal",
            ServiceRoute::DirectIsolated => "direct-isolated",
            ServiceRoute::Vpn => "vpn",
            ServiceRoute::Suspended => "suspended",
            ServiceRoute::Blocked => "blocked",
            ServiceRoute::Denied => "denied",
        }
    }
}

/// Чистое правило выбора маршрута по таблице T-215.
pub fn decide_route(
    protection: ProtectionState,
    allow_service_traffic: bool,
    tunnel_lost_confirmed: bool,
) -> ServiceRoute {
    match protection {
        ProtectionState::Disabled | ProtectionState::Unsupported => ServiceRoute::Normal,
        ProtectionState::Blocked | ProtectionState::Connecting => {
            if allow_service_traffic {
                ServiceRoute::DirectIsolated
            } else {
                ServiceRoute::Blocked
            }
        }
        ProtectionState::Protected => ServiceRoute::Vpn,
        ProtectionState::Switching | ProtectionState::Applying => ServiceRoute::Suspended,
        ProtectionState::Recovering => {
            if allow_service_traffic && tunnel_lost_confirmed {
                ServiceRoute::DirectIsolated
            } else {
                ServiceRoute::Blocked
            }
        }
        ProtectionState::Degraded => ServiceRoute::Denied,
    }
}

/// Ответ типизированного служебного HTTP-запроса.
#[derive(Debug, Clone)]
pub struct ServiceResponse {
    pub status: u16,
    pub final_url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl ServiceResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[cfg(target_os = "linux")]
struct LiveWorker {
    child: Child,
    _keepalive: ChildStdin,
    endpoint: worker::WorkerEndpoint,
}

#[cfg(target_os = "linux")]
impl LiveWorker {
    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn stop(mut self) {
        drop(self._keepalive);
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Inner {
    route: ServiceRoute,
    epoch: u64,
    /// Переиспользуемый HTTP-клиент для `Normal` / `Vpn`; сбрасывается при смене режима,
    /// чтобы закрыть устаревшие соединения и пулы (T-215).
    http_pool: Option<reqwest::Client>,
    #[cfg(target_os = "linux")]
    worker: Option<LiveWorker>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            route: ServiceRoute::Normal,
            epoch: 0,
            http_pool: None,
            #[cfg(target_os = "linux")]
            worker: None,
        }
    }
}

struct RuntimeState {
    inner: Mutex<Inner>,
    /// Кэш DNS режима `Vpn`/`Normal` (полностью отделён от кэша прямого воркера, T-216).
    vpn_dns_cache: Arc<DnsCache>,
}

static SERVICE_NET: OnceLock<RuntimeState> = OnceLock::new();

fn state() -> &'static RuntimeState {
    SERVICE_NET.get_or_init(|| RuntimeState {
        inner: Mutex::new(Inner::default()),
        vpn_dns_cache: Arc::new(DnsCache::default()),
    })
}

pub struct ServiceNetwork;

impl ServiceNetwork {
    /// Текущий маршрут служебной сети.
    pub fn route() -> ServiceRoute {
        state().inner.lock().unwrap().route
    }

    /// Синхронизировать режим `ServiceNetwork` с состоянием Kill Switch.
    /// При смене режима сбрасывает пулы соединений; при выходе из `DirectIsolated`
    /// немедленно останавливает изолированный воркер и освобождает его cgroup.
    pub fn set_policy(
        protection: ProtectionState,
        allow_service_traffic: bool,
        tunnel_lost_confirmed: bool,
    ) -> ServiceRoute {
        let next = decide_route(protection, allow_service_traffic, tunnel_lost_confirmed);
        let mut guard = state().inner.lock().unwrap();
        if guard.route != next {
            let prev = guard.route;
            guard.route = next;
            guard.epoch += 1;
            // Закрываем устаревшие пулы соединений при любой смене режима (T-215).
            guard.http_pool = None;
            if next != ServiceRoute::Vpn {
                state().vpn_dns_cache.clear();
            }
            #[cfg(target_os = "linux")]
            if next != ServiceRoute::DirectIsolated {
                if let Some(worker) = guard.worker.take() {
                    worker.stop();
                }
            }
            eprintln!(
                "service-net · смена режима · {} -> {} (защита={protection:?})",
                prev.as_str(),
                next.as_str()
            );
        }
        next
    }

    /// Остановить изолированный воркер и закрыть все пулы соединений (при выходе / аварии).
    pub fn shutdown() {
        let mut guard = state().inner.lock().unwrap();
        guard.epoch += 1;
        guard.http_pool = None;
        state().vpn_dns_cache.clear();
        #[cfg(target_os = "linux")]
        if let Some(worker) = guard.worker.take() {
            worker.stop();
        }
    }

    /// Убедиться, что на Linux запущен изолированный воркер (только в режиме `DirectIsolated`),
    /// и вернуть относительный путь его cgroup v2 для временного правила nftables.
    ///
    /// Возвращает `Ok(None)`, если прямой служебный доступ не нужен или на этой ОС не используется cgroup.
    #[cfg(target_os = "linux")]
    pub fn ensure_direct_cgroup() -> Result<Option<String>> {
        let mut guard = state().inner.lock().unwrap();
        if guard.route != ServiceRoute::DirectIsolated {
            if let Some(worker) = guard.worker.take() {
                worker.stop();
            }
            return Ok(None);
        }
        if let Some(live) = guard.worker.as_mut() {
            if live.is_alive() {
                return Ok(Some(live.endpoint.cgroup_rel_path.clone()));
            }
            if let Some(dead) = guard.worker.take() {
                dead.stop();
            }
        }
        let spawned = spawn_linux_worker()?;
        let cg = spawned.endpoint.cgroup_rel_path.clone();
        guard.worker = Some(spawned);
        Ok(Some(cg))
    }

    /// Текущий активный cgroup v2 воркера (если жив и режим `DirectIsolated`), без нового запуска.
    #[cfg(target_os = "linux")]
    pub fn active_direct_cgroup() -> Option<String> {
        let mut guard = state().inner.lock().unwrap();
        if guard.route != ServiceRoute::DirectIsolated {
            return None;
        }
        let live = guard.worker.as_mut()?;
        if !live.is_alive() {
            if let Some(dead) = guard.worker.take() {
                dead.stop();
            }
            return None;
        }
        Some(live.endpoint.cgroup_rel_path.clone())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn active_direct_cgroup() -> Option<String> {
        None
    }

    /// Подождать завершения перехода `Switching`/`Applying` и вернуть актуальный маршрут.
    async fn wait_for_settled_route() -> Result<ServiceRoute> {
        let deadline = tokio::time::Instant::now() + SWITCH_WAIT_BUDGET;
        loop {
            let route = Self::route();
            if route != ServiceRoute::Suspended {
                return Ok(route);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(AppError::network(
                    "Служебная загрузка приостановлена: выполняется переключение защиты Kill Switch",
                ));
            }
            tokio::time::sleep(SWITCH_WAIT_STEP).await;
        }
    }

    fn pooled_client() -> Result<reqwest::Client> {
        let mut guard = state().inner.lock().unwrap();
        if let Some(client) = guard.http_pool.as_ref() {
            return Ok(client.clone());
        }
        let client = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .timeout(DEFAULT_TIMEOUT)
            .build()
            .map_err(|e| AppError::network(format!("Не удалось создать HTTP-клиент: {e}")))?;
        guard.http_pool = Some(client.clone());
        Ok(client)
    }

    /// Выполнить служебный HTTP GET-запрос согласно текущей политике `ServiceNetwork`.
    pub async fn get(
        url: &str,
        headers: &[(String, String)],
        max_bytes: usize,
        timeout: Option<Duration>,
    ) -> Result<ServiceResponse> {
        let route = Self::wait_for_settled_route().await?;
        let timeout = timeout.unwrap_or(DEFAULT_TIMEOUT);
        match route {
            ServiceRoute::Blocked => Err(AppError::network(
                "Загрузка заблокирована Kill Switch (разрешите служебные соединения umiray в настройках защиты)",
            )),
            ServiceRoute::Denied => Err(AppError::network(
                "Служебные загрузки запрещены, пока политика Kill Switch не подтверждена ОС",
            )),
            ServiceRoute::Suspended => Err(AppError::network(
                "Служебная загрузка приостановлена на время переключения",
            )),
            ServiceRoute::Normal | ServiceRoute::Vpn => {
                // В режиме `Vpn` ошибка ресурса НЕ приводит к прямому повтору (T-215).
                direct_or_vpn_http_get(url, headers, max_bytes, timeout).await
            }
            ServiceRoute::DirectIsolated => {
                #[cfg(target_os = "linux")]
                {
                    let endpoint = get_worker_endpoint()?;
                    let req = worker::WorkerRequest::Fetch {
                        url: url.to_string(),
                        method: worker::FetchMethod::Get,
                        headers: headers.to_vec(),
                        max_bytes,
                        timeout_ms: timeout.as_millis() as u64,
                    };
                    let read_timeout = timeout + Duration::from_secs(5);
                    let (meta, body) = tauri::async_runtime::spawn_blocking(move || {
                        worker::call_worker(&endpoint, &req, read_timeout)
                    })
                    .await
                    .map_err(|e| AppError::network(format!("Сбой IPC служебного воркера: {e}")))??;
                    match meta {
                        worker::WorkerMeta::Fetched {
                            status,
                            final_url,
                            headers,
                        } => Ok(ServiceResponse {
                            status,
                            final_url,
                            headers,
                            body,
                        }),
                        worker::WorkerMeta::Error { message } => Err(AppError::network(message)),
                        worker::WorkerMeta::Dns { .. } => {
                            Err(AppError::io("Неожиданный ответ служебного воркера"))
                        }
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    direct_or_vpn_http_get(url, headers, max_bytes, timeout).await
                }
            }
        }
    }

    /// Скачать файл с проверкой HTTP 2xx, ограничения размера и `Last-Modified`.
    pub async fn download(url: &str, limit: usize) -> Result<Download> {
        let resp = Self::get(url, &[], limit, None).await?;
        if !(200..300).contains(&resp.status) {
            return Err(AppError::network(format!(
                "Загрузка вернула HTTP {}: {url}",
                resp.status
            )));
        }
        let modified = resp
            .header("last-modified")
            .and_then(crate::http::parse_http_date);
        Ok(Download {
            body: resp.body,
            modified,
        })
    }

    /// Скачать тело файла целиком с лимитом `limit`.
    pub async fn fetch(url: &str, limit: usize) -> Result<Vec<u8>> {
        Self::download(url, limit).await.map(|d| d.body)
    }

    /// Разрешить доменное имя через служебный DNS:
    /// - в `DirectIsolated` — через Quad9 DoH внутри изолированного воркера (T-216);
    /// - в `Vpn`/`Normal` — через обычный/VPN резолвер с отдельным кэшем `vpn_dns_cache`.
    pub async fn resolve_dns(host: &str, allow_ipv6: bool) -> Result<DnsAnswer> {
        let clean = dns::normalize_host(host);
        if let Ok(ip) = clean.parse::<IpAddr>() {
            return Ok(DnsAnswer {
                ips: vec![ip],
                ttl_secs: 3600,
            });
        }
        let route = Self::wait_for_settled_route().await?;
        match route {
            ServiceRoute::Blocked => Err(AppError::network(
                "Служебный DNS заблокирован Kill Switch (разрешите служебные соединения umiray)",
            )),
            ServiceRoute::Denied => Err(AppError::network(
                "Служебный DNS запрещён до восстановления проверенной политики Kill Switch",
            )),
            ServiceRoute::Suspended => Err(AppError::network(
                "Служебный DNS приостановлен на время переключения",
            )),
            ServiceRoute::DirectIsolated => {
                #[cfg(target_os = "linux")]
                {
                    let endpoint = get_worker_endpoint()?;
                    let req = worker::WorkerRequest::ResolveDns {
                        host: clean,
                        allow_ipv6,
                    };
                    let (meta, _) = tauri::async_runtime::spawn_blocking(move || {
                        worker::call_worker(&endpoint, &req, Duration::from_secs(12))
                    })
                    .await
                    .map_err(|e| AppError::network(format!("Сбой DNS IPC воркера: {e}")))??;
                    match meta {
                        worker::WorkerMeta::Dns { answer } => Ok(answer),
                        worker::WorkerMeta::Error { message } => Err(AppError::network(message)),
                        worker::WorkerMeta::Fetched { .. } => {
                            Err(AppError::io("Неожиданный ответ DNS воркера"))
                        }
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    resolve_via_system_or_vpn(&clean, allow_ipv6).await
                }
            }
            ServiceRoute::Normal | ServiceRoute::Vpn => {
                resolve_via_system_or_vpn(&clean, allow_ipv6).await
            }
        }
    }

    /// Предварительно разрешить доменные имена входных узлов QD и передать результат
    /// в приватное окружение разрешения имён встроенного QD (T-216).
    /// Возвращает `(число_разрешённых_доменов, число_адресов, минимальный_ttl_сек)`.
    pub async fn prepare_qd_hosts(domains: &[String]) -> Result<(usize, usize, u32)> {
        let unique: Vec<String> = {
            let mut set = std::collections::BTreeSet::new();
            for raw in domains {
                let host = dns::normalize_host(raw);
                if host.is_empty() || host == "localhost" || host.parse::<IpAddr>().is_ok() {
                    continue;
                }
                set.insert(host);
            }
            set.into_iter().collect()
        };

        if unique.is_empty() {
            return Ok((0, 0, 300));
        }

        let mut resolved_pairs: Vec<(String, Vec<IpAddr>)> = Vec::new();
        let mut total_ips = 0usize;
        let mut min_ttl = 3600u32;
        let mut last_err: Option<AppError> = None;

        for host in &unique {
            match Self::resolve_dns(host, true).await {
                Ok(answer) if !answer.ips.is_empty() => {
                    total_ips += answer.ips.len();
                    min_ttl = min_ttl.min(answer.ttl_secs);
                    resolved_pairs.push((host.clone(), answer.ips));
                }
                Ok(_) => {}
                Err(why) => last_err = Some(why),
            }
        }

        if resolved_pairs.is_empty() {
            return Err(last_err.unwrap_or_else(|| {
                AppError::network("Не удалось разрешить адреса входных узлов QD")
            }));
        }

        #[cfg(target_os = "linux")]
        {
            let entries = format_qd_hosts_arg(&resolved_pairs);
            tauri::async_runtime::spawn_blocking(move || {
                crate::system::helper::Helper::run(&["qd-hosts", &entries])
            })
            .await
            .map_err(|e| AppError::io(format!("Обновление приватного hosts QD прервано: {e}")))??;
        }

        Ok((resolved_pairs.len(), total_ips, min_ttl))
    }
}

#[cfg(target_os = "linux")]
fn format_qd_hosts_arg(pairs: &[(String, Vec<IpAddr>)]) -> String {
    let mut parts = Vec::new();
    for (host, ips) in pairs {
        for ip in ips {
            parts.push(format!("{ip}={host}"));
        }
    }
    parts.join(",")
}

async fn resolve_via_system_or_vpn(host: &str, allow_ipv6: bool) -> Result<DnsAnswer> {
    if let Some(cached) = state().vpn_dns_cache.get(host) {
        let filtered: Vec<IpAddr> = cached
            .ips
            .into_iter()
            .filter(|ip| allow_ipv6 || ip.is_ipv4())
            .collect();
        if !filtered.is_empty() {
            return Ok(DnsAnswer {
                ips: filtered,
                ttl_secs: cached.ttl_secs,
            });
        }
    }
    let found = tokio::net::lookup_host((host, 443))
        .await
        .map_err(|e| AppError::network(format!("Не удалось разрешить домен: {e}")))?;
    let mut ips: Vec<IpAddr> = found
        .map(|addr| addr.ip())
        .filter(|ip| allow_ipv6 || ip.is_ipv4())
        .collect();
    ips.sort_unstable();
    ips.dedup();
    if ips.is_empty() {
        return Err(AppError::network("DNS не вернул ни одного адреса"));
    }
    state().vpn_dns_cache.put(host, ips.clone(), 120);
    Ok(DnsAnswer { ips, ttl_secs: 120 })
}

async fn direct_or_vpn_http_get(
    url: &str,
    headers: &[(String, String)],
    max_bytes: usize,
    timeout: Duration,
) -> Result<ServiceResponse> {
    let client = ServiceNetwork::pooled_client()?;
    let mut req = client.get(url).timeout(timeout);
    for (k, v) in headers {
        req = req.header(k.as_str(), v.as_str());
    }
    let mut response = req.send().await.map_err(|e| {
        AppError::network(format!("Не удалось выполнить запрос: {}", e.without_url()))
    })?;
    let status = response.status().as_u16();
    let final_url = response.url().as_str().to_string();
    let mut resp_headers = Vec::new();
    for (name, val) in response.headers() {
        if let Ok(text) = val.to_str() {
            resp_headers.push((name.as_str().to_ascii_lowercase(), text.to_string()));
        }
    }
    if response.content_length().unwrap_or(0) > max_bytes as u64 {
        return Err(AppError::network("Файл неожиданно велик"));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| AppError::network(format!("Загрузка оборвалась: {}", e.without_url())))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AppError::network("Файл неожиданно велик"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(ServiceResponse {
        status,
        final_url,
        headers: resp_headers,
        body,
    })
}

#[cfg(target_os = "linux")]
fn get_worker_endpoint() -> Result<worker::WorkerEndpoint> {
    let mut guard = state().inner.lock().unwrap();
    if guard.route != ServiceRoute::DirectIsolated {
        return Err(AppError::network(
            "Изолированный прямой служебный доступ сейчас отключён",
        ));
    }
    if let Some(live) = guard.worker.as_mut() {
        if live.is_alive() {
            return Ok(live.endpoint.clone());
        }
        if let Some(dead) = guard.worker.take() {
            dead.stop();
        }
    }
    let spawned = spawn_linux_worker()?;
    let ep = spawned.endpoint.clone();
    guard.worker = Some(spawned);
    Ok(ep)
}

#[cfg(target_os = "linux")]
fn spawn_linux_worker() -> Result<LiveWorker> {
    use std::ffi::OsStr;

    let pid = std::process::id();
    let ticks = crate::system::helper::read_proc_start_ticks(pid).unwrap_or(0);
    let nonce = getrandom::u64().map_err(|e| AppError::io(e.to_string()))?;
    let socket_name = format!("umiray-svc-{pid}-{nonce:016x}");
    let pid_s = pid.to_string();
    let ticks_s = ticks.to_string();

    let mut cmd = crate::system::helper::Helper::command(&[
        OsStr::new("service-worker"),
        OsStr::new(&socket_name),
        OsStr::new(&pid_s),
        OsStr::new(&ticks_s),
    ]);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = crate::system::job::Job::spawn(cmd)
        .map_err(|e| AppError::io(format!("Не удалось запустить служебный воркер: {e}")))?;
    let keepalive = child
        .stdin
        .take()
        .ok_or_else(|| AppError::io("Нет канала управления служебным воркером"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::io("Нет вывода готовности служебного воркера"))?;
    let stderr = child.stderr.take();

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        while let Ok(n) = reader.read_line(&mut line) {
            if n == 0 {
                break;
            }
            if let Some(rest) = line.trim().strip_prefix(worker::READY_PREFIX) {
                let mut parts = rest.split_whitespace();
                let _level = parts.next();
                if let (Some(cg), Some(wpid_s)) = (parts.next(), parts.next()) {
                    if let Ok(wpid) = wpid_s.parse::<u32>() {
                        let _ = tx.send(Ok((cg.to_string(), wpid)));
                        return;
                    }
                }
            }
            line.clear();
        }
        let mut err_text = String::new();
        if let Some(mut err) = stderr {
            use std::io::Read;
            let _ = err.read_to_string(&mut err_text);
        }
        let _ = tx.send(Err(err_text.trim().to_string()));
    });

    match rx.recv_timeout(Duration::from_secs(10)) {
        Ok(Ok((cgroup_rel_path, worker_pid))) => Ok(LiveWorker {
            child,
            _keepalive: keepalive,
            endpoint: worker::WorkerEndpoint {
                socket_name,
                cgroup_rel_path,
                worker_pid,
            },
        }),
        Ok(Err(err)) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(AppError::io(format!(
                "Служебный воркер не запустился: {err}"
            )))
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(AppError::io(
                "Истекло время ожидания готовности служебного воркера",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_matrix_matches_t215_specification() {
        assert_eq!(
            decide_route(ProtectionState::Disabled, false, false),
            ServiceRoute::Normal
        );
        assert_eq!(
            decide_route(ProtectionState::Disabled, true, false),
            ServiceRoute::Normal
        );
        assert_eq!(
            decide_route(ProtectionState::Blocked, true, false),
            ServiceRoute::DirectIsolated
        );
        assert_eq!(
            decide_route(ProtectionState::Blocked, false, false),
            ServiceRoute::Blocked
        );
        assert_eq!(
            decide_route(ProtectionState::Connecting, true, false),
            ServiceRoute::DirectIsolated
        );
        assert_eq!(
            decide_route(ProtectionState::Connecting, false, false),
            ServiceRoute::Blocked
        );
        assert_eq!(
            decide_route(ProtectionState::Protected, true, false),
            ServiceRoute::Vpn
        );
        assert_eq!(
            decide_route(ProtectionState::Protected, false, false),
            ServiceRoute::Vpn
        );
        assert_eq!(
            decide_route(ProtectionState::Switching, true, false),
            ServiceRoute::Suspended
        );
        assert_eq!(
            decide_route(ProtectionState::Applying, true, false),
            ServiceRoute::Suspended
        );
        assert_eq!(
            decide_route(ProtectionState::Recovering, true, false),
            ServiceRoute::Blocked
        );
        assert_eq!(
            decide_route(ProtectionState::Recovering, true, true),
            ServiceRoute::DirectIsolated
        );
        assert_eq!(
            decide_route(ProtectionState::Recovering, false, true),
            ServiceRoute::Blocked
        );
        assert_eq!(
            decide_route(ProtectionState::Degraded, true, true),
            ServiceRoute::Denied
        );
    }

    #[test]
    fn mode_change_bumps_epoch_and_clears_pools() {
        ServiceNetwork::set_policy(ProtectionState::Disabled, false, false);
        let _ = ServiceNetwork::pooled_client().unwrap();
        let e1 = state().inner.lock().unwrap().epoch;
        assert!(state().inner.lock().unwrap().http_pool.is_some());

        ServiceNetwork::set_policy(ProtectionState::Protected, true, false);
        let guard = state().inner.lock().unwrap();
        assert!(guard.epoch > e1);
        assert!(guard.http_pool.is_none());
        drop(guard);

        ServiceNetwork::set_policy(ProtectionState::Disabled, false, false);
    }
}
