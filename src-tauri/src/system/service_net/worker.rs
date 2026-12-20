//! Изолированный служебный сетевой воркер Linux (T-215):
//! - запускается через доверенный helper/broker в отдельной системно-управляемой cgroup v2;
//! - немедленно сбрасывает привилегии до вызывающего пользователя (`PR_SET_NO_NEW_PRIVS`)
//!   до создания сетевых клиентов, разбора DNS/HTTP и работы с данными;
//! - обслуживает только типизированные операции (`ResolveDns`, `Fetch`) по закрытому
//!   абстрактному Unix-сокету с проверкой `SO_PEERCRED` (UID + PID + starttime владельца).
//! - универсальный прокси отсутствует.

use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{AppError, Result};
use crate::system::helper::{current_client_exe, is_root, read_proc_start_ticks, tool};
use crate::system::service_net::dns::{DnsAnswer, DnsCache, PinnedDohResolver, Quad9Doh};

pub const RUN_FLAG: &str = "--helper-service-run";
pub const READY_PREFIX: &str = "UMIRAY_SERVICE_READY";

const SLICE_NAME: &str = if cfg!(debug_assertions) {
    "umiray-service-dev.slice"
} else {
    "umiray-service.slice"
};

const MAX_META_BYTES: usize = 512 * 1024;
const MAX_BODY_BYTES: usize = 128 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum FetchMethod {
    Get,
    Head,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum WorkerRequest {
    ResolveDns {
        host: String,
        allow_ipv6: bool,
    },
    Fetch {
        url: String,
        method: FetchMethod,
        headers: Vec<(String, String)>,
        max_bytes: usize,
        timeout_ms: u64,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum WorkerMeta {
    Dns {
        answer: DnsAnswer,
    },
    Fetched {
        status: u16,
        final_url: String,
        headers: Vec<(String, String)>,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone)]
pub struct WorkerEndpoint {
    pub socket_name: String,
    pub cgroup_rel_path: String,
    pub worker_pid: u32,
}

pub fn checked_socket_name(raw: &str) -> std::result::Result<&str, String> {
    let ok = raw.starts_with("umiray-svc-")
        && raw.len() <= 80
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    ok.then_some(raw)
        .ok_or_else(|| format!("недопустимое имя сокета служебного воркера: {raw}"))
}

pub fn abstract_addr(name: &str) -> std::io::Result<SocketAddr> {
    checked_socket_name(name).map_err(std::io::Error::other)?;
    SocketAddr::from_abstract_name(name.as_bytes())
}

/// Проверка `SO_PEERCRED`: разрешён только конкретный UID и PID (плюс starttime для защиты от
/// повторного использования PID).
fn peer_matches(
    stream: &UnixStream,
    expected_uid: u32,
    expected_pid: u32,
    expected_ticks: Option<u64>,
) -> bool {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: корректный размер libc::ucred для SO_PEERCRED.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 || cred.uid != expected_uid || cred.pid <= 1 || cred.pid as u32 != expected_pid {
        return false;
    }
    if let Some(want_ticks) = expected_ticks {
        return read_proc_start_ticks(expected_pid) == Some(want_ticks);
    }
    true
}

/// Извлекает относительный путь cgroup v2 из содержимого `/proc/self/cgroup`.
pub fn parse_cgroup_v2_rel_path(contents: &str) -> Option<String> {
    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let trimmed = rest.trim().trim_start_matches('/');
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Проверяет, что каталог cgroup v2 существует, принадлежит root (`uid == 0`) и не доступен
/// на запись обычным пользователям (`mode & 0o022 == 0`).
pub fn verify_root_owned_cgroup(rel_path: &str) -> std::result::Result<(), String> {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.split('/').any(|seg| {
            seg.is_empty()
                || seg == "."
                || seg == ".."
                || !seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
        })
    {
        return Err(format!("недопустимый путь cgroup v2: {rel_path}"));
    }
    let full = Path::new("/sys/fs/cgroup").join(rel_path);
    let meta = full
        .symlink_metadata()
        .map_err(|e| format!("cgroup v2 {rel_path}: {e}"))?;
    if !meta.is_dir() {
        return Err(format!("путь cgroup v2 не каталог: {rel_path}"));
    }
    if meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
        return Err(format!(
            "каталог cgroup v2 {rel_path} должен принадлежать root без прав записи для группы/остальных"
        ));
    }
    Ok(())
}

/// Привилегированная сторона (`--helper service-worker <socket> <owner_pid> <owner_ticks>`):
/// помещает воркер в отдельную root-owned cgroup v2 и следит за его завершением и уборкой cgroup.
pub fn helper_spawn_worker(
    socket_name: &str,
    owner_pid_raw: &str,
    owner_ticks_raw: &str,
    caller_uid: u32,
    caller_gid: u32,
) -> std::result::Result<(), String> {
    let socket_name = checked_socket_name(socket_name)?;
    let owner_pid: u32 = owner_pid_raw
        .parse()
        .map_err(|_| format!("некорректный pid владельца: {owner_pid_raw}"))?;
    let owner_ticks: u64 = owner_ticks_raw
        .parse()
        .map_err(|_| format!("некорректный starttime владельца: {owner_ticks_raw}"))?;
    if owner_pid <= 1 {
        return Err("недопустимый pid владельца".into());
    }

    // SAFETY: если брокер/родитель умрёт, получить SIGTERM.
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
    }
    install_supervisor_signals();

    let exe = current_client_exe();
    let test_parent = if cfg!(debug_assertions) {
        std::env::var_os("UMIRAY_TEST_CGROUP_PARENT").map(PathBuf::from)
    } else {
        None
    };

    // 1. В штатной системе systemd создаём управляемый systemd scope под `umiray-service.slice`.
    if test_parent.is_none() && Path::new("/run/systemd/system").is_dir() {
        if let Some(systemd_run) = tool("systemd-run") {
            let nonce = getrandom::u64().unwrap_or(owner_pid as u64);
            let unit = format!("umiray-svc-{owner_pid}-{nonce:08x}");
            let mut cmd = Command::new(&systemd_run);
            cmd.args([
                "--quiet",
                "--scope",
                "--collect",
                &format!("--slice={SLICE_NAME}"),
                &format!("--unit={unit}"),
                "-p",
                "Delegate=no",
                "--",
            ])
            .arg(&exe)
            .args([
                RUN_FLAG,
                socket_name,
                &caller_uid.to_string(),
                &caller_gid.to_string(),
                &owner_pid.to_string(),
                &owner_ticks.to_string(),
                "-",
            ])
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
            if let Ok(child) = cmd.spawn() {
                return supervise_child(child, None);
            }
        }
    }

    // 2. Резерв / изолированный стенд (`unshare -Urnm`): создаём root-owned подкаталог cgroup v2,
    // помещаем в него дочерний процесс до сброса прав и удаляем каталог после его выхода.
    let parent_cg = resolve_fallback_cgroup_parent(test_parent.as_deref())?;
    let nonce = getrandom::u64().unwrap_or(owner_pid as u64);
    let cg_dir = parent_cg.join(format!("umiray-svc-{owner_pid}-{nonce:08x}"));
    std::fs::DirBuilder::new()
        .mode(0o755)
        .create(&cg_dir)
        .map_err(|e| format!("не удалось создать cgroup {}: {e}", cg_dir.display()))?;
    let _ = std::fs::set_permissions(&cg_dir, std::fs::Permissions::from_mode(0o755));

    let rel = cg_dir
        .strip_prefix("/sys/fs/cgroup")
        .map_err(|_| "cgroup вне /sys/fs/cgroup".to_string())?
        .to_string_lossy()
        .into_owned();
    if let Err(why) = verify_root_owned_cgroup(&rel) {
        let _ = std::fs::remove_dir(&cg_dir);
        return Err(why);
    }

    let (sync_read, sync_write) = make_sync_pipe().inspect_err(|_| {
        let _ = std::fs::remove_dir(&cg_dir);
    })?;
    let sync_read_fd = sync_read.as_raw_fd();

    let mut cmd = Command::new(&exe);
    cmd.args([
        RUN_FLAG,
        socket_name,
        &caller_uid.to_string(),
        &caller_gid.to_string(),
        &owner_pid.to_string(),
        &owner_ticks.to_string(),
        &sync_read_fd.to_string(),
    ])
    .stdin(Stdio::inherit())
    .stdout(Stdio::inherit())
    .stderr(Stdio::inherit());
    // SAFETY: в pre_exec снимаем FD_CLOEXEC только с sync_read_fd и ставим PR_SET_PDEATHSIG.
    unsafe {
        cmd.pre_exec(move || {
            let flags = libc::fcntl(sync_read_fd, libc::F_GETFD);
            if flags >= 0 {
                let _ = libc::fcntl(sync_read_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
            }
            let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            let _ = std::fs::remove_dir(&cg_dir);
            return Err(format!("не удалось запустить служебный воркер: {e}"));
        }
    };
    drop(sync_read);

    if let Err(e) = std::fs::write(cg_dir.join("cgroup.procs"), format!("{}\n", child.id())) {
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir(&cg_dir);
        return Err(format!("не удалось поместить воркер в cgroup: {e}"));
    }
    // Закрытие write-end сигнализирует воркеру, что он уже в cgroup и может сбросить права.
    drop(sync_write);

    supervise_child(child, Some(cg_dir))
}

fn resolve_fallback_cgroup_parent(
    test_parent: Option<&Path>,
) -> std::result::Result<PathBuf, String> {
    if let Some(parent) = test_parent {
        if !parent.starts_with("/sys/fs/cgroup") || !parent.is_dir() {
            return Err(format!(
                "UMIRAY_TEST_CGROUP_PARENT недействителен: {}",
                parent.display()
            ));
        }
        return Ok(parent.to_path_buf());
    }
    let slice_dir = Path::new("/sys/fs/cgroup").join(SLICE_NAME);
    if !slice_dir.exists() {
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&slice_dir)
            .map_err(|e| format!("не удалось создать {}: {e}", slice_dir.display()))?;
    }
    Ok(slice_dir)
}

fn make_sync_pipe() -> std::result::Result<(OwnedFd, OwnedFd), String> {
    let mut fds = [-1 as libc::c_int; 2];
    // SAFETY: стандартный pipe2 с O_CLOEXEC.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(format!("pipe2: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: оба fd валидны и принадлежат нам.
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

static WORKER_SUPERVISOR_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_supervisor_signal(_: libc::c_int) {
    WORKER_SUPERVISOR_STOP.store(true, Ordering::SeqCst);
}

fn install_supervisor_signals() {
    WORKER_SUPERVISOR_STOP.store(false, Ordering::SeqCst);
    // SAFETY: async-signal-safe обработчик (только AtomicBool::store).
    unsafe {
        libc::signal(
            libc::SIGTERM,
            on_supervisor_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            on_supervisor_signal as *const () as libc::sighandler_t,
        );
    }
}

fn supervise_child(
    mut child: Child,
    cleanup_cg: Option<PathBuf>,
) -> std::result::Result<(), String> {
    let pid = child.id();
    let mut kill_deadline: Option<Instant> = None;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {}
            Err(e) => break Err(format!("ожидание воркера: {e}")),
        }
        if WORKER_SUPERVISOR_STOP.load(Ordering::SeqCst) {
            match kill_deadline {
                None => {
                    // SAFETY: завершаем дочерний процесс по SIGTERM.
                    unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
                    kill_deadline = Some(Instant::now() + Duration::from_secs(2));
                }
                Some(deadline) if Instant::now() >= deadline => {
                    // SAFETY: добиваем зависший воркер.
                    unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
                    kill_deadline = Some(Instant::now() + Duration::from_secs(5));
                }
                _ => {}
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    if let Some(dir) = cleanup_cg {
        let _ = std::fs::remove_dir(dir);
    }
    match status {
        Ok(st) if st.success() || WORKER_SUPERVISOR_STOP.load(Ordering::SeqCst) => Ok(()),
        Ok(st) => Err(format!(
            "служебный воркер завершился с кодом {}",
            st.code().unwrap_or(1)
        )),
        Err(why) => Err(why),
    }
}

/// Точка входа внутреннего воркера (`--helper-service-run ...`):
/// дожидается помещения в cgroup, проверяет права cgroup, сбрасывает привилегии,
/// открывает закрытый абстрактный сокет и обрабатывает только типизированные операции.
pub fn run_unprivileged_worker(args: &[String]) -> i32 {
    if let Err(why) = run_worker_inner(args) {
        eprintln!("service-worker: {why}");
        return 1;
    }
    0
}

fn run_worker_inner(args: &[String]) -> std::result::Result<(), String> {
    let [socket_name, uid_raw, gid_raw, owner_pid_raw, owner_ticks_raw, sync_raw] = args else {
        return Err("неверные аргументы служебного воркера".into());
    };
    let socket_name = checked_socket_name(socket_name)?;
    let target_uid: u32 = uid_raw
        .parse()
        .map_err(|_| format!("некорректный uid: {uid_raw}"))?;
    let target_gid: u32 = gid_raw
        .parse()
        .map_err(|_| format!("некорректный gid: {gid_raw}"))?;
    let owner_pid: u32 = owner_pid_raw
        .parse()
        .map_err(|_| format!("некорректный owner_pid: {owner_pid_raw}"))?;
    let owner_ticks: u64 = owner_ticks_raw
        .parse()
        .map_err(|_| format!("некорректный owner_ticks: {owner_ticks_raw}"))?;

    if sync_raw != "-" {
        let fd: libc::c_int = sync_raw
            .parse()
            .map_err(|_| format!("некорректный sync fd: {sync_raw}"))?;
        let mut b = [0u8; 1];
        // SAFETY: родитель передал sync pipe и закроет его после записи PID в cgroup.procs.
        let mut sync_file = unsafe { std::fs::File::from_raw_fd(fd) };
        let _ = sync_file.read(&mut b);
    }

    let cg_text = std::fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| format!("чтение /proc/self/cgroup: {e}"))?;
    let rel_path = parse_cgroup_v2_rel_path(&cg_text)
        .ok_or_else(|| "cgroup v2 не обнаружена для служебного воркера".to_string())?;
    verify_root_owned_cgroup(&rel_path)?;
    let level = rel_path.split('/').count();

    drop_privileges(target_uid, target_gid)?;

    let addr = abstract_addr(socket_name).map_err(|e| e.to_string())?;
    let listener = UnixListener::bind_addr(&addr)
        .map_err(|e| format!("bind сокета служебного воркера: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("nonblocking: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    install_worker_signals(Arc::clone(&stop));

    // Watchdog на stdin EOF и жизнь владельца (`owner_pid` + `owner_ticks`).
    let stop_stdin = Arc::clone(&stop);
    std::thread::spawn(move || {
        let mut buf = [0u8; 32];
        loop {
            // SAFETY: читаем fd 0 до EOF.
            let n = unsafe { libc::read(0, buf.as_mut_ptr().cast(), buf.len()) };
            if n == 0 {
                stop_stdin.store(true, Ordering::SeqCst);
                break;
            }
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                stop_stdin.store(true, Ordering::SeqCst);
                break;
            }
        }
    });

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime воркера: {e}"))?;
    let cache = Arc::new(DnsCache::default());
    let doh = Arc::new(Quad9Doh::new(cache).map_err(|e| e.to_string())?);

    // Печатаем строку готовности строго после сброса прав и открытия сокета.
    println!("{READY_PREFIX} {level} {rel_path} {}", std::process::id());
    let _ = std::io::stdout().flush();

    let mut last_owner_check = Instant::now();
    while !stop.load(Ordering::SeqCst) {
        if last_owner_check.elapsed() >= Duration::from_millis(500) {
            if read_proc_start_ticks(owner_pid) != Some(owner_ticks) {
                break;
            }
            last_owner_check = Instant::now();
        }
        match listener.accept() {
            Ok((stream, _)) => {
                if !peer_matches(&stream, target_uid, owner_pid, Some(owner_ticks)) {
                    // Чужой процесс (даже под тем же UID) получает немедленный отказ.
                    drop(stream);
                    continue;
                }
                let _ = stream.set_nonblocking(false);
                handle_ipc_connection(stream, &rt, &doh);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
    Ok(())
}

fn drop_privileges(uid: u32, gid: u32) -> std::result::Result<(), String> {
    if is_root() && uid != 0 {
        // SAFETY: сбрасываем доп. группы, gid и uid перед любой обработкой сетевых данных.
        unsafe {
            if libc::setgroups(0, std::ptr::null()) != 0 {
                return Err(format!("setgroups: {}", std::io::Error::last_os_error()));
            }
            if libc::setgid(gid) != 0 {
                return Err(format!(
                    "setgid({gid}): {}",
                    std::io::Error::last_os_error()
                ));
            }
            if libc::setuid(uid) != 0 {
                return Err(format!(
                    "setuid({uid}): {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
    }
    // SAFETY: запрещаем дальнейшее повышение привилегий.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(format!(
            "PR_SET_NO_NEW_PRIVS: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: проверяем фактические euid/uid.
    let actual_euid = unsafe { libc::geteuid() };
    let actual_uid = unsafe { libc::getuid() };
    if actual_euid != uid || actual_uid != uid {
        return Err(format!(
            "сброс прав не подтверждён (uid={actual_uid}, euid={actual_euid}, ожидалось {uid})"
        ));
    }
    Ok(())
}

fn handle_ipc_connection(
    mut stream: UnixStream,
    rt: &tokio::runtime::Runtime,
    doh: &Arc<Quad9Doh>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let req: WorkerRequest = match read_json_frame(&mut stream, MAX_META_BYTES) {
        Ok(req) => req,
        Err(why) => {
            let _ = write_response(
                &mut stream,
                &WorkerMeta::Error {
                    message: why.to_string(),
                },
                &[],
            );
            return;
        }
    };
    match req {
        WorkerRequest::ResolveDns { host, allow_ipv6 } => {
            match rt.block_on(doh.resolve(&host, allow_ipv6)) {
                Ok(answer) => {
                    let _ = write_response(&mut stream, &WorkerMeta::Dns { answer }, &[]);
                }
                Err(why) => {
                    let _ = write_response(
                        &mut stream,
                        &WorkerMeta::Error {
                            message: why.to_string(),
                        },
                        &[],
                    );
                }
            }
        }
        WorkerRequest::Fetch {
            url,
            method,
            headers,
            max_bytes,
            timeout_ms,
        } => match rt.block_on(execute_fetch(
            doh, &url, method, &headers, max_bytes, timeout_ms,
        )) {
            Ok((status, final_url, resp_headers, body)) => {
                let _ = write_response(
                    &mut stream,
                    &WorkerMeta::Fetched {
                        status,
                        final_url,
                        headers: resp_headers,
                    },
                    &body,
                );
            }
            Err(why) => {
                let _ = write_response(
                    &mut stream,
                    &WorkerMeta::Error {
                        message: why.to_string(),
                    },
                    &[],
                );
            }
        },
    }
}

async fn execute_fetch(
    doh: &Arc<Quad9Doh>,
    url: &str,
    method: FetchMethod,
    headers: &[(String, String)],
    max_bytes: usize,
    timeout_ms: u64,
) -> Result<(u16, String, Vec<(String, String)>, Vec<u8>)> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|_| AppError::invalid("Некорректный адрес служебной загрузки"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(AppError::invalid(
            "Служебный воркер допускает только http и https",
        ));
    }
    let cap = max_bytes.min(MAX_BODY_BYTES);
    let timeout = Duration::from_millis(timeout_ms.clamp(1_000, 600_000));
    let resolver = Arc::new(PinnedDohResolver::new(Arc::clone(doh)));
    let client = reqwest::Client::builder()
        .user_agent(crate::http::USER_AGENT)
        .no_proxy()
        .timeout(timeout)
        .dns_resolver(resolver)
        .build()
        .map_err(|e| AppError::network(format!("Не удалось создать HTTP-клиент воркера: {e}")))?;

    let mut req = match method {
        FetchMethod::Get => client.get(url),
        FetchMethod::Head => client.head(url),
    };
    for (k, v) in headers {
        req = req.header(k.as_str(), v.as_str());
    }
    let mut response = req.send().await.map_err(|e| {
        AppError::network(format!("Служебный запрос не удался: {}", e.without_url()))
    })?;

    let status = response.status().as_u16();
    let final_url = response.url().as_str().to_string();
    let mut resp_headers = Vec::new();
    for (name, val) in response.headers() {
        if let Ok(text) = val.to_str() {
            resp_headers.push((name.as_str().to_ascii_lowercase(), text.to_string()));
        }
    }

    if method == FetchMethod::Head {
        return Ok((status, final_url, resp_headers, Vec::new()));
    }
    if response.content_length().unwrap_or(0) > cap as u64 {
        return Err(AppError::network(
            "Служебный ответ превысил допустимый размер",
        ));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| AppError::network(format!("Загрузка оборвалась: {}", e.without_url())))?
    {
        if body.len().saturating_add(chunk.len()) > cap {
            return Err(AppError::network(
                "Служебный ответ превысил допустимый размер",
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((status, final_url, resp_headers, body))
}

/// Клиентский вызов к живому воркеру с двусторонней проверкой `SO_PEERCRED`.
pub fn call_worker(
    endpoint: &WorkerEndpoint,
    request: &WorkerRequest,
    read_timeout: Duration,
) -> Result<(WorkerMeta, Vec<u8>)> {
    let addr = abstract_addr(&endpoint.socket_name).map_err(|e| AppError::io(e.to_string()))?;
    let mut stream = UnixStream::connect_addr(&addr)
        .map_err(|e| AppError::network(format!("Нет связи со служебным воркером: {e}")))?;
    // SAFETY: получаем реальный euid клиента.
    let my_uid = unsafe { libc::geteuid() };
    if !peer_matches(&stream, my_uid, endpoint.worker_pid, None) {
        return Err(AppError::io(
            "Сокет служебного воркера не принадлежит ожидаемому процессу",
        ));
    }
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_read_timeout(Some(read_timeout));
    write_json_frame(&mut stream, request)?;
    read_response(&mut stream)
}

fn write_json_frame<T: Serialize>(stream: &mut UnixStream, value: &T) -> Result<()> {
    let payload = serde_json::to_vec(value)
        .map_err(|e| AppError::io(format!("сериализация IPC воркера: {e}")))?;
    if payload.len() > MAX_META_BYTES {
        return Err(AppError::io("слишком большой запрос к служебному воркеру"));
    }
    let len = (payload.len() as u32).to_be_bytes();
    stream
        .write_all(&len)
        .and_then(|()| stream.write_all(&payload))
        .map_err(|e| AppError::network(format!("запись IPC воркера: {e}")))
}

fn read_json_frame<T: for<'de> Deserialize<'de>>(
    stream: &mut UnixStream,
    limit: usize,
) -> Result<T> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| AppError::network(format!("чтение длины IPC воркера: {e}")))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > limit {
        return Err(AppError::io("недопустимый размер сообщения IPC воркера"));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .map_err(|e| AppError::network(format!("чтение тела IPC воркера: {e}")))?;
    serde_json::from_slice(&buf).map_err(|e| AppError::io(format!("разбор JSON IPC воркера: {e}")))
}

fn write_response(stream: &mut UnixStream, meta: &WorkerMeta, body: &[u8]) -> Result<()> {
    write_json_frame(stream, meta)?;
    let len = (body.len() as u32).to_be_bytes();
    stream
        .write_all(&len)
        .and_then(|()| stream.write_all(body))
        .map_err(|e| AppError::io(format!("запись ответа IPC воркера: {e}")))
}

fn read_response(stream: &mut UnixStream) -> Result<(WorkerMeta, Vec<u8>)> {
    let meta: WorkerMeta = read_json_frame(stream, MAX_META_BYTES)?;
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| AppError::network(format!("чтение длины тела ответа воркера: {e}")))?;
    let body_len = u32::from_be_bytes(len_buf) as usize;
    if body_len > MAX_BODY_BYTES {
        return Err(AppError::io("тело ответа воркера превышает предел"));
    }
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        stream
            .read_exact(&mut body)
            .map_err(|e| AppError::network(format!("чтение тела ответа воркера: {e}")))?;
    }
    Ok((meta, body))
}

static WORKER_STOP: std::sync::OnceLock<Arc<AtomicBool>> = std::sync::OnceLock::new();

extern "C" fn on_worker_signal(_: libc::c_int) {
    if let Some(flag) = WORKER_STOP.get() {
        flag.store(true, Ordering::SeqCst);
    }
}

fn install_worker_signals(stop: Arc<AtomicBool>) {
    let _ = WORKER_STOP.set(stop);
    // SAFETY: async-signal-safe обработчик (только AtomicBool::store).
    unsafe {
        libc::signal(
            libc::SIGTERM,
            on_worker_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            on_worker_signal as *const () as libc::sighandler_t,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_socket_names_and_cgroup_paths() {
        assert!(checked_socket_name("umiray-svc-1234-abcdef01").is_ok());
        assert!(checked_socket_name("other-1234").is_err());
        assert!(checked_socket_name("umiray-svc-../bad").is_err());

        assert_eq!(
            parse_cgroup_v2_rel_path("0::/umiray-service.slice/umiray-svc-1.scope\n"),
            Some("umiray-service.slice/umiray-svc-1.scope".into())
        );
        assert_eq!(parse_cgroup_v2_rel_path("0::/\n"), None);
        assert!(verify_root_owned_cgroup("../etc").is_err());
        assert!(verify_root_owned_cgroup("/absolute").is_err());
        assert!(verify_root_owned_cgroup("bad path/with spaces").is_err());
    }

    #[test]
    fn peer_cred_rejects_foreign_pid_even_under_same_uid() {
        let (a, _b) = UnixStream::pair().unwrap();
        // SAFETY: получаем реальные uid и pid текущего процесса.
        let uid = unsafe { libc::geteuid() };
        let pid = std::process::id();
        let ticks = read_proc_start_ticks(pid);
        assert!(peer_matches(&a, uid, pid, ticks));
        assert!(!peer_matches(&a, uid, pid.wrapping_add(1), None));
        assert!(!peer_matches(&a, uid.wrapping_add(1), pid, ticks));
        assert!(!peer_matches(
            &a,
            uid,
            pid,
            ticks.map(|t| t.wrapping_add(1))
        ));
    }
}
