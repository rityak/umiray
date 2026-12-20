//! Единый сессионный брокер прав на Linux: один вызов `pkexec` на весь запуск клиента.
//!
//! Когда постоянное правило polkit (`allow_active=yes`) не стоит, клиент вместо
//! повторных окон пароля на каждое действие (`miray` TUN, `qd`, `Kill Switch`, смена
//! режима) поднимает **один** корневой процесс `--helper broker <socket>`. Все команды
//! помощника идут в него по абстрактному Unix-сокету с двусторонней проверкой `SO_PEERCRED`,
//! а стандартные дескрипторы ядра передаются напрямую через `SCM_RIGHTS`.
//!
//! Жизнь брокера привязана к `stdin`-пайпу клиента: как только клиент завершается или
//! падает, брокер получает EOF на `fd 0`, гасит запущенные им ядра, удаляет сокет и
//! выходит.

use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::SocketAddr;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{AppError, Result};
use crate::system::helper::{current_client_exe, FLAG};

/// Флаг прокси-клиента, через который `Helper::command` запускает ядра (`core`, `qd`)
/// в уже авторизованном брокере, сохраняя для `core/` обычный контракт `Command`/`Child`.
pub const PROXY_FLAG: &str = "--helper-proxy";

const READY_LINE: &str = "UMIRAY_BROKER_READY";
const MAX_PAYLOAD: usize = 64 * 1024;

#[derive(Debug, Serialize, Deserialize)]
struct Request {
    args: Vec<String>,
}

#[derive(Debug, Clone)]
enum BrokerPhase {
    Starting,
    Ready,
    Failed { code: i32, stderr: String },
}

type PhaseWait = Arc<(Mutex<BrokerPhase>, Condvar)>;

struct StartedBroker {
    socket_path: PathBuf,
    exit_file: PathBuf,
    broker_pid: u32,
    phase: PhaseWait,
}

struct BrokerHandle {
    socket_path: PathBuf,
    exit_file: PathBuf,
    broker_pid: u32,
    /// Write-end пайпа в `stdin` брокера: держим открытым всю жизнь клиента.
    _keepalive: ChildStdin,
    phase: PhaseWait,
}

static BROKER: OnceLock<Mutex<Option<BrokerHandle>>> = OnceLock::new();

fn broker_slot() -> &'static Mutex<Option<BrokerHandle>> {
    BROKER.get_or_init(|| Mutex::new(None))
}

/// Разрешённые команды брокера (тот же фиксированный белый список, что у `Helper::serve`,
/// без рекурсивного `broker` и без системных `qd-native watch`/`reclaim`).
fn allowed_broker_args(args: &[String]) -> bool {
    match args.first().map(String::as_str) {
        Some("core") => args.len() >= 3,
        Some("qd") => args.len() == 3,
        Some("qd-sweep") => args.len() == 2,
        Some("qd-stop-external") => args.len() == 1,
        Some("qd-hosts") => args.len() == 2,
        Some("service-worker") => args.len() == 4,
        Some("killswitch") => {
            matches!(args.get(1).map(String::as_str), Some("apply" | "verify") if matches!(args.len(), 7 | 8))
                || matches!(args.get(1).map(String::as_str), Some("release") if args.len() == 2)
        }
        Some("qd-native") => {
            matches!(args.get(1).map(String::as_str), Some("acquire") if args.len() == 5)
                || matches!(args.get(1).map(String::as_str), Some("release") if args.len() == 3)
        }
        _ => false,
    }
}

/// Готов ли брокер выполнять команды без диалога пароля прямо сейчас.
pub fn is_ready() -> bool {
    let slot = broker_slot().lock().unwrap();
    let Some(handle) = slot.as_ref() else {
        return false;
    };
    let (lock, _) = &*handle.phase;
    matches!(*lock.lock().unwrap(), BrokerPhase::Ready) && process_alive(handle.broker_pid)
}

/// Закрытие keepalive велит брокеру остановить все дочерние процессы.
pub fn shutdown() {
    drop(broker_slot().lock().unwrap().take());
}

/// Ждёт ли брокер прямо сейчас ввода пароля в окне `pkexec`.
pub fn is_waiting_for_auth() -> bool {
    let slot = broker_slot().lock().unwrap();
    let Some(handle) = slot.as_ref() else {
        return false;
    };
    let (lock, _) = &*handle.phase;
    matches!(*lock.lock().unwrap(), BrokerPhase::Starting) && process_alive(handle.broker_pid)
}

/// Запустить (если ещё не запущен) единственный сессионный брокер `pkexec <exe> --helper broker`.
/// Возвращается сразу, не блокируя вызывающий поток на диалоге пароля.
fn ensure_started() -> Result<StartedBroker> {
    let mut slot = broker_slot().lock().unwrap();
    if let Some(existing) = slot.as_ref() {
        let (lock, _) = &*existing.phase;
        let phase = lock.lock().unwrap().clone();
        let usable = match phase {
            BrokerPhase::Starting | BrokerPhase::Ready => process_alive(existing.broker_pid),
            BrokerPhase::Failed { .. } => false,
        };
        if usable {
            return Ok(StartedBroker {
                socket_path: existing.socket_path.clone(),
                exit_file: existing.exit_file.clone(),
                broker_pid: existing.broker_pid,
                phase: Arc::clone(&existing.phase),
            });
        }
        *slot = None;
    }

    let dir = broker_dir()?;
    let pid = std::process::id();
    let nonce = getrandom::u64().map_err(|e| AppError::io(e.to_string()))?;
    let socket_path = PathBuf::from(format!("umiray-{pid}-{nonce:016x}"));
    let exit_file = dir.join(format!("broker-{pid}.exit"));
    let _ = std::fs::remove_file(&exit_file);

    let me = current_client_exe();
    let mut command = Command::new(
        crate::system::helper::tool("pkexec").ok_or_else(|| AppError::io("Не найден pkexec"))?,
    );
    command
        .arg(&me)
        .arg(FLAG)
        .arg("broker")
        .arg(&socket_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = crate::system::job::Job::spawn(command)
        .map_err(|e| AppError::io(format!("Не удалось вызвать pkexec: {e}")))?;

    let broker_pid = child.id();
    let keepalive = child
        .stdin
        .take()
        .ok_or_else(|| AppError::io("Не удалось открыть канал к брокеру прав"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let phase = Arc::new((Mutex::new(BrokerPhase::Starting), Condvar::new()));
    let watcher_phase = Arc::clone(&phase);
    let watcher_exit = exit_file.clone();

    std::thread::spawn(move || {
        watch_broker(child, stdout, stderr, watcher_phase, watcher_exit);
    });

    *slot = Some(BrokerHandle {
        socket_path: socket_path.clone(),
        exit_file: exit_file.clone(),
        broker_pid,
        _keepalive: keepalive,
        phase: Arc::clone(&phase),
    });

    Ok(StartedBroker {
        socket_path,
        exit_file,
        broker_pid,
        phase,
    })
}

fn watch_broker(
    mut child: Child,
    stdout: Option<std::process::ChildStdout>,
    stderr: Option<std::process::ChildStderr>,
    phase: PhaseWait,
    exit_file: PathBuf,
) {
    let stderr_handle = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(mut err) = stderr {
            let _ = err.read_to_string(&mut text);
        }
        text
    });

    let mut ready = false;
    if let Some(out) = stdout {
        let mut reader = BufReader::new(out);
        let mut line = String::new();
        while let Ok(n) = reader.read_line(&mut line) {
            if n == 0 {
                break;
            }
            if line.trim() == READY_LINE {
                ready = true;
                let (lock, cv) = &*phase;
                *lock.lock().unwrap() = BrokerPhase::Ready;
                cv.notify_all();
                // Продолжаем дренировать stdout, чтобы брокер не получил SIGPIPE.
            }
            line.clear();
        }
    }

    let status = child.wait().ok();
    let code = status.and_then(|s| s.code()).unwrap_or(1);
    let err_text = stderr_handle.join().unwrap_or_default().trim().to_string();

    if !ready {
        let _ = std::fs::write(&exit_file, format!("{code}\n{err_text}"));
        let (lock, cv) = &*phase;
        *lock.lock().unwrap() = BrokerPhase::Failed {
            code,
            stderr: err_text,
        };
        cv.notify_all();
    } else {
        // Брокер работал, но завершился: следующий запрос сможет поднять новый.
        let (lock, cv) = &*phase;
        *lock.lock().unwrap() = BrokerPhase::Failed {
            code,
            stderr: err_text,
        };
        cv.notify_all();
    }
}

/// Выполнить короткую команду через единый брокер и вернуть её stdout.
pub fn run_output(args: &[&str]) -> Result<String> {
    let started = ensure_started()?;
    let (lock, cv) = &*started.phase;
    let (guard, timed) = cv
        .wait_timeout_while(lock.lock().unwrap(), Duration::from_secs(120), |phase| {
            matches!(phase, BrokerPhase::Starting)
        })
        .unwrap();
    if timed.timed_out() {
        return Err(AppError::io("Истекло время подтверждения прав"));
    }
    match &*guard {
        BrokerPhase::Ready => {}
        BrokerPhase::Failed { code, stderr } => {
            if matches!(*code, 126 | 127) {
                return Err(AppError::io(format!("Система не дала прав: {stderr}")));
            }
            return Err(AppError::io(format!(
                "Помощник с правами не справился: {stderr}"
            )));
        }
        BrokerPhase::Starting => unreachable!(),
    }
    drop(guard);

    let (out_read, out_write) = make_pipe()?;
    let (err_read, err_write) = make_pipe()?;
    let dev_null_in = open_dev_null()?;

    let mut stream = connect_broker(&started.socket_path)
        .map_err(|e| AppError::io(format!("Не удалось подключиться к брокеру прав: {e}")))?;

    let req = Request {
        args: args.iter().map(|s| (*s).to_string()).collect(),
    };
    send_request(
        &stream,
        &req,
        [
            dev_null_in.as_raw_fd(),
            out_write.as_raw_fd(),
            err_write.as_raw_fd(),
        ],
    )?;
    drop(dev_null_in);
    drop(out_write);
    drop(err_write);

    let (send_out, receive_out) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = String::new();
        // SAFETY: владеем уникальным `out_read`.
        let mut file = unsafe { std::fs::File::from_raw_fd(out_read.into_raw_fd()) };
        let _ = file.read_to_string(&mut buf);
        let _ = send_out.send(buf);
    });

    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = String::new();
        // SAFETY: владеем уникальным `err_read`.
        let mut file = unsafe { std::fs::File::from_raw_fd(err_read.into_raw_fd()) };
        let _ = file.read_to_string(&mut buf);
        let _ = send.send(buf);
    });

    stream
        .set_read_timeout(Some(Duration::from_secs(40)))
        .map_err(|e| AppError::io(e.to_string()))?;
    let code = read_exit_code(&mut stream)
        .ok_or_else(|| AppError::io("Брокер не подтвердил выполнение команды"))?;
    let stdout = receive_out
        .recv_timeout(Duration::from_millis(500))
        .unwrap_or_default()
        .trim()
        .to_string();
    let said = receive
        .recv_timeout(Duration::from_millis(500))
        .unwrap_or_default()
        .trim()
        .to_string();

    if code == 0 {
        return Ok(stdout);
    }
    if matches!(code, 126 | 127) {
        return Err(AppError::io(format!("Система не дала прав: {said}")));
    }
    Err(AppError::io(format!(
        "Помощник с правами не справился: {said}"
    )))
}

/// Построить `Command` для долгого процесса (`core`, `qd`), запускаемого через брокер.
/// Не блокирует вызывающий поток: окно пароля `pkexec` при необходимости открывается в фоне,
/// а прокси-процесс дожидается готовности сокета.
pub fn command(args: &[&OsStr]) -> Command {
    match ensure_started() {
        Ok(started) => {
            let mut cmd = Command::new(current_client_exe());
            cmd.arg(PROXY_FLAG)
                .arg(started.socket_path)
                .arg(started.exit_file)
                .arg(started.broker_pid.to_string())
                .args(args);
            cmd
        }
        Err(err) => {
            let mut cmd = Command::new(current_client_exe());
            cmd.arg(PROXY_FLAG).arg(err.to_string());
            cmd
        }
    }
}

/// Точка входа `--helper-proxy <socket> <exit_file> <broker_pid> <args...>`.
/// Работает от имени пользователя и пересылает свои `stdin/stdout/stderr` в брокер.
pub fn run_proxy(args: &[String]) -> i32 {
    if let [reason] = args {
        eprintln!("{reason}");
        return 1;
    }
    let [socket_str, exit_str, pid_str, rest @ ..] = args else {
        eprintln!("неверные аргументы прокси помощника");
        return 1;
    };
    let socket_path = Path::new(socket_str);
    let exit_file = Path::new(exit_str);
    let broker_pid: u32 = match pid_str.parse() {
        Ok(pid) => pid,
        Err(_) => {
            eprintln!("неверный pid брокера");
            return 1;
        }
    };

    // Ждём появления сокета, пока пользователь вводит пароль в окне pkexec.
    let deadline = Instant::now() + Duration::from_secs(120);
    let stream = loop {
        if Instant::now() >= deadline {
            return 126;
        }
        match connect_broker(socket_path) {
            Ok(stream) => break stream,
            Err(_) => {
                if exit_file.is_file() {
                    let text = std::fs::read_to_string(exit_file).unwrap_or_default();
                    let mut lines = text.lines();
                    let code = lines
                        .next()
                        .and_then(|l| l.trim().parse::<i32>().ok())
                        .unwrap_or(126);
                    let rest_err: Vec<&str> = lines.collect();
                    if !rest_err.is_empty() {
                        eprintln!("{}", rest_err.join("\n"));
                    }
                    return code;
                }
                if !process_alive(broker_pid) {
                    return 126;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
        }
    };

    let req = Request {
        args: rest.to_vec(),
    };
    if let Err(err) = send_request(&stream, &req, [0, 1, 2]) {
        eprintln!("{err}");
        return 1;
    }

    // При остановке закрываем только запись, чтобы получить подтверждение от брокера.
    PROXY_SOCKET.store(stream.as_raw_fd(), Ordering::SeqCst);
    install_proxy_signal_handlers();

    let mut stream = stream;
    let code = read_exit_code(&mut stream).unwrap_or(1);
    PROXY_SOCKET.store(-1, Ordering::SeqCst);
    code
}

/// Корневая сторона: `--helper broker <socket_path>`.
pub fn run_broker(socket_str: &str, uid: u32) -> std::result::Result<(), String> {
    let addr = broker_address(Path::new(socket_str)).map_err(|e| e.to_string())?;

    // Если родитель (`pkexec`) умрёт, получить SIGTERM.
    // SAFETY: стандартный prctl.
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
    }

    let listener = UnixListener::bind_addr(&addr)
        .map_err(|e| format!("не удалось открыть сокет брокера: {e}"))?;

    listener
        .set_nonblocking(true)
        .map_err(|e| format!("nonblocking сокета брокера: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let active_native_qd: Arc<Mutex<Option<(String, u32)>>> = Arc::new(Mutex::new(None));
    let active_service_ks: Arc<Mutex<Option<(String, String)>>> = Arc::new(Mutex::new(None));
    let mut handlers: Vec<std::thread::JoinHandle<()>> = Vec::new();
    install_broker_signal_handlers(Arc::clone(&stop));

    // Watchdog на `stdin` (fd 0): закрытие write-end при завершении или падении клиента
    // мгновенно возвращает EOF и останавливает брокер вместе с дочерними ядрами.
    let stop_stdin = Arc::clone(&stop);
    std::thread::spawn(move || {
        let mut buf = [0u8; 64];
        loop {
            // SAFETY: читаем стандартный fd 0 до EOF.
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

    // Сообщаем клиенту, что сокет готов к подключениям.
    println!("{READY_LINE}");
    let _ = std::io::stdout().flush();

    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                if !peer_matches_uid(&stream, uid) {
                    continue;
                }
                let _ = stream.set_nonblocking(false);
                handlers.retain(|handle| !handle.is_finished());
                if handlers.len() >= 32 {
                    continue;
                }
                let stop_ref = Arc::clone(&stop);
                let native_ref = Arc::clone(&active_native_qd);
                let svc_ks_ref = Arc::clone(&active_service_ks);
                handlers.push(std::thread::spawn(move || {
                    handle_client(stream, uid, stop_ref, native_ref, svc_ks_ref);
                }));
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }

    // Только поток, который владеет Child и ещё не получил статус выхода,
    // вправе сигналить процессу. Копия списка PID устаревает при завершении ядра.
    drop(listener);
    let deadline = Instant::now() + Duration::from_secs(6);
    while handlers.iter().any(|h| !h.is_finished()) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    // Если GUI умер (EOF/SIGKILL), пока в nftables действовало временное исключение
    // служебной cgroup v2, снимаем его, оставляя постоянную политику `Blocked` (T-215).
    if let Some((lan, qd_nodes)) = active_service_ks.lock().unwrap().take() {
        crate::system::helper::strip_service_cgroup_on_exit(&lan, &qd_nodes);
    }
    // Если GUI умер (EOF/SIGKILL), не успев выполнить штатный qd-native release,
    // брокер восстанавливает нативный QD после завершения всех встроенных ядер (D-207).
    if let Some((session_id, owner_uid)) = active_native_qd.lock().unwrap().take() {
        let _ = crate::system::helper::reclaim_native_qd(&session_id, &owner_uid.to_string());
    }
    Ok(())
}

fn handle_client(
    mut stream: UnixStream,
    uid: u32,
    stop: Arc<AtomicBool>,
    active_native_qd: Arc<Mutex<Option<(String, u32)>>>,
    active_service_ks: Arc<Mutex<Option<(String, String)>>>,
) {
    let Ok((req, fds)) = recv_request(&stream) else {
        return;
    };
    let [fd_in, fd_out, fd_err] = fds;

    if stop.load(Ordering::SeqCst) {
        return;
    }
    if !allowed_broker_args(&req.args) {
        let _ = write_fd(
            fd_err.as_raw_fd(),
            "неизвестная команда помощника\n".as_bytes(),
        );
        let _ = write_exit_code(&mut stream, 1);
        return;
    }

    // SAFETY: `fds` — уникальные дескрипторы, полученные через `SCM_RIGHTS`.
    let stdin = unsafe { Stdio::from_raw_fd(fd_in.into_raw_fd()) };
    let stdout = unsafe { Stdio::from_raw_fd(fd_out.into_raw_fd()) };
    let stderr = unsafe { Stdio::from_raw_fd(fd_err.into_raw_fd()) };

    // Подкоманду выполняет тот же одобренный образ, даже если на диске уже обновление.
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg(FLAG)
        .args(&req.args)
        .env("PKEXEC_UID", uid.to_string())
        .stdin(stdin)
        .stdout(stdout)
        .stderr(stderr);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            let _ = stream.write_all(&1i32.to_le_bytes());
            eprintln!("брокер: не удалось запустить помощник: {err}");
            return;
        }
    };

    let child_pid = child.id();

    // Если прокси-клиент закрыл сокет (клиент остановил ядро или убил прокси),
    // гасим реальный дочерний процесс.
    let _ = stream.set_nonblocking(true);
    let mut peer_closed = false;
    let mut kill_deadline: Option<Instant> = None;

    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(1),
            Ok(None) => {}
            Err(_) => break 1,
        }

        if stop.load(Ordering::SeqCst) {
            peer_closed = true;
        } else if !peer_closed {
            let mut probe = [0u8; 1];
            match stream.read(&mut probe) {
                Ok(0) => peer_closed = true,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => peer_closed = true,
            }
        }

        if peer_closed {
            match kill_deadline {
                None => {
                    // SAFETY: отправляем SIGTERM нашему дочернему процессу.
                    unsafe { libc::kill(child_pid as libc::pid_t, libc::SIGTERM) };
                    kill_deadline = Some(Instant::now() + Duration::from_secs(3));
                }
                Some(deadline) if Instant::now() >= deadline => {
                    // SAFETY: добиваем зависший дочерний процесс.
                    unsafe { libc::kill(child_pid as libc::pid_t, libc::SIGKILL) };
                    kill_deadline = Some(Instant::now() + Duration::from_secs(10));
                }
                _ => {}
            }
        }

        std::thread::sleep(Duration::from_millis(25));
    };

    let _ = stream.set_nonblocking(false);
    if exit_code == 0 {
        match req.args.as_slice() {
            [cmd, action, _, _, session_id] if cmd == "qd-native" && action == "acquire" => {
                *active_native_qd.lock().unwrap() = Some((session_id.clone(), uid));
            }
            [cmd, action, session_id] if cmd == "qd-native" && action == "release" => {
                let mut slot = active_native_qd.lock().unwrap();
                if slot.as_ref().is_some_and(|(id, _)| id == session_id) {
                    *slot = None;
                }
            }
            [cmd, action, _, _, _, lan, qd_nodes, service_cg]
                if cmd == "killswitch" && action == "apply" =>
            {
                let mut slot = active_service_ks.lock().unwrap();
                if service_cg != "-" && !service_cg.is_empty() {
                    *slot = Some((lan.clone(), qd_nodes.clone()));
                } else {
                    *slot = None;
                }
            }
            [cmd, action, ..]
                if cmd == "killswitch" && matches!(action.as_str(), "apply" | "release") =>
            {
                *active_service_ks.lock().unwrap() = None;
            }
            _ => {}
        }
    }
    let _ = write_exit_code(&mut stream, exit_code);
}

fn broker_dir() -> Result<PathBuf> {
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .map(|base| base.join(crate::paths::APP_NAME))
        .unwrap_or_else(|| crate::paths::Paths::root().join("broker"));
    if !dir.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|e| AppError::io(format!("каталог брокера {}: {e}", dir.display())))?;
    }
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    Ok(dir)
}

// Абстрактный сокет не создаёт файлов в пользовательском каталоге. Удостоверяем
// обе стороны по учётным данным ядра до передачи каких-либо дескрипторов.
fn broker_address(name: &Path) -> std::io::Result<SocketAddr> {
    let name = name.as_os_str().as_encoded_bytes();
    if !name.starts_with(b"umiray-")
        || !name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    {
        return Err(std::io::Error::other("Неверное имя брокера"));
    }
    SocketAddr::from_abstract_name(name)
}

fn connect_broker(name: &Path) -> std::io::Result<UnixStream> {
    let stream = UnixStream::connect_addr(&broker_address(name)?)?;
    if !peer_matches_uid(&stream, 0) {
        return Err(std::io::Error::other(
            "Сокет не принадлежит системному брокеру",
        ));
    }
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    Ok(stream)
}

fn peer_matches_uid(stream: &UnixStream, expected_uid: u32) -> bool {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: корректный размер структуры ucred для SO_PEERCRED.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    rc == 0 && cred.uid == expected_uid
}

fn send_request(stream: &UnixStream, req: &Request, fds: [RawFd; 3]) -> Result<()> {
    let payload =
        serde_json::to_vec(req).map_err(|e| AppError::io(format!("сериализация запроса: {e}")))?;
    if payload.len() > MAX_PAYLOAD {
        return Err(AppError::io("слишком большой запрос к брокеру"));
    }

    let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&payload);
    let payload = frame;
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut cmsg_buf =
        vec![0u8; unsafe { libc::CMSG_SPACE(std::mem::size_of_val(&fds) as u32) } as usize];
    // SAFETY: стандартная сборка msghdr + SCM_RIGHTS.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_buf.len();

        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(AppError::io("не удалось собрать CMSG для SCM_RIGHTS"));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of_val(&fds) as u32) as usize;
        std::ptr::copy_nonoverlapping(
            fds.as_ptr().cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            std::mem::size_of_val(&fds),
        );

        let sent = libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL);
        if sent <= 0 {
            return Err(AppError::io(format!(
                "sendmsg к брокеру: {}",
                std::io::Error::last_os_error()
            )));
        }
        (&*stream)
            .write_all(&payload[sent as usize..])
            .map_err(|e| AppError::io(e.to_string()))?;
    }
    Ok(())
}

fn recv_request(stream: &UnixStream) -> std::result::Result<(Request, [OwnedFd; 3]), String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let mut buf = [0u8; 4];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut cmsg_buf =
        vec![0u8; unsafe { libc::CMSG_SPACE((std::mem::size_of::<RawFd>() * 3) as u32) } as usize];

    let mut received_fds: Vec<OwnedFd> = Vec::new();
    let n = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_buf.len();

        let n = libc::recvmsg(stream.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC);
        if n <= 0 {
            return Err("пустой запрос к брокеру".to_string());
        }
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data_len = (*cmsg).cmsg_len.saturating_sub(libc::CMSG_LEN(0) as usize);
                let count = data_len / std::mem::size_of::<RawFd>();
                let ptr = libc::CMSG_DATA(cmsg);
                for idx in 0..count {
                    let mut raw: RawFd = -1;
                    std::ptr::copy_nonoverlapping(
                        ptr.add(idx * std::mem::size_of::<RawFd>()),
                        (&mut raw as *mut RawFd).cast::<u8>(),
                        std::mem::size_of::<RawFd>(),
                    );
                    if raw >= 0 {
                        received_fds.push(OwnedFd::from_raw_fd(raw));
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err("обрезаны дескрипторы запроса".into());
        }
        n as usize
    };

    if received_fds.len() != 3 {
        return Err(format!("ожидалось 3 fd, получено {}", received_fds.len()));
    }
    (&*stream)
        .read_exact(&mut buf[n..])
        .map_err(|e| e.to_string())?;
    let size = u32::from_be_bytes(buf) as usize;
    if size == 0 || size > MAX_PAYLOAD {
        return Err("недопустимая длина сообщения".into());
    }
    let mut payload = vec![0; size];
    (&*stream)
        .read_exact(&mut payload)
        .map_err(|e| e.to_string())?;
    let req: Request =
        serde_json::from_slice(&payload).map_err(|e| format!("неверный JSON запроса: {e}"))?;
    let [a, b, c]: [OwnedFd; 3] = received_fds
        .try_into()
        .map_err(|_| "ожидалось 3 fd".to_string())?;
    Ok((req, [a, b, c]))
}

fn write_exit_code(stream: &mut UnixStream, code: i32) -> std::io::Result<()> {
    stream.write_all(&code.to_le_bytes())
}

fn read_exit_code(stream: &mut UnixStream) -> Option<i32> {
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).ok()?;
    Some(i32::from_le_bytes(buf))
}

fn make_pipe() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1 as RawFd; 2];
    // SAFETY: стандартный pipe2 с O_CLOEXEC.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(AppError::io(format!(
            "pipe2: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: оба fd только что созданы pipe2.
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

fn open_dev_null() -> Result<OwnedFd> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .map_err(|e| AppError::io(format!("/dev/null: {e}")))?;
    Ok(file.into())
}

fn write_fd(fd: RawFd, data: &[u8]) -> std::io::Result<()> {
    // SAFETY: запись в открытый валидный fd.
    let rc = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn process_alive(pid: u32) -> bool {
    Path::new("/proc").join(pid.to_string()).exists()
}

static BROKER_STOP_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();

extern "C" fn on_broker_signal(_: libc::c_int) {
    if let Some(flag) = BROKER_STOP_FLAG.get() {
        flag.store(true, Ordering::SeqCst);
    }
}

fn install_broker_signal_handlers(stop: Arc<AtomicBool>) {
    let _ = BROKER_STOP_FLAG.set(stop);
    // SAFETY: async-signal-safe обработчик (только AtomicBool::store).
    unsafe {
        libc::signal(
            libc::SIGTERM,
            on_broker_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            on_broker_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGHUP,
            on_broker_signal as *const () as libc::sighandler_t,
        );
    }
}

static PROXY_SOCKET: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

extern "C" fn on_proxy_signal(_: libc::c_int) {
    let fd = PROXY_SOCKET.load(Ordering::SeqCst);
    if fd >= 0 {
        // SAFETY: shutdown — async-signal-safe, дескриптор жив до выхода прокси.
        unsafe { libc::shutdown(fd, libc::SHUT_WR) };
    }
}

fn install_proxy_signal_handlers() {
    // SAFETY: обработчик использует только атомарное чтение и shutdown.
    unsafe {
        libc::signal(
            libc::SIGTERM,
            on_proxy_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            on_proxy_signal as *const () as libc::sighandler_t,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_stop_keeps_channel_for_completion() {
        let (mut client, mut broker) = UnixStream::pair().unwrap();
        broker
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        PROXY_SOCKET.store(client.as_raw_fd(), Ordering::SeqCst);
        on_proxy_signal(libc::SIGTERM);
        PROXY_SOCKET.store(-1, Ordering::SeqCst);
        assert_eq!(broker.read(&mut [0]).unwrap(), 0);
        write_exit_code(&mut broker, 42).unwrap();
        assert_eq!(read_exit_code(&mut client), Some(42));
    }

    #[test]
    fn scm_rights_round_trips_request_and_pipes() {
        let (a, b) = UnixStream::pair().unwrap();
        let (r1, w1) = make_pipe().unwrap();
        let (r2, w2) = make_pipe().unwrap();
        let (r3, w3) = make_pipe().unwrap();

        let req = Request {
            args: vec!["killswitch".into(), "release".into()],
        };
        send_request(&a, &req, [r1.as_raw_fd(), w2.as_raw_fd(), w3.as_raw_fd()]).unwrap();
        drop((r1, w2, w3));

        let (got, [fd_in, fd_out, fd_err]) = recv_request(&b).unwrap();
        assert_eq!(got.args, req.args);

        write_fd(w1.as_raw_fd(), b"in").unwrap();
        write_fd(fd_out.as_raw_fd(), b"out").unwrap();
        write_fd(fd_err.as_raw_fd(), b"err").unwrap();
        drop((w1, fd_out, fd_err));

        let mut buf = [0u8; 8];
        let mut f_in = unsafe { std::fs::File::from_raw_fd(fd_in.into_raw_fd()) };
        let n = f_in.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"in");

        let mut f_out = unsafe { std::fs::File::from_raw_fd(r2.into_raw_fd()) };
        let n = f_out.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"out");

        let mut f_err = unsafe { std::fs::File::from_raw_fd(r3.into_raw_fd()) };
        let n = f_err.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"err");
    }

    #[test]
    fn peer_cred_matches_current_user() {
        let (a, _b) = UnixStream::pair().unwrap();
        let uid = unsafe { libc::geteuid() };
        assert!(peer_matches_uid(&a, uid));
        assert!(!peer_matches_uid(&a, uid.wrapping_add(1)));
    }

    #[test]
    fn broker_whitelist_blocks_unknown_and_recursive_commands() {
        assert!(allowed_broker_args(&[
            "killswitch".into(),
            "release".into()
        ]));
        assert!(allowed_broker_args(&[
            "killswitch".into(),
            "apply".into(),
            "mihomo".into(),
            "Meta".into(),
            "6666".into(),
            "1".into(),
            "0".into(),
        ]));
        assert!(allowed_broker_args(&[
            "killswitch".into(),
            "verify".into(),
            "blocked".into(),
            "-".into(),
            "0".into(),
            "1".into(),
            "0".into(),
        ]));
        assert!(!allowed_broker_args(&[
            "killswitch".into(),
            "apply".into(),
            "Meta".into(),
            "6666".into(),
        ]));
        assert!(allowed_broker_args(&[
            "qd-native".into(),
            "acquire".into(),
            "123".into(),
            "456".into(),
            "sess-1".into(),
        ]));
        assert!(allowed_broker_args(&[
            "qd-native".into(),
            "release".into(),
            "sess-1".into(),
        ]));
        assert!(!allowed_broker_args(&[
            "qd-native".into(),
            "watch".into(),
            "123".into(),
            "456".into(),
            "sess-1".into(),
            "1000".into(),
        ]));
        assert!(!allowed_broker_args(&[
            "qd-native".into(),
            "reclaim".into(),
            "sess-1".into(),
            "1000".into(),
        ]));
        assert!(allowed_broker_args(&["qd-stop-external".into()]));
        assert!(!allowed_broker_args(&[
            "qd-stop-external".into(),
            "extra".into()
        ]));
        assert!(!allowed_broker_args(&["auth".into(), "grant".into()]));
        assert!(!allowed_broker_args(&["auth".into(), "revoke".into()]));
        assert!(allowed_broker_args(&[
            "qd".into(),
            "/a/qd".into(),
            "/a/client.db".into()
        ]));
        assert!(!allowed_broker_args(&[
            "broker".into(),
            "/tmp/x.sock".into()
        ]));
        assert!(!allowed_broker_args(&[
            "rm".into(),
            "-rf".into(),
            "/".into()
        ]));
    }
}
