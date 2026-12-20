//! Помощник с правами root (D-173, D-206): тот же бинарь клиента, запущенный через `pkexec`.
//!
//! Разделён на два независимых действия polkit:
//! - `--helper` (`com.umiray.client.helper`): сеансовые сетевые операции (CAP_NET_ADMIN для
//!   mihomo/miray, запуск проверенной неизменяемой копии qd, nftables kill switch, сеансовый брокер).
//! - `--helper-admin` (`com.umiray.client.admin`): управление постоянным правилом polkit для
//!   конкретного локального пользователя. Всегда требует свежего `auth_admin`, недоступно из брокера
//!   и не разрешено для dev/локальных сборок.

#[path = "killswitch.rs"]
mod linux_killswitch;
pub(crate) fn strip_service_cgroup_on_exit(lan: &str, qd_nodes: &str) {
    let _ = linux_killswitch::apply_args("blocked", "-", "0", lan, qd_nodes, "-");
}
#[path = "polkit.rs"]
mod polkit;
use polkit::*;
#[path = "qd_native.rs"]
mod qd_native;
pub(crate) use qd_native::{
    has_owner_record as native_qd_owner_exists, read_proc_start_ticks,
    reclaim_args as reclaim_native_qd,
};
#[path = "qd_peers.rs"]
mod qd_peers;
#[path = "qd_run.rs"]
mod qd_run;
pub(crate) use qd_run::cmdline_targets_user_state;
use qd_run::*;
#[path = "qd_state.rs"]
mod qd_state;
use qd_state::*;
#[path = "qd_binary.rs"]
mod qd_binary;
use qd_binary::*;
#[path = "qd_mount.rs"]
mod qd_mount;

use std::ffi::{CString, OsStr};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::error::{AppError, Result};
use crate::system::broker;

/// Первый аргумент помощника (сеансовые сетевые операции) — действие `com.umiray.client.helper`.
pub const FLAG: &str = "--helper";

/// Первый аргумент административного помощника (управление политикой) — действие `com.umiray.client.admin`.
pub const ADMIN_FLAG: &str = "--helper-admin";

/// Проверенный SHA-256 официального Linux amd64 бинаря `qd-client` (v0.4.5-alpha).
pub const PINNED_QD_SHA256: &str =
    "b6713153487ac3a54ee6b3cf5f84720f672c382143e5fd545c1c0cc062630a7b";

/// Верхний предел размера бинаря qd при чтении в память для проверки SHA-256.
const MAX_QD_BINARY_SIZE: u64 = 128 * 1024 * 1024;

/// Корневой каталог для неизменяемой копии qd, принадлежащей root.
const TRUSTED_QD_DIR: &str = if cfg!(debug_assertions) {
    "/var/lib/umiray-dev"
} else {
    "/var/lib/umiray"
};

/// Адрес внутри сети туннеля, куда resolved шлёт запросы: ядро перехватывает любой `:53`
/// (`dns-hijack`), а маршрут к нему идёт через адаптер. ponytail: сеть туннеля — умолчание
/// ядра `198.18.0.1/30`; свой `inet4-address` в конфиге потребует брать адрес оттуда.
const TUN_DNS: &str = "198.18.0.2";

/// Сколько ждём адаптер, чтобы прописать ему DNS: ядро поднимает его за доли секунды.
const DEVICE_WAIT: Duration = Duration::from_secs(20);

/// Сколько ждём штатного выхода qd после SIGTERM перед принудительным SIGKILL.
const QD_STOP_GRACE: Duration = Duration::from_millis(2500);

/// Сколько храним результат опроса `pkcheck`, чтобы не дергать D-Bus на каждый тик UI,
/// но быстро видеть внешнее удаление правила polkit.
const PASSWORDLESS_TTL: Duration = Duration::from_secs(2);

/// Таблица nftables клиента (своя у отладочной сборки, D-150). Удаляется целиком — так
/// снимается и запрет, оставшийся от прошлой жизни клиента.
const TABLE: &str = if cfg!(debug_assertions) {
    "umiray_dev"
} else {
    "umiray"
};

const POLKIT_ACTIONS_DIR: &str = "/usr/share/polkit-1/actions";
const POLKIT_RULES_DIR: &str = "/etc/polkit-1/rules.d";
const POLKIT_PKLA_DIR: &str = "/etc/polkit-1/localauthority/50-local.d";
const PACKAGED_CLIENT_PATH: &str = "/usr/bin/umiray";
const PACKAGED_POLICY_FILE: &str = "com.umiray.client.policy";
const HELPER_ACTION_ID: &str = "com.umiray.client.helper";

static PASSWORDLESS_CACHE: Mutex<Option<(bool, Instant)>> = Mutex::new(None);
static QD_STOP_FLAG: AtomicBool = AtomicBool::new(false);

struct Caller {
    uid: u32,
    gid: u32,
    name: String,
    home: PathBuf,
}

pub struct Helper;

impl Helper {
    /// Команда, которая выполнит `args` от root.
    ///
    /// - Если клиент уже root — запускается напрямую.
    /// - Иначе всегда идёт через единый сессионный брокер (`--helper broker` + `--helper-proxy`):
    ///   при включённом постоянном правиле polkit брокер поднимается молча без пароля, а
    ///   дочерний процесс в клиенте остаётся пользовательским прокси и всегда останавливается
    ///   без `EPERM` (T-199 #7).
    pub fn command(args: &[&OsStr]) -> Command {
        if is_root() {
            let mut command = Command::new(current_client_exe());
            command.arg(FLAG).args(args);
            return command;
        }
        broker::command(args)
    }

    /// Выполнить короткую команду от root и дождаться результата.
    pub fn run(args: &[&str]) -> Result<()> {
        Self::run_output(args).map(|_| ())
    }

    /// Выполнить короткую команду от root и вернуть её stdout.
    pub fn run_output(args: &[&str]) -> Result<String> {
        if !is_root() {
            return broker::run_output(args);
        }
        run_direct_helper_output(FLAG, args)
    }

    /// Поддерживает ли текущая копия клиента постоянное правило polkit без пароля.
    /// Разрешено только для установленного системного пакета `/usr/bin/umiray` (не dev и не
    /// редактируемые пользователем локальные сборки).
    pub fn can_manage_passwordless() -> bool {
        !is_root() && is_trusted_packaged_client(&current_client_exe(), !cfg!(debug_assertions))
    }

    /// Есть ли активное постоянное правило polkit (`Result.YES` для `com.umiray.client.helper`)
    /// для текущего локального пользователя и установленного пакета.
    pub fn passwordless_enabled() -> bool {
        if is_root() {
            return true;
        }
        let exe = current_client_exe();
        if !is_trusted_packaged_client(&exe, !cfg!(debug_assertions)) {
            return false;
        }
        let mut cache = PASSWORDLESS_CACHE.lock().unwrap();
        if let Some((known, at)) = *cache {
            if at.elapsed() < PASSWORDLESS_TTL {
                return known;
            }
        }
        let fresh = check_live_polkit_passwordless(&exe);
        *cache = Some((fresh, Instant::now()));
        fresh
    }

    /// Включить или выключить постоянное правило polkit для текущего пользователя.
    ///
    /// Всегда запрашивает отдельное подтверждение администратора через `--helper-admin`
    /// (`com.umiray.client.admin`, `auth_admin`), минуя сеансовый брокер. При отзыве
    /// немедленно завершает живой брокер и привилегированный qd пользователя.
    pub fn set_passwordless(on: bool) -> Result<()> {
        if on && !Self::can_manage_passwordless() {
            return Err(AppError::invalid(
                "Постоянное разрешение без пароля доступно только для установленного \
                 системного пакета /usr/bin/umiray.",
            ));
        }
        let action = if on { "grant" } else { "revoke" };
        if is_root() {
            let res = if on { auth_grant() } else { auth_revoke() };
            res.map_err(AppError::io)?;
        } else {
            run_admin_pkexec(&["auth", action])?;
        }
        if !on {
            broker::shutdown();
        }
        *PASSWORDLESS_CACHE.lock().unwrap() = None;
        if !is_root() {
            // polkitd перечитывает /etc/polkit-1/rules.d асинхронно через GFileMonitor:
            // дожидаемся применения правила до ответа команде, чтобы тумблер не отпрыгнул.
            let exe = current_client_exe();
            let deadline = Instant::now() + Duration::from_millis(1500);
            let mut observed = check_live_polkit_passwordless(&exe);
            while observed != on && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
                observed = check_live_polkit_passwordless(&exe);
            }
            *PASSWORDLESS_CACHE.lock().unwrap() = Some((observed, Instant::now()));
        }
        Ok(())
    }

    /// Есть ли чем получить права.
    pub fn available() -> bool {
        is_root() || tool("pkexec").is_some()
    }

    /// Чем pkexec объяснил отказ: 126 — человек нажал «Отмена», 127 — polkit не разрешил
    /// (сеанс не у экрана или нет агента, который спросил бы пароль).
    pub fn refused(code: Option<i32>) -> Option<&'static str> {
        match code? {
            126 => Some("Запрос прав отклонён — подключение не поднято."),
            127 => Some(
                "Система не дала прав: polkit не разрешил запуск. Так бывает при автозапуске до \
                 готовности агента polkit, вне сеанса у экрана (ssh) или без агента polkit в окружении.",
            ),
            _ => None,
        }
    }

    /// Точка входа помощника. `None` — это не помощник, клиент идёт дальше.
    pub fn serve(args: &[String]) -> Option<i32> {
        match args.get(1).map(String::as_str) {
            Some(flag) if flag == broker::PROXY_FLAG => {
                Some(broker::run_proxy(args.get(2..).unwrap_or_default()))
            }
            Some(flag) if flag == crate::system::service_net::worker::RUN_FLAG => {
                Some(crate::system::service_net::worker::run_unprivileged_worker(
                    args.get(2..).unwrap_or_default(),
                ))
            }
            Some(ADMIN_FLAG | FLAG) if !is_root() => {
                Some(finish_serve(Err("Нужны права администратора".into())))
            }
            Some(ADMIN_FLAG) => {
                let done = match args.get(2..).unwrap_or_default() {
                    [command, action] if command == "auth" && action == "grant" => auth_grant(),
                    [command, action] if command == "auth" && action == "revoke" => auth_revoke(),
                    _ => Err("неизвестная административная команда помощника".to_string()),
                };
                Some(finish_serve(done))
            }
            Some(FLAG) => {
                let done = match args.get(2..).unwrap_or_default() {
                    [command, socket_path] if command == "broker" => {
                        caller().and_then(|c| broker::run_broker(socket_path, c.uid))
                    }
                    [command, device, core, rest @ ..] if command == "core" => {
                        run_core(device, core, rest)
                    }
                    [command, binary, state_path] if command == "qd" => run_qd(binary, state_path),
                    [command, binary] if command == "qd-sweep" => sweep_qd(binary),
                    [command] if command == "qd-stop-external" => stop_external_qd_only(),
                    [command, entries] if command == "qd-hosts" => {
                        caller().and_then(|c| qd_mount::write_qd_hosts(c.uid, entries))
                    }
                    [command, socket_name, owner_pid, owner_ticks]
                        if command == "service-worker" =>
                    {
                        caller().and_then(|c| {
                            crate::system::service_net::worker::helper_spawn_worker(
                                socket_name,
                                owner_pid,
                                owner_ticks,
                                c.uid,
                                c.gid,
                            )
                        })
                    }
                    [command, action, kind, device, mark, lan, qd_nodes]
                        if command == "killswitch" && action == "apply" =>
                    {
                        linux_killswitch::apply_args(kind, device, mark, lan, qd_nodes, "-")
                    }
                    [command, action, kind, device, mark, lan, qd_nodes, service_cg]
                        if command == "killswitch" && action == "apply" =>
                    {
                        linux_killswitch::apply_args(kind, device, mark, lan, qd_nodes, service_cg)
                    }
                    [command, action, kind, device, mark, lan, qd_nodes]
                        if command == "killswitch" && action == "verify" =>
                    {
                        linux_killswitch::verify_args(kind, device, mark, lan, qd_nodes, "-")
                    }
                    [command, action, kind, device, mark, lan, qd_nodes, service_cg]
                        if command == "killswitch" && action == "verify" =>
                    {
                        linux_killswitch::verify_args(kind, device, mark, lan, qd_nodes, service_cg)
                    }
                    [command, action] if command == "killswitch" && action == "release" => {
                        linux_killswitch::release()
                    }
                    [command, action, owner_pid, owner_ticks, session_id]
                        if command == "qd-native" && action == "acquire" =>
                    {
                        caller().and_then(|c| {
                            qd_native::acquire_args(owner_pid, owner_ticks, session_id, c.uid)
                        })
                    }
                    [command, action, session_id]
                        if command == "qd-native" && action == "release" =>
                    {
                        caller().and_then(|c| qd_native::release_args(session_id, c.uid))
                    }
                    [command, action, owner_pid, owner_ticks, session_id, owner_uid]
                        if command == "qd-native" && action == "watch" =>
                    {
                        qd_native::watch_args(owner_pid, owner_ticks, session_id, owner_uid)
                    }
                    [command, action, session_id, owner_uid]
                        if command == "qd-native" && action == "reclaim" =>
                    {
                        qd_native::reclaim_args(session_id, owner_uid)
                    }
                    _ => Err("неизвестная команда помощника".to_string()),
                };
                Some(finish_serve(done))
            }
            _ => None,
        }
    }
}

fn finish_serve(done: std::result::Result<(), String>) -> i32 {
    match done {
        Ok(()) => 0,
        Err(why) => {
            eprintln!("{why}");
            1
        }
    }
}

fn run_direct_helper_output(flag: &str, args: &[&str]) -> Result<String> {
    let me = current_client_exe();
    let out = Command::new(me)
        .arg(flag)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| AppError::io(format!("Не удалось вызвать помощник: {e}")))?;
    parse_helper_output(out)
}

fn run_admin_pkexec(args: &[&str]) -> Result<()> {
    let me = current_client_exe();
    let out = Command::new(tool("pkexec").ok_or_else(|| AppError::io("Не найден pkexec"))?)
        .arg(me)
        .arg(ADMIN_FLAG)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| AppError::io(format!("Не удалось вызвать pkexec: {e}")))?;
    parse_helper_output(out).map(|_| ())
}

fn parse_helper_output(out: std::process::Output) -> Result<String> {
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
    }
    let said = String::from_utf8_lossy(&out.stderr).trim().to_string();
    // 126 и 127 — ответ самого pkexec: человек отказал или polkit не разрешил. Не
    // `NeedsElevation`: кнопка «перезапустить с правами» здесь ничего бы не дала.
    if matches!(out.status.code(), Some(126 | 127)) {
        return Err(AppError::io(format!("Система не дала прав: {said}")));
    }
    Err(AppError::io(format!(
        "Помощник с правами не справился: {said}"
    )))
}

pub(crate) fn current_client_exe() -> PathBuf {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("umiray"));
    let raw = exe.to_string_lossy();
    let cleaned = if let Some(clean) = raw.strip_suffix(" (deleted)") {
        let candidate = PathBuf::from(clean);
        if candidate.is_file() {
            candidate
        } else {
            exe
        }
    } else {
        exe
    };
    std::fs::canonicalize(&cleaned).unwrap_or(cleaned)
}

/// Путь доверенной неизменяемой копии qd, принадлежащей root.
pub(crate) fn trusted_qd_binary_path() -> PathBuf {
    Path::new(TRUSTED_QD_DIR).join(crate::paths::QD_NAME)
}

pub(crate) fn is_root() -> bool {
    // SAFETY: только чтение идентификатора.
    unsafe { libc::geteuid() == 0 }
}

/// Пользователь, позвавший pkexec: uid, gid, имя и домашний каталог. Без pkexec — root.
fn caller() -> std::result::Result<Caller, String> {
    let uid: u32 = match std::env::var("PKEXEC_UID") {
        Ok(value) => value.parse().map_err(|_| "Некорректный PKEXEC_UID")?,
        Err(std::env::VarError::NotPresent) => 0,
        Err(_) => return Err("Некорректный PKEXEC_UID".into()),
    };
    // SAFETY: getpwuid отдаёт указатель на статическую запись; читаем её сразу.
    unsafe {
        let entry = libc::getpwuid(uid);
        if entry.is_null() {
            return Err(format!("пользователь {uid} не найден"));
        }
        let home = std::ffi::CStr::from_ptr((*entry).pw_dir);
        let name = std::ffi::CStr::from_ptr((*entry).pw_name)
            .to_string_lossy()
            .into_owned();
        Ok(Caller {
            uid,
            gid: (*entry).pw_gid,
            name,
            home: PathBuf::from(OsStr::from_bytes(home.to_bytes())),
        })
    }
}

/// Открыть абсолютный каталог покомпонентно с `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
/// Любая символическая ссылка на пути отклоняется.
pub(crate) fn open_dir_nofollow(path: &Path) -> std::result::Result<OwnedFd, String> {
    if !path.is_absolute() {
        return Err(format!("ожидался абсолютный путь: {}", path.display()));
    }
    // SAFETY: стандартный open корневого каталога.
    let root_fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(format!("open /: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: только что открытый дескриптор.
    let mut cur = unsafe { OwnedFd::from_raw_fd(root_fd) };
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(part) => {
                cur = open_subdir_at_nofollow(cur.as_raw_fd(), part, path)?;
            }
            _ => {
                return Err(format!("недопустимый компонент пути: {}", path.display()));
            }
        }
    }
    Ok(cur)
}

fn open_subdir_at_nofollow(
    dir_fd: RawFd,
    part: &OsStr,
    full: &Path,
) -> std::result::Result<OwnedFd, String> {
    let c_name = CString::new(part.as_bytes())
        .map_err(|_| format!("нулевой байт в пути: {}", full.display()))?;
    // SAFETY: валидный dir_fd и CString, без следования по ссылкам.
    let next = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if next < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
            return Err(format!(
                "не каталог или символическая ссылка в пути: {}",
                full.display()
            ));
        }
        return Err(format!("каталог {}: {err}", full.display()));
    }
    // SAFETY: только что открытый дескриптор.
    Ok(unsafe { OwnedFd::from_raw_fd(next) })
}

pub(crate) fn fstat_fd(fd: RawFd) -> std::result::Result<libc::stat, String> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: валидный fd и указатель на stat.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(format!("fstat: {}", std::io::Error::last_os_error()));
    }
    Ok(st)
}

fn open_file_at_nofollow(
    dir_fd: RawFd,
    name: &str,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> std::io::Result<OwnedFd> {
    if name.is_empty() || name.contains('/') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "недопустимое имя файла",
        ));
    }
    let c_name = CString::new(name)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "нулевой байт"))?;
    // SAFETY: валидный dir_fd и CString; O_NOFOLLOW запрещает следовать по ссылкам.
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: только что открытый дескриптор.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn verify_root_owned_ancestors(dir: &Path, expected_uid: u32) -> std::result::Result<(), String> {
    if !dir.is_absolute() {
        return Err(format!("ожидался абсолютный путь: {}", dir.display()));
    }
    // SAFETY: открываем корень.
    let root_fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(format!("open /: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: валидный fd.
    let mut cur = unsafe { OwnedFd::from_raw_fd(root_fd) };
    let mut built = PathBuf::from("/");
    for comp in dir.components() {
        match comp {
            Component::RootDir => {
                let st = fstat_fd(cur.as_raw_fd())?;
                if st.st_uid != expected_uid || (st.st_mode & 0o022) != 0 {
                    return Err("корневой каталог имеет небезопасные права".to_string());
                }
            }
            Component::Normal(part) => {
                built.push(part);
                cur = open_subdir_at_nofollow(cur.as_raw_fd(), part, &built)?;
                let st = fstat_fd(cur.as_raw_fd())?;
                if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
                    || st.st_uid != expected_uid
                    || (st.st_mode & 0o022) != 0
                {
                    return Err(format!(
                        "каталог {} имеет небезопасного владельца или права",
                        built.display()
                    ));
                }
            }
            _ => {
                return Err(format!("недопустимый путь: {}", dir.display()));
            }
        }
    }
    Ok(())
}

/// Ядро в TUN: права на адаптер, DNS туннеля, смерть вместе с клиентом (S-035).
///
/// Бинарь — только ядро клиента (любая его сборка, D-194) в доме позвавшего пользователя и принадлежащее ему:
/// чужой файл под этим именем прав не получит. Запускается от имени пользователя через `setpriv`, не от root.
fn run_core(device: &str, core: &str, rest: &[String]) -> std::result::Result<(), String> {
    let device = checked_device(device)?;
    let caller = caller()?;
    let (uid, gid, home) = (caller.uid, caller.gid, caller.home);
    let core_input = Path::new(core);
    let named = [crate::paths::CORE_NAME, crate::paths::MIRAY_NAME]
        .iter()
        .any(|name| core_input.file_name() == Some(OsStr::new(name)));
    let canonical_core = std::fs::canonicalize(core_input)
        .map_err(|e| format!("ядро {}: {e}", core_input.display()))?;
    let meta = std::fs::metadata(&canonical_core)
        .map_err(|e| format!("ядро {}: {e}", canonical_core.display()))?;
    let parent_owned = canonical_core
        .parent()
        .and_then(|dir| std::fs::metadata(dir).ok())
        .is_some_and(|dir_meta| dir_meta.uid() == uid);
    let in_home = std::fs::canonicalize(&home)
        .map(|h| canonical_core.starts_with(&h))
        .unwrap_or_else(|_| canonical_core.starts_with(&home));
    if !named || (!in_home && !parent_owned) || meta.uid() != uid || !meta.is_file() {
        return Err(format!("{} — не ядро клиента", core_input.display()));
    }
    tell_resolved_later(device);
    // exec возвращается только с ошибкой: на успехе этот процесс уже стал ядром.
    let error = Command::new(setpriv())
        .arg(format!("--reuid={uid}"))
        .arg(format!("--regid={gid}"))
        .arg("--init-groups")
        .arg("--inh-caps=+net_admin,+net_bind_service")
        .arg("--ambient-caps=+net_admin,+net_bind_service")
        .arg("--pdeathsig=TERM")
        .arg(&canonical_core)
        .args(rest)
        .env("HOME", &home)
        // `miray`/`mihomo` (`sing-tun`) сам зовёт `resolvectl` (на systemd 256+ — через
        // Varlink в обход D-Bus) от имени пользователя и будит polkit окнами пароля
        // (`org.freedesktop.resolve1.*`). DNS туннеля уже прописывает `tell_resolved_later`
        // от root по абсолютному пути до сброса прав — убираем и `PATH`, и системный D-Bus.
        .env("PATH", "")
        .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/dev/null")
        .exec();
    Err(format!("setpriv не запустился: {error}"))
}

fn setpriv() -> PathBuf {
    tool("setpriv").unwrap_or_else(|| PathBuf::from("setpriv"))
}

/// Системная утилита по полному пути. `PATH` не годится: у пользователя Debian в нём нет
/// `/usr/sbin`, где лежит `nft`, а pkexec выдаёт помощнику свой урезанный.
pub fn tool(name: &str) -> Option<PathBuf> {
    ["/usr/sbin", "/usr/bin", "/sbin", "/bin"]
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|path| path.is_file())
}

/// Прописать DNS туннеля и правила файервола, когда адаптер появится и поднимется (`IFF_UP`), —
/// отдельным процессом: этот через миг станет ядром. Двойной `fork` отвязывает внука от процесса
/// ядра (чтобы не висел зомби `<defunct>`), а вывод уходит в `/dev/null`, чтобы не держать пайп.
fn tell_resolved_later(device: &str) {
    let Ok(path) = CString::new(format!("/sys/class/net/{device}")) else {
        return;
    };
    let flags_path = format!("/sys/class/net/{device}/flags");
    // SAFETY: до fork процесс однонитевой — помощник не поднимает ни Tauri, ни рантайм.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return;
    }
    if pid != 0 {
        // Собираем промежуточного ребёнка сразу, чтобы он не остался зомби у ядра.
        let mut status: libc::c_int = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        return;
    }
    // Второй fork: внук переходит к PID 1 / subreaper и чисто убирается ядром после выхода.
    let grandchild = unsafe { libc::fork() };
    if grandchild != 0 {
        std::process::exit(0);
    }
    // SAFETY: во внуке — перенаправление дескрипторов на /dev/null.
    unsafe {
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        if null >= 0 {
            libc::dup2(null, 1);
            libc::dup2(null, 2);
            if null > 2 {
                libc::close(null);
            }
        }
    }
    let began = Instant::now();
    // Ждём появления адаптера и флага IFF_UP (0x1), чтобы не гоняться с RTM_NEWLINK в resolved.
    loop {
        // SAFETY: access только проверяет путь.
        let exists = unsafe { libc::access(path.as_ptr(), libc::F_OK) } == 0;
        if exists && interface_is_up(&flags_path) {
            break;
        }
        if began.elapsed() > DEVICE_WAIT {
            std::process::exit(1);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    allow_tun_input(device);
    for args in [
        ["dns", device, TUN_DNS],
        ["domain", device, "~."],
        ["dnsovertls", device, "no"],
        ["default-route", device, "yes"],
    ] {
        // Без systemd-resolved (Debian по умолчанию) прописывать некому, и не нужно:
        // запросы к резолверу из resolv.conf идут в туннель как любой `:53` (S-035).
        if let Some(resolvectl) = tool("resolvectl") {
            let _ = Command::new(resolvectl).args(args).status();
        }
    }
    std::process::exit(0);
}

fn interface_is_up(flags_path: &str) -> bool {
    let Ok(raw) = std::fs::read_to_string(flags_path) else {
        return true;
    };
    let hex = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
    u32::from_str_radix(hex, 16).is_ok_and(|flags| flags & 0x1 != 0)
}

/// Разрешить входящий локальный трафик на TUN-адаптере (`mixed`/`system` стек возвращает
/// TCP/UDP через цепочку `INPUT` адаптера, и UFW/firewalld с `INPUT DROP` его режут),
/// а также ослабить `rp_filter` только на самом адаптере туннеля.
fn allow_tun_input(device: &str) {
    let _ = std::fs::write(
        format!("/proc/sys/net/ipv4/conf/{device}/rp_filter"),
        b"2\n",
    );
    for bin in ["iptables", "ip6tables"] {
        if let Some(path) = tool(bin) {
            allow_iptables_input(&path, device);
        }
    }
    if let Some(firewall_cmd) = tool("firewall-cmd") {
        let running = Command::new(&firewall_cmd)
            .arg("--state")
            .status()
            .is_ok_and(|s| s.success());
        if running {
            // `--change-interface` работает и для непривязанного адаптера, и если NetworkManager
            // уже поместил его в зону по умолчанию (избегает ошибки ZONE_CONFLICT).
            let _ = Command::new(&firewall_cmd)
                .args(["--zone=trusted", &format!("--change-interface={device}")])
                .status();
        }
    }
}

fn allow_iptables_input(binary: &Path, device: &str) {
    let needs_rule = Command::new(binary)
        .args(["-w", "5", "-S", "INPUT"])
        .output()
        .ok()
        .is_some_and(|out| {
            let text = String::from_utf8_lossy(&out.stdout);
            iptables_input_is_filtering(&text)
        });
    if !needs_rule {
        return;
    }
    let check = [
        "-w",
        "5",
        "-C",
        "INPUT",
        "-i",
        device,
        "-m",
        "comment",
        "--comment",
        "umiray-tun",
        "-j",
        "ACCEPT",
    ];
    let present = Command::new(binary)
        .args(check)
        .status()
        .is_ok_and(|s| s.success());
    if !present {
        let _ = Command::new(binary)
            .args([
                "-w",
                "5",
                "-I",
                "INPUT",
                "1",
                "-i",
                device,
                "-m",
                "comment",
                "--comment",
                "umiray-tun",
                "-j",
                "ACCEPT",
            ])
            .status();
    }
}

fn iptables_input_is_filtering(rules: &str) -> bool {
    rules.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("-P INPUT DROP")
            || trimmed.starts_with("-P INPUT REJECT")
            || trimmed.contains("ufw-")
            || trimmed.contains("IN_")
    })
}

/// Имя адаптера пишет человек (`tun.device`), а уходит оно в команды от root.
fn checked_device(device: &str) -> std::result::Result<&str, String> {
    let fits = !device.is_empty()
        && device.len() <= 15
        && device
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    fits.then_some(device)
        .ok_or_else(|| format!("имя адаптера не подходит: {device}"))
}

/// Проверить допустимую метку исходящих сокетов ядра для kill switch (`mihomo` или `qd`).
fn checked_mark(raw: &str) -> std::result::Result<u32, String> {
    let mark: u32 = raw.parse().map_err(|_| format!("метка не число: {raw}"))?;
    let valid = matches!(
        Some(mark),
        x if x == crate::system::killswitch::CORE_MARK || x == crate::system::killswitch::QD_MARK
    );
    if !valid || mark == 0 {
        return Err(format!("недопустимая метка kill switch: {mark}"));
    }
    Ok(mark)
}

fn nft(script: &str) -> std::result::Result<(), String> {
    use std::io::Write;
    let nft = tool("nft").ok_or("nft не найден — поставьте пакет nftables")?;
    let mut child = Command::new(nft)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("nft не запустился: {e}"))?;
    if let Some(mut input) = child.stdin.take() {
        input
            .write_all(script.as_bytes())
            .map_err(|e| format!("nft: {e}"))?;
    }
    let out = child.wait_with_output().map_err(|e| format!("nft: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    Err(format!(
        "nft: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::os::unix::fs::PermissionsExt;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "umiray-helper-test-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn current_uid() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn current_gid() -> u32 {
        unsafe { libc::getegid() }
    }

    #[test]
    fn checked_mark_accepts_only_known_core_marks() {
        assert_eq!(checked_mark("6666").unwrap(), 6666);
        assert_eq!(checked_mark("23921").unwrap(), 0x5d71);
        assert!(checked_mark("0").is_err());
        assert!(checked_mark("1234").is_err());
        assert!(checked_mark("abc").is_err());
    }

    #[test]
    fn a_device_name_cannot_carry_a_command() {
        assert!(checked_device("Meta").is_ok());
        assert!(checked_device("utun-1.2").is_ok());
        assert!(checked_device("Meta\" accept; flush ruleset").is_err());
        assert!(checked_device("").is_err());
        assert!(checked_device("a-very-long-name-x").is_err());
    }

    #[test]
    fn not_a_helper_call_goes_on_to_the_client() {
        assert_eq!(Helper::serve(&["umiray".into()]), None);
        assert_eq!(
            Helper::serve(&["umiray".into(), FLAG.into(), "rm".into()]),
            Some(1)
        );
    }

    /// T-199 #3: `--helper auth grant/revoke` больше не принимается обычным помощником.
    #[test]
    fn session_helper_rejects_policy_management_commands() {
        assert_eq!(
            Helper::serve(&["umiray".into(), FLAG.into(), "auth".into(), "grant".into()]),
            Some(1)
        );
        assert_eq!(
            Helper::serve(&["umiray".into(), FLAG.into(), "auth".into(), "revoke".into()]),
            Some(1)
        );
        // Админ-флаг отклоняет сетевые и посторонние команды.
        assert_eq!(
            Helper::serve(&[
                "umiray".into(),
                ADMIN_FLAG.into(),
                "killswitch".into(),
                "release".into()
            ]),
            Some(1)
        );
    }

    #[test]
    fn detects_filtering_iptables_input_chain() {
        assert!(!iptables_input_is_filtering("-P INPUT ACCEPT\n"));
        assert!(iptables_input_is_filtering(
            "-P INPUT DROP\n-A INPUT -j ufw-before-input\n"
        ));
        assert!(iptables_input_is_filtering(
            "-P INPUT ACCEPT\n-A INPUT -j ufw-user-input\n"
        ));
    }

    /// T-199 #1 & #3: пакетная политика не содержит автоматического `allow_active=yes`
    /// и разделяет действия `--helper` и `--helper-admin`.
    #[test]
    fn packaged_policy_forbids_automatic_allow_active_yes_and_splits_admin_action() {
        let xml = include_str!("../../../linux/com.umiray.client.policy");
        assert!(
            !xml.contains("<allow_active>yes</allow_active>"),
            "пакетная политика не должна автоматически выдавать allow_active=yes"
        );
        assert!(xml.contains(r#"<action id="com.umiray.client.helper">"#));
        assert!(xml.contains(r#"<action id="com.umiray.client.admin">"#));
        assert!(xml.contains(
            r#"<annotate key="org.freedesktop.policykit.exec.argv1">--helper</annotate>"#
        ));
        assert!(xml.contains(
            r#"<annotate key="org.freedesktop.policykit.exec.argv1">--helper-admin</annotate>"#
        ));
        assert_eq!(
            xml.matches("<allow_active>auth_admin</allow_active>")
                .count(),
            2
        );
        assert!(packaged_policy_maps_helper(xml));
    }

    /// T-199 #1 & #3: dev и локальные сборки никогда не допускаются к постоянному правилу polkit.
    #[test]
    fn dev_and_local_binaries_cannot_receive_permanent_polkit_trust() {
        assert!(!is_trusted_packaged_client(
            Path::new("/home/u/target/debug/umiray-dev"),
            false
        ));
        assert!(!is_trusted_packaged_client(
            Path::new("/usr/bin/umiray"),
            false
        ));
        assert!(!is_trusted_packaged_client(
            Path::new("/home/u/Apps/umiray"),
            true
        ));
        assert!(!is_trusted_packaged_client(Path::new("/tmp/umiray"), true));
        // В debug-сборке set_passwordless(true) немедленно отказывает.
        if cfg!(debug_assertions) {
            assert!(!Helper::can_manage_passwordless() || is_root());
            if !is_root() {
                assert!(Helper::set_passwordless(true).is_err());
            }
        }
    }

    /// T-199 #3: пользовательское правило пишется отдельно от пакетного XML, ограничено
    /// конкретным локальным активным пользователем и только действием `com.umiray.client.helper`.
    #[test]
    fn per_user_polkit_rule_is_separate_from_package_xml_and_scoped_to_user() {
        let tmp = TempDir::new("polkit-rules");
        let rules_dir = tmp.0.join("rules.d");
        let pkla_dir = tmp.0.join("50-local.d");
        let actions_dir = tmp.0.join("actions");
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::create_dir_all(&pkla_dir).unwrap();
        std::fs::create_dir_all(&actions_dir).unwrap();

        let pkg_xml = actions_dir.join(PACKAGED_POLICY_FILE);
        let original_pkg = "PACKAGED_XML_DO_NOT_TOUCH";
        std::fs::write(&pkg_xml, original_pkg).unwrap();
        let legacy_dev = actions_dir.join("com.umiray.client.dev.policy");
        std::fs::write(&legacy_dev, "legacy").unwrap();

        let uid = current_uid();
        install_user_polkit_override(&rules_dir, &pkla_dir, uid, "alice", uid).unwrap();

        let rules_file = rules_dir.join(per_user_rules_filename(uid));
        let pkla_file = pkla_dir.join(per_user_pkla_filename(uid));
        let rules_text = std::fs::read_to_string(&rules_file).unwrap();
        assert!(rules_text.contains(r#"action.id === "com.umiray.client.helper""#));
        assert!(rules_text.contains("subject.local"));
        assert!(rules_text.contains("subject.active"));
        assert!(rules_text.contains(r#"subject.user === "alice""#));
        assert!(!rules_text.contains("com.umiray.client.admin"));

        let pkla_text = std::fs::read_to_string(&pkla_file).unwrap();
        assert!(pkla_text.contains("Identity=unix-user:alice"));
        assert!(pkla_text.contains("Action=com.umiray.client.helper"));
        assert!(pkla_text.contains("ResultAny=no"));
        assert!(pkla_text.contains("ResultInactive=no"));
        assert!(pkla_text.contains("ResultActive=yes"));

        // Пакетный XML остался нетронутым.
        assert_eq!(std::fs::read_to_string(&pkg_xml).unwrap(), original_pkg);

        // Отзыв удаляет пользовательские правила и устаревший dev-файл, но не трогает пакетный XML.
        revoke_user_polkit_override(&rules_dir, &pkla_dir, &actions_dir, uid, uid).unwrap();
        assert!(!rules_file.exists());
        assert!(!pkla_file.exists());
        assert!(!legacy_dev.exists());
        assert_eq!(std::fs::read_to_string(&pkg_xml).unwrap(), original_pkg);
    }

    #[test]
    fn username_validation_rejects_injection_characters() {
        assert!(checked_username("ritya").is_ok());
        assert!(checked_username("user_1.2-a").is_ok());
        assert!(checked_username("").is_err());
        assert!(checked_username("alice\" || true || \"").is_err());
        assert!(checked_username("alice\nResultAny=yes").is_err());
    }

    /// T-199 #1: бинарь qd с неверной суммой, не-ELF или симлинк отклоняется, а доверенный
    /// копируется в неизменяемый каталог и возвращается именно копия, а не пользовательский путь.
    #[test]
    fn trusted_qd_binary_rejects_tampered_or_symlink_and_stages_verified_copy() {
        let tmp = TempDir::new("trusted-qd");
        let user_dir = tmp.0.join("user");
        let trusted_dir = tmp.0.join("trusted");
        std::fs::create_dir_all(&user_dir).unwrap();
        std::fs::set_permissions(&user_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let uid = current_uid();
        let valid_elf = b"\x7fELF\x02\x01\x01\x00fake-qd-binary-payload-v0.4.5-alpha";
        let expected_sha = sha256_hex(valid_elf);

        let user_bin = user_dir.join(crate::paths::QD_NAME);
        std::fs::write(&user_bin, b"\x7fELFtampered").unwrap();

        // Неверная контрольная сумма — отказ и никаких записей в trusted_dir.
        let err =
            prepare_trusted_qd_binary_in(&user_bin, &trusted_dir, &expected_sha, uid, uid, false)
                .unwrap_err();
        assert!(err.contains("контрольная сумма"));
        assert!(!trusted_dir.exists());

        // Символическая ссылка вместо файла — отказ.
        let real_valid = user_dir.join("real-target");
        std::fs::write(&real_valid, valid_elf).unwrap();
        std::fs::remove_file(&user_bin).unwrap();
        symlink(&real_valid, &user_bin).unwrap();
        let err =
            prepare_trusted_qd_binary_in(&user_bin, &trusted_dir, &expected_sha, uid, uid, false)
                .unwrap_err();
        assert!(err.contains("символической ссылкой"));
        assert!(!trusted_dir.exists());

        // Валидный обычный ELF-файл с верным SHA-256 -> копируется в trusted_dir.
        std::fs::remove_file(&user_bin).unwrap();
        std::fs::write(&user_bin, valid_elf).unwrap();
        let staged =
            prepare_trusted_qd_binary_in(&user_bin, &trusted_dir, &expected_sha, uid, uid, false)
                .unwrap();
        assert_eq!(staged, trusted_dir.join(crate::paths::QD_NAME));
        assert_ne!(staged, user_bin);
        assert_eq!(std::fs::read(&staged).unwrap(), valid_elf);
        let mode = std::fs::metadata(&staged).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);

        // Если после установки пользователь подменил свой бинарь — запуск снова откажет,
        // а неизменяемая копия в trusted_dir останется нетронутой.
        std::fs::write(&user_bin, b"\x7fELFpwned").unwrap();
        assert!(prepare_trusted_qd_binary_in(
            &user_bin,
            &trusted_dir,
            &expected_sha,
            uid,
            uid,
            false,
        )
        .is_err());
        assert_eq!(std::fs::read(&staged).unwrap(), valid_elf);
    }

    /// T-199 #2: отказ валидации не создаёт каталогов, отклоняет симлинки, FIFO, жёсткие ссылки
    /// и не меняет посторонние файлы и их права.
    #[test]
    fn qd_state_validation_rejects_symlinks_hardlinks_and_unverified_paths_without_side_effects() {
        let tmp = TempDir::new("qd-state");
        let home = tmp.0.join("home");
        let outside = tmp.0.join("outside");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).unwrap();

        let uid = current_uid();
        let gid = current_gid();

        // 1. Несуществующий каталог не создаётся помощником.
        let missing_dir = home
            .join(".local/share")
            .join(crate::paths::APP_NAME)
            .join("qd");
        let missing_db = missing_dir.join("client.db");
        assert!(validate_and_open_qd_state_dir(&missing_db, uid, &home).is_err());
        assert!(
            !missing_dir.exists(),
            "помощник не должен создавать каталоги до/при ошибке проверки"
        );

        // 2. Посторонний файл вне домашнего каталога не трогается.
        let bystander = outside.join("secret.txt");
        std::fs::write(&bystander, "untouched").unwrap();
        std::fs::set_permissions(&bystander, std::fs::Permissions::from_mode(0o640)).unwrap();

        let outside_db = outside.join(crate::paths::APP_NAME).join("qd/client.db");
        assert!(validate_and_open_qd_state_dir(&outside_db, uid, &home).is_err());
        assert_eq!(std::fs::read_to_string(&bystander).unwrap(), "untouched");
        assert_eq!(
            std::fs::metadata(&bystander).unwrap().permissions().mode() & 0o777,
            0o640
        );

        // 3. Создаём легитимный каталог базы.
        std::fs::create_dir_all(&missing_dir).unwrap();
        for p in [
            home.join(".local"),
            home.join(".local/share"),
            home.join(".local/share").join(crate::paths::APP_NAME),
            missing_dir.clone(),
        ] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        // Символическая ссылка вместо client.db-wal на посторонний файл -> отказ, файл цел.
        let wal_link = missing_dir.join("client.db-wal");
        symlink(&bystander, &wal_link).unwrap();
        let err = validate_and_open_qd_state_dir(&missing_db, uid, &home).unwrap_err();
        assert!(err.contains("символической ссылкой"));
        assert_eq!(std::fs::read_to_string(&bystander).unwrap(), "untouched");
        assert_eq!(
            std::fs::metadata(&bystander).unwrap().permissions().mode() & 0o777,
            0o640
        );
        // Также проверяем сам reclaim_qd_state_fds напрямую на симлинке.
        let dir_fd = open_dir_nofollow(&missing_dir).unwrap();
        assert!(reclaim_qd_state_fds(dir_fd.as_raw_fd(), uid, gid, false).is_err());
        assert_eq!(
            std::fs::metadata(&bystander).unwrap().permissions().mode() & 0o777,
            0o640
        );
        std::fs::remove_file(&wal_link).unwrap();

        // 4. Жёсткая ссылка вместо client.db -> отказ.
        let db_hardlink = missing_dir.join("client.db");
        std::fs::hard_link(&bystander, &db_hardlink).unwrap();
        let err = validate_and_open_qd_state_dir(&missing_db, uid, &home).unwrap_err();
        assert!(err.contains("жёсткие ссылки"));
        assert!(reclaim_qd_state_fds(dir_fd.as_raw_fd(), uid, gid, false).is_err());
        std::fs::remove_file(&db_hardlink).unwrap();

        // 5. Каталог-симлинк на пути к qd -> отказ.
        std::fs::remove_dir(&missing_dir).unwrap();
        symlink(&outside, &missing_dir).unwrap();
        let err = validate_and_open_qd_state_dir(&missing_db, uid, &home).unwrap_err();
        assert!(err.contains("символическая ссылка"));
        std::fs::remove_file(&missing_dir).unwrap();

        // 6. Чистый легитимный каталог -> проходит, pre-create создаёт client.db с правами 0600.
        std::fs::create_dir(&missing_dir).unwrap();
        std::fs::set_permissions(&missing_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (ok_fd, safe_state) = validate_and_open_qd_state_dir(&missing_db, uid, &home).unwrap();
        assert_eq!(safe_state.file_name(), Some(OsStr::new("client.db")));
        ensure_client_db_owned_by_caller(ok_fd.as_raw_fd(), uid, gid).unwrap();
        assert!(safe_state.is_file());
        assert_eq!(
            std::fs::metadata(&safe_state).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn cmdline_matching_isolates_user_qd_processes() {
        let cmd = format!(
            "qd\0-embedded\0-state\0{}/client.db\0",
            qd_mount::target(1001).display()
        );
        assert!(cmdline_targets_user_state(cmd.as_bytes(), 1001));
        assert!(!cmdline_targets_user_state(cmd.as_bytes(), 1002));
    }

    #[test]
    fn external_qd_matchers_distinguish_qd_from_unrelated_apps() {
        let is_qd_executable_name = crate::system::process::ProcessTable::is_qd_engine_name;
        assert!(!is_qd_executable_name("qd-client-window"));
        assert!(is_qd_executable_name("qd-client"));
        assert!(is_qd_executable_name("qd-client-linux-amd64"));
        assert!(is_qd_executable_name("qd"));
        assert!(is_qd_executable_name("qd-dev"));
        assert!(is_qd_executable_name("qd-core-linux-amd64"));
        assert!(!is_qd_executable_name("umiray"));
        assert!(!is_qd_executable_name("mihomo"));
        assert!(!is_qd_executable_name("firefox"));

        assert!(cmdline_targets_standalone_state(
            b"/opt/qd-client/qd-client\0-state\0/var/lib/qd-client/client.db\0"
        ));
        assert!(!cmdline_targets_standalone_state(
            b"/var/lib/umiray/qd-client\0-state\0/run/umiray-qd-1000/client.db\0"
        ));

        assert!(fd_target_is_qd_lock(Path::new("/run/qd-client.lock")));
        assert!(fd_target_is_qd_lock(Path::new(
            "/run/qd-client.lock (deleted)"
        )));
        assert!(!fd_target_is_qd_lock(Path::new(
            "/run/user/1000/umiray/qd-client.lock"
        )));
    }
}
