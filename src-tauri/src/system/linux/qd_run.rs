//! Запуск проверенной копии QD, надзор за процессом и завершение по uid.
use super::*;

extern "C" fn on_qd_supervisor_signal(_: libc::c_int) {
    QD_STOP_FLAG.store(true, Ordering::SeqCst);
}

fn install_qd_supervisor_signals() {
    QD_STOP_FLAG.store(false, Ordering::SeqCst);
    // SAFETY: async-signal-safe обработчик (только AtomicBool::store).
    unsafe {
        libc::signal(
            libc::SIGTERM,
            on_qd_supervisor_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            on_qd_supervisor_signal as *const () as libc::sighandler_t,
        );
    }
}

/// Запустить qd на Linux от root: ядро qd требует `geteuid() == 0` ради TUN `qd0`,
/// `ip route/rule`, `resolvectl` и cgroup v2 + `nftables` (split-routing).
///
/// Запускается исключительно проверенная по SHA-256 неизменяемая копия в `/var/lib/umiray*/`,
/// принадлежащая root. Помощник держит открытый `dir_fd` базы и безопасно возвращает права
/// на root-созданные WAL/SHM только после фактического запуска и выхода `qd`.
pub(super) fn run_qd(binary: &str, state_path: &str) -> std::result::Result<(), String> {
    let caller = caller()?;
    let (uid, gid, home) = (caller.uid, caller.gid, caller.home);

    qd_mount::isolate()?;
    // 1. Сначала проверяем каталог базы (без создания каталогов и без побочных действий).
    let (state_dir_fd, _) = validate_and_open_qd_state_dir(Path::new(state_path), uid, &home)?;

    // 2. Проверяем источник по SHA-256 и готовим/сверяем неизменяемую копию в TRUSTED_QD_DIR.
    let trusted_owner = if is_root() { 0 } else { uid };
    let trusted_bin = prepare_trusted_qd_binary_in(
        Path::new(binary),
        Path::new(TRUSTED_QD_DIR),
        PINNED_QD_SHA256,
        trusted_owner,
        uid,
        is_root(),
    )?;

    let safe_state = qd_mount::bind_state(&state_dir_fd, uid)?;
    // 3. Закрепляем постоянное владение client.db за пользователем до старта qd.
    ensure_client_db_owned_by_caller(state_dir_fd.as_raw_fd(), uid, gid)?;

    // SAFETY: помощник однонитевой на этом этапе; если брокер/родитель умрёт, получим SIGTERM.
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
    }
    install_qd_supervisor_signals();

    let mut cmd = Command::new(&trusted_bin);
    cmd.arg("-embedded")
        .arg("-ui-port")
        .arg("0")
        .arg("-state")
        .arg(&safe_state)
        .env_clear()
        .env("HOME", TRUSTED_QD_DIR)
        .current_dir(TRUSTED_QD_DIR)
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    // SAFETY: в pre_exec зовётся только async-signal-safe prctl.
    unsafe {
        cmd.pre_exec(|| {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    // При подключении перехватываем управление на случай, если сторонняя служба или процесс
    // ещё живы; возврат службы выполняет только `qd-native release`/`reclaim` при полном выходе (D-207).
    let _ = stop_qd_service()?;
    stop_qd_processes(Some(uid))?;
    qd_mount::private_pane()?;
    qd_mount::private_resolver(uid)?;

    let mut child = cmd.spawn().map_err(|e| format!("qd не запустился: {e}"))?;
    let child_pid = child.id();
    let mut kill_deadline: Option<Instant> = None;

    let mut peers_due = Instant::now();
    let mut next_check = Instant::now();
    let mut had_tun = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => {}
            Err(e) => break Err(format!("ожидание qd: {e}")),
        }
        if QD_STOP_FLAG.load(Ordering::SeqCst) {
            match kill_deadline {
                None => {
                    // SAFETY: пересылаем SIGTERM дочернему qd.
                    unsafe { libc::kill(child_pid as libc::pid_t, libc::SIGTERM) };
                    kill_deadline = Some(Instant::now() + QD_STOP_GRACE);
                }
                Some(deadline) if Instant::now() >= deadline => {
                    // SAFETY: добиваем зависший qd.
                    unsafe { libc::kill(child_pid as libc::pid_t, libc::SIGKILL) };
                    kill_deadline = Some(Instant::now() + Duration::from_secs(5));
                }
                _ => {}
            }
        }
        let now = Instant::now();
        if now >= next_check {
            let up = Path::new("/sys/class/net/qd0").exists()
                && interface_is_up("/sys/class/net/qd0/flags");
            if !up && had_tun {
                qd_peers::sync(false);
            } else if up && (!had_tun || now >= peers_due) {
                qd_peers::sync(true);
                peers_due = now + Duration::from_secs(5);
            }
            had_tun = up;
            next_check = now + Duration::from_millis(250);
        }
        std::thread::sleep(Duration::from_millis(25));
    };

    qd_peers::sync(false);
    // Только после реального запуска и выхода qd безопасно возвращаем root-созданные WAL/SHM.
    if let Err(err) = reclaim_qd_state_fds(state_dir_fd.as_raw_fd(), uid, gid, is_root()) {
        eprintln!("предупреждение: {err}");
    }

    match status {
        Ok(st) if st.success() || QD_STOP_FLAG.load(Ordering::SeqCst) => Ok(()),
        Ok(st) => Err(format!("qd завершился с кодом {}", st.code().unwrap_or(1))),
        Err(err) => Err(err),
    }
}

pub(super) const STANDALONE_QD_LOCK: &str = "/run/qd-client.lock";
const STANDALONE_QD_BIN: &str = "/opt/qd-client/qd-client";
const STANDALONE_QD_STATE: &str = "/var/lib/qd-client/client.db";

/// Остановить только сторонний (нативный) клиент qd и службу `qd-client.service`,
/// не трогая собственный встроенный процесс `-embedded` этого клиента.
pub(super) fn stop_external_qd_only() -> std::result::Result<(), String> {
    stop_qd_service()?;
    stop_qd_processes(None)
}

pub(super) fn stop_qd_processes(include_own_uid: Option<u32>) -> std::result::Result<(), String> {
    let trusted = trusted_qd_binary_path();
    let canon_trusted = std::fs::canonicalize(&trusted).unwrap_or(trusted);
    let canon_standalone = std::fs::canonicalize(STANDALONE_QD_BIN)
        .unwrap_or_else(|_| PathBuf::from(STANDALONE_QD_BIN));
    let lock_id = std::fs::metadata(STANDALONE_QD_LOCK)
        .ok()
        .map(|meta| (meta.dev(), meta.ino()));

    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Ok(());
    };
    let me = std::process::id();
    let mut victims = Vec::new();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == me || pid <= 1 {
            continue;
        }
        // SAFETY: передаём числовой PID и нулевые флаги, результат принадлежит нам.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if raw < 0 {
            continue;
        }
        // SAFETY: уникальный дескриптор успешного pidfd_open.
        let handle = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };
        let proc_dir = Path::new("/proc").join(pid.to_string());
        let Some(clean_exe) = read_clean_exe(&proc_dir) else {
            continue;
        };
        let canon_exe = std::fs::canonicalize(&clean_exe).ok();
        let cmdline = std::fs::read(proc_dir.join("cmdline")).unwrap_or_default();

        let is_own_trusted = include_own_uid.is_some_and(|uid| {
            (clean_exe == canon_trusted || canon_exe.as_ref() == Some(&canon_trusted))
                && cmdline_targets_user_state(&cmdline, uid)
        });
        let has_embedded = cmdline
            .split(|&byte| byte == 0)
            .any(|arg| arg == b"-embedded");
        let is_external_qd = crate::system::process::ProcessTable::is_external_qd_cmdline(&cmdline)
            || (is_qd_exe_path(&clean_exe)
                && !has_embedded
                && (clean_exe == canon_standalone
                    || canon_exe.as_ref() == Some(&canon_standalone)
                    || cmdline_targets_standalone_state(&cmdline)
                    || proc_holds_qd_lock(&proc_dir, lock_id)));

        if !is_own_trusted && !is_external_qd {
            continue;
        }
        if signal(&handle, libc::SIGTERM).is_ok() {
            if !is_own_trusted {
                eprintln!("umiray: остановлен сторонний процесс qd (pid {pid})");
            }
            victims.push(handle);
        }
    }
    terminate_pidfds(victims, Duration::from_secs(4))
}

fn service_action(systemctl: &Path, action: &str) -> std::result::Result<(), String> {
    let out = Command::new(systemctl)
        .args([action, "qd-client.service"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("systemctl {action} qd-client.service: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "systemctl {action} qd-client.service: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn stop_qd_service() -> std::result::Result<Option<PathBuf>, String> {
    if !Path::new("/run/systemd/system").is_dir() {
        return Ok(None);
    }
    let Some(systemctl) = tool("systemctl") else {
        return Ok(None);
    };
    pause_if_active(systemctl)
}

fn pause_if_active(systemctl: PathBuf) -> std::result::Result<Option<PathBuf>, String> {
    let out = Command::new(&systemctl)
        .args(["show", "-p", "ActiveState", "--value", "qd-client.service"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("systemctl show qd-client.service: {e}"))?;
    if !matches!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "active" | "activating" | "reloading"
    ) {
        return Ok(None);
    }
    service_action(&systemctl, "stop")?;
    Ok(Some(systemctl))
}

fn read_clean_exe(proc_dir: &Path) -> Option<PathBuf> {
    let p = std::fs::read_link(proc_dir.join("exe")).ok()?;
    let raw = p.to_string_lossy();
    Some(PathBuf::from(
        raw.strip_suffix(" (deleted)").unwrap_or(&raw),
    ))
}

pub(super) fn proc_holds_qd_lock(proc_dir: &Path, lock_id: Option<(u64, u64)>) -> bool {
    let Ok(fds) = std::fs::read_dir(proc_dir.join("fd")) else {
        return false;
    };
    for fd in fds.flatten() {
        let fd_path = fd.path();
        if let Ok(target) = std::fs::read_link(&fd_path) {
            if fd_target_is_qd_lock(&target) {
                return true;
            }
        }
        if let Some(expected) = lock_id {
            if let Ok(meta) = std::fs::metadata(&fd_path) {
                if (meta.dev(), meta.ino()) == expected {
                    return true;
                }
            }
        }
    }
    false
}

fn is_qd_exe_path(path: &Path) -> bool {
    path.file_name()
        .and_then(OsStr::to_str)
        .is_some_and(crate::system::process::ProcessTable::is_qd_engine_name)
}

pub(crate) fn fd_target_is_qd_lock(target: &Path) -> bool {
    let raw = target.to_string_lossy();
    let clean = raw.strip_suffix(" (deleted)").unwrap_or(&raw);
    clean == STANDALONE_QD_LOCK
}

pub(crate) fn cmdline_targets_standalone_state(cmdline: &[u8]) -> bool {
    let mut args = cmdline.split(|&byte| byte == 0);
    args.any(|arg| arg == b"-state") && args.next() == Some(STANDALONE_QD_STATE.as_bytes())
}

/// Убрать осиротевший root-процесс qd этого пользователя (D-059):
/// завершаем исключительно процессы из доверенной копии `TRUSTED_QD_DIR/<QD_NAME>` с `-state`
/// в отдельном пространстве монтирования позвавшего пользователя.
pub(super) fn sweep_qd(binary: &str) -> std::result::Result<(), String> {
    let caller = caller()?;
    if Path::new(binary).file_name() != Some(OsStr::new(crate::paths::QD_NAME)) {
        return Err(format!("{} — не бинарь qd клиента", binary));
    }
    sweep_qd_for_caller(caller.uid)
}

pub(super) fn sweep_qd_for_caller(uid: u32) -> std::result::Result<(), String> {
    let trusted = trusted_qd_binary_path();
    let canon_trusted = std::fs::canonicalize(&trusted).unwrap_or(trusted);

    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Ok(());
    };
    let me = std::process::id();
    let mut victims = Vec::new();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == me {
            continue;
        }
        // Закрепляем ссылку на процесс до проверки /proc. При повторном использовании
        // PID сигналы через pidfd не затронут новый процесс.
        // SAFETY: передаём числовой PID и нулевые флаги, результат принадлежит нам.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if raw < 0 {
            continue;
        }
        // SAFETY: уникальный дескриптор успешного pidfd_open.
        let handle = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };
        let proc_dir = Path::new("/proc").join(pid.to_string());
        let exe_match = read_clean_exe(&proc_dir).is_some_and(|clean| {
            clean == canon_trusted
                || std::fs::canonicalize(&clean).ok().as_ref() == Some(&canon_trusted)
        });
        if !exe_match {
            continue;
        }
        let Ok(cmdline) = std::fs::read(proc_dir.join("cmdline")) else {
            continue;
        };
        if !cmdline_targets_user_state(&cmdline, uid) {
            continue;
        }
        signal(&handle, libc::SIGTERM)?;
        victims.push(handle);
    }
    terminate_pidfds(victims, Duration::from_secs(3))
}

fn terminate_pidfds(
    mut victims: Vec<OwnedFd>,
    sigterm_wait: Duration,
) -> std::result::Result<(), String> {
    if victims.is_empty() {
        return Ok(());
    }
    let deadline = Instant::now() + sigterm_wait;
    while Instant::now() < deadline {
        victims.retain(pending_exit);
        if victims.is_empty() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    for handle in &victims {
        signal(handle, libc::SIGKILL)?;
    }
    let confirm_deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < confirm_deadline {
        victims.retain(pending_exit);
        if victims.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    if !victims.is_empty() {
        return Err("Не подтверждена остановка QD".into());
    }
    Ok(())
}

pub(crate) fn cmdline_targets_user_state(cmdline: &[u8], uid: u32) -> bool {
    let target = qd_mount::target(uid).join("client.db");
    let mut args = cmdline.split(|&byte| byte == 0);
    args.any(|arg| arg == b"-state") && args.next() == Some(target.as_os_str().as_bytes())
}

fn signal(handle: &OwnedFd, signal: libc::c_int) -> std::result::Result<(), String> {
    // SAFETY: действующий pidfd, сигнальная информация не передаётся.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            handle.as_raw_fd(),
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            return Err(err.to_string());
        }
    }
    Ok(())
}

fn pending_exit(handle: &OwnedFd) -> bool {
    let mut check = libc::pollfd {
        fd: handle.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: один живой pollfd, без ожидания.
    let rc = unsafe { libc::poll(&mut check, 1, 0) };
    rc <= 0 || check.revents & libc::POLLIN == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmdline_match_distinguishes_standalone_qd_state() {
        assert!(cmdline_targets_standalone_state(
            b"/opt/qd-client/qd-client\0-state\0/var/lib/qd-client/client.db\0"
        ));
        assert!(!cmdline_targets_standalone_state(
            b"/opt/qd-client/qd-client\0-embedded\0-state\0/var/lib/umiray/state-1000/client.db\0"
        ));
    }
}
