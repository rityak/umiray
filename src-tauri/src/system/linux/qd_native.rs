//! Владение нативным клиентом `qd-client.service` на всё время жизни umiray (D-207).
//!
//! Восстановление службы происходит только при полном выходе из umiray (`release`) либо
//! при аварийном завершении владельца (`reclaim` через брокер EOF или systemd `ExecStopPost`).
//! Промежуточная смена ядер (`QD ↔ Miray`) и ручное отключение VPN службу не возвращают.

use std::os::fd::FromRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::qd_run::{stop_qd_processes, sweep_qd_for_caller, STANDALONE_QD_LOCK};
use super::{current_client_exe, tool, FLAG};

const OWNER_DIR: &str = if cfg!(debug_assertions) {
    "/run/umiray-dev"
} else {
    "/run/umiray"
};
const OWNER_FILE: &str = "native-qd-owner.json";
const SERVICE_NAME: &str = "qd-client.service";
const STANDALONE_UI_JSON: &str = "/run/qd-client/ui.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct OwnerRecord {
    pub(super) session_id: String,
    pub(super) profile: String,
    pub(super) owner_pid: u32,
    pub(super) owner_start_ticks: u64,
    pub(super) owner_uid: u32,
    pub(super) service_was_active: bool,
    #[serde(default)]
    pub(super) watcher_unit: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ServiceState {
    active: String,
    unit_file: String,
}

impl ServiceState {
    fn is_active(&self) -> bool {
        matches!(self.active.as_str(), "active" | "activating" | "reloading")
    }

    fn is_unavailable(&self) -> bool {
        matches!(
            self.unit_file.as_str(),
            "masked" | "masked-runtime" | "not-found"
        ) || self.active == "not-found"
    }
}

fn owner_path() -> PathBuf {
    Path::new(OWNER_DIR).join(OWNER_FILE)
}

fn profile_name() -> &'static str {
    if cfg!(debug_assertions) {
        "dev"
    } else {
        "release"
    }
}

pub(crate) fn checked_session_id(raw: &str) -> std::result::Result<&str, String> {
    let ok = !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    ok.then_some(raw)
        .ok_or_else(|| format!("некорректный идентификатор сессии: {raw}"))
}

/// Читает поле 22 (`starttime` в тиках ядра) из `/proc/<pid>/stat`, корректно
/// пропуская имя процесса в скобках (может содержать пробелы и скобки).
pub(crate) fn read_proc_start_ticks(pid: u32) -> Option<u64> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_start_ticks(&raw)
}

fn parse_proc_start_ticks(stat_line: &str) -> Option<u64> {
    let (_, after_comm) = stat_line.rsplit_once(") ")?;
    // После ") " поля идут с индекса 3 (state=0, ppid=1, ..., starttime=19).
    after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()
}

fn owner_is_alive(record: &OwnerRecord) -> bool {
    if record.owner_pid <= 1 {
        return false;
    }
    read_proc_start_ticks(record.owner_pid) == Some(record.owner_start_ticks)
}

fn load_record(path: &Path) -> Option<OwnerRecord> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn save_record(path: &Path, record: &OwnerRecord) -> std::result::Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        // Каталог читаем для непривилегированного GUI (`native_qd_owner_exists`), сам файл — 0600.
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
    }
    let body = serde_json::to_vec_pretty(record).map_err(|e| e.to_string())?;
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    std::fs::write(&tmp, body).map_err(|e| e.to_string())?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })
}

fn remove_record(path: &Path) {
    let _ = std::fs::remove_file(path);
}

fn parse_service_state(stdout: &str) -> ServiceState {
    let mut state = ServiceState::default();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("ActiveState=") {
            state.active = val.trim().to_string();
        } else if let Some(val) = trimmed.strip_prefix("UnitFileState=") {
            state.unit_file = val.trim().to_string();
        }
    }
    // Совместимость с упрощённой подменой systemctl, печатающей только ActiveState.
    if state.active.is_empty() {
        let single = stdout.trim();
        if !single.is_empty() && !single.contains('=') && !single.contains('\n') {
            state.active = single.to_string();
        }
    }
    state
}

fn query_service(systemctl: &Path) -> std::result::Result<ServiceState, String> {
    let out = Command::new(systemctl)
        .args([
            "show",
            "-p",
            "ActiveState",
            "-p",
            "UnitFileState",
            SERVICE_NAME,
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("systemctl show {SERVICE_NAME}: {e}"))?;
    if !out.status.success() {
        return Ok(ServiceState {
            active: "not-found".into(),
            unit_file: "not-found".into(),
        });
    }
    Ok(parse_service_state(&String::from_utf8_lossy(&out.stdout)))
}

fn service_action(systemctl: &Path, action: &str) -> std::result::Result<(), String> {
    let out = Command::new(systemctl)
        .args([action, SERVICE_NAME])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("systemctl {action} {SERVICE_NAME}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "systemctl {action} {SERVICE_NAME}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn wait_service_active(systemctl: &Path, timeout: Duration) -> std::result::Result<(), String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if query_service(systemctl)?.active == "active" {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(format!(
        "служба {SERVICE_NAME} не перешла в состояние active за {} с",
        timeout.as_secs()
    ))
}

fn wait_resources_free(timeout: Duration) -> std::result::Result<(), String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let qd0_gone = !Path::new("/sys/class/net/qd0").exists();
        if qd0_gone && !any_external_process_holds_lock() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if Path::new("/sys/class/net/qd0").exists() {
        return Err("интерфейс qd0 не освобождён вовремя".into());
    }
    Err("файл блокировки /run/qd-client.lock всё ещё занят".into())
}

fn any_external_process_holds_lock() -> bool {
    let Ok(meta) = std::fs::metadata(STANDALONE_QD_LOCK) else {
        return false;
    };
    use std::os::unix::fs::MetadataExt;
    let lock_id = (meta.dev(), meta.ino());
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return false;
    };
    let me = std::process::id();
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
        let proc_dir = Path::new("/proc").join(pid.to_string());
        if super::qd_run::proc_holds_qd_lock(&proc_dir, Some(lock_id)) {
            return true;
        }
    }
    false
}

fn systemd_available() -> Option<PathBuf> {
    if !Path::new("/run/systemd/system").is_dir() {
        return None;
    }
    tool("systemctl")
}

fn watcher_unit_name(session_id: &str) -> String {
    format!("umiray-qd-reclaim-{session_id}.service")
}

fn systemd_quote_arg(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn start_watcher_unit(
    owner_pid: u32,
    owner_start_ticks: u64,
    session_id: &str,
    owner_uid: u32,
) -> Option<String> {
    let systemd_run = tool("systemd-run")?;
    let unit = watcher_unit_name(session_id);
    let exe = current_client_exe();
    let exec_stop_post = format!(
        "{} {FLAG} qd-native reclaim {session_id} {owner_uid}",
        systemd_quote_arg(&exe.to_string_lossy())
    );
    let status = Command::new(systemd_run)
        .args([
            "--quiet",
            "--no-block",
            "--collect",
            &format!("--unit={unit}"),
            "-p",
            "Type=exec",
            "-p",
            &format!("ExecStopPost={exec_stop_post}"),
        ])
        .arg(&exe)
        .args([
            FLAG,
            "qd-native",
            "watch",
            &owner_pid.to_string(),
            &owner_start_ticks.to_string(),
            session_id,
            &owner_uid.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;
    status.success().then_some(unit)
}

fn stop_watcher_unit(unit: &str) {
    if let Some(systemctl) = systemd_available() {
        let _ = Command::new(systemctl)
            .args(["stop", unit])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

pub(super) fn acquire_args(
    owner_pid_raw: &str,
    owner_ticks_raw: &str,
    session_id: &str,
    caller_uid: u32,
) -> std::result::Result<(), String> {
    let owner_pid: u32 = owner_pid_raw
        .parse()
        .map_err(|_| format!("некорректный pid владельца: {owner_pid_raw}"))?;
    let owner_start_ticks: u64 = owner_ticks_raw
        .parse()
        .map_err(|_| format!("некорректный starttime владельца: {owner_ticks_raw}"))?;
    let session_id = checked_session_id(session_id)?;
    if owner_pid <= 1 {
        return Err("недопустимый pid владельца".into());
    }

    let path = owner_path();
    let systemctl = systemd_available();
    let (service_was_active, prev_unit) = acquire_impl(
        &path,
        systemctl.as_deref(),
        owner_pid,
        owner_start_ticks,
        session_id,
        caller_uid,
        || {
            stop_qd_processes(None)?;
            wait_resources_free(Duration::from_secs(4))
        },
    )?;

    if service_was_active && prev_unit.is_none() && Path::new("/run/systemd/system").is_dir() {
        if let Some(unit) = start_watcher_unit(owner_pid, owner_start_ticks, session_id, caller_uid)
        {
            if let Some(mut rec) = load_record(&path) {
                if rec.session_id == session_id {
                    rec.watcher_unit = Some(unit);
                    let _ = save_record(&path, &rec);
                }
            }
        }
    }

    println!("service_was_active={}", u8::from(service_was_active));
    Ok(())
}

fn acquire_impl(
    record_path: &Path,
    systemctl: Option<&Path>,
    owner_pid: u32,
    owner_start_ticks: u64,
    session_id: &str,
    caller_uid: u32,
    stop_and_wait: impl FnOnce() -> std::result::Result<(), String>,
) -> std::result::Result<(bool, Option<String>), String> {
    let existing = load_record(record_path);
    let mut service_was_active = false;
    let mut existing_unit = None;

    if let Some(prev) = existing {
        if prev.session_id == session_id {
            service_was_active = prev.service_was_active;
            existing_unit = prev.watcher_unit;
        } else if !owner_is_alive(&prev) {
            // Предыдущий владелец умер, не успев вернуть службу — наследуем обязательство.
            service_was_active = prev.service_was_active;
        } else {
            return Err("другая активная сессия umiray уже управляет нативным QD".into());
        }
    }

    if let Some(ctl) = systemctl {
        let state = query_service(ctl)?;
        if state.is_active() {
            service_action(ctl, "stop")?;
            service_was_active = true;
        }
    }

    stop_and_wait()?;

    let record = OwnerRecord {
        session_id: session_id.to_string(),
        profile: profile_name().to_string(),
        owner_pid,
        owner_start_ticks,
        owner_uid: caller_uid,
        service_was_active,
        watcher_unit: existing_unit.clone(),
    };
    save_record(record_path, &record)?;
    Ok((service_was_active, existing_unit))
}

fn is_system_stopping(systemctl: &Path) -> bool {
    let running = Command::new(systemctl)
        .arg("is-system-running")
        .stdin(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let jobs = Command::new(systemctl)
        .args(["list-jobs", "--no-legend", "--no-pager"])
        .stdin(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    is_system_stopping_output(&running, &jobs)
}

fn is_system_stopping_output(is_running_stdout: &str, jobs_stdout: &str) -> bool {
    if is_running_stdout.trim().eq_ignore_ascii_case("stopping") {
        return true;
    }
    jobs_stdout.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        (lower.contains("shutdown.target")
            || lower.contains("reboot.target")
            || lower.contains("poweroff.target")
            || lower.contains("halt.target")
            || lower.contains("kexec.target")
            || lower.contains("final.target"))
            && (lower.contains(" start ") || lower.ends_with(" start"))
    })
}

pub(super) fn release_args(session_id: &str, caller_uid: u32) -> std::result::Result<(), String> {
    let session_id = checked_session_id(session_id)?;
    let _ = sweep_qd_for_caller(caller_uid);
    let _ = wait_resources_free(Duration::from_secs(4));
    let path = owner_path();
    let systemctl = systemd_available();
    let stopping = systemctl.as_deref().is_some_and(is_system_stopping);
    release_impl(&path, systemctl.as_deref(), session_id, false, stopping)
}

pub(crate) fn reclaim_args(
    session_id: &str,
    owner_uid_raw: &str,
) -> std::result::Result<(), String> {
    let session_id = checked_session_id(session_id)?;
    let owner_uid: u32 = owner_uid_raw
        .parse()
        .map_err(|_| format!("некорректный uid владельца: {owner_uid_raw}"))?;
    let path = owner_path();
    let Some(record) = load_record(&path) else {
        return Ok(());
    };
    if record.session_id != session_id || owner_is_alive(&record) {
        return Ok(());
    }
    let _ = sweep_qd_for_caller(owner_uid);
    let _ = wait_resources_free(Duration::from_secs(4));
    let systemctl = systemd_available();
    let stopping = systemctl.as_deref().is_some_and(is_system_stopping);
    release_impl(&path, systemctl.as_deref(), session_id, true, stopping)
}

fn release_impl(
    record_path: &Path,
    systemctl: Option<&Path>,
    session_id: &str,
    from_reclaim: bool,
    system_stopping: bool,
) -> std::result::Result<(), String> {
    let Some(record) = load_record(record_path) else {
        return Ok(());
    };
    if record.session_id != session_id {
        return Ok(());
    }
    // Сначала удаляем запись владения, чтобы остановка watcher-юнита не вызвала повторный reclaim.
    remove_record(record_path);
    if !from_reclaim {
        if let Some(unit) = record.watcher_unit.as_deref() {
            stop_watcher_unit(unit);
        }
    }
    if record.service_was_active {
        if system_stopping {
            eprintln!(
                "qd-native: ОС завершает работу — запуск {SERVICE_NAME} пропущен, штатный автозапуск сохранится при следующей загрузке"
            );
            return Ok(());
        }
        if let Some(ctl) = systemctl {
            let state = query_service(ctl)?;
            if state.is_unavailable() || state.active == "active" {
                return Ok(());
            }
            service_action(ctl, "start")?;
            wait_service_active(ctl, Duration::from_secs(4))?;
            if !Path::new(STANDALONE_UI_JSON).exists() {
                eprintln!("предупреждение: {SERVICE_NAME} запущена, но {STANDALONE_UI_JSON} ещё не появился");
            }
        }
    }
    Ok(())
}

/// Сторож жизни процесса владельца для временного systemd-юнита (0% CPU через pidfd).
pub(super) fn watch_args(
    owner_pid_raw: &str,
    owner_ticks_raw: &str,
    session_id: &str,
    _owner_uid_raw: &str,
) -> std::result::Result<(), String> {
    let owner_pid: u32 = owner_pid_raw
        .parse()
        .map_err(|_| format!("некорректный pid: {owner_pid_raw}"))?;
    let owner_start_ticks: u64 = owner_ticks_raw
        .parse()
        .map_err(|_| format!("некорректный starttime: {owner_ticks_raw}"))?;
    let _ = checked_session_id(session_id)?;
    if read_proc_start_ticks(owner_pid) != Some(owner_start_ticks) {
        return Ok(());
    }
    // SAFETY: открываем pidfd по проверенному числовому PID.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, owner_pid, 0) };
    if raw < 0 {
        return Ok(());
    }
    // SAFETY: уникальный дескриптор pidfd_open.
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw as std::os::fd::RawFd) };
    let mut pfd = libc::pollfd {
        fd: std::os::fd::AsRawFd::as_raw_fd(&fd),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: блокирующее ожидание выхода владельца без нагрузки на CPU.
    loop {
        let rc = unsafe { libc::poll(&mut pfd, 1, -1) };
        if rc >= 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            break;
        }
    }
    Ok(())
}

pub(crate) fn has_owner_record() -> bool {
    owner_path().is_file()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn fake_systemctl(
        dir: &Path,
        name: &str,
        initial_active: &str,
        unit_file: &str,
    ) -> (PathBuf, PathBuf) {
        let ctl = dir.join(name);
        let log = dir.join(format!("{name}.log"));
        let state_file = dir.join(format!("{name}.state"));
        std::fs::write(&state_file, initial_active).unwrap();
        let script = format!(
            "#!/bin/sh\n\
             echo \"$1\" >> \"{log}\"\n\
             case \"$1\" in\n\
               show)\n\
                 cur=$(cat \"{state_file}\")\n\
                 echo \"ActiveState=$cur\"\n\
                 echo \"UnitFileState={unit_file}\"\n\
                 ;;\n\
               stop) echo inactive > \"{state_file}\" ;;\n\
               start) echo active > \"{state_file}\" ;;\n\
             esac\n",
            log = log.display(),
            state_file = state_file.display(),
            unit_file = unit_file,
        );
        std::fs::write(&ctl, script).unwrap();
        std::fs::set_permissions(&ctl, std::fs::Permissions::from_mode(0o700)).unwrap();
        (ctl, log)
    }

    #[test]
    fn systemd_quote_arg_escapes_spaces_quotes_and_backslashes() {
        assert_eq!(
            systemd_quote_arg("/opt/my umiray/bin\"test\\1"),
            "\"/opt/my umiray/bin\\\"test\\\\1\""
        );
    }

    #[test]
    fn parses_proc_starttime_even_when_comm_has_spaces_and_parens() {
        let sample = "1234 (my (weird) proc) S 1 1 1 0 -1 0 0 0 0 0 1 2 0 0 20 0 1 0 987654 0 0";
        assert_eq!(parse_proc_start_ticks(sample), Some(987654));
    }

    #[test]
    fn service_stays_paused_until_release_and_stale_session_cannot_restore() {
        let dir = std::env::temp_dir().join(format!("umiray-native-qd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rec = dir.join("owner.json");
        let (ctl, log) = fake_systemctl(&dir, "systemctl", "active", "enabled");

        let (was_active, _) =
            acquire_impl(&rec, Some(&ctl), 999999, 1, "sess-1", 1000, || Ok(())).unwrap();
        assert!(was_active);
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "show\nstop\n");

        // Старая сессия не может снять владение другой сессии.
        release_impl(&rec, Some(&ctl), "sess-old", false, false).unwrap();
        assert!(rec.is_file());
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "show\nstop\n");

        // Актуальный release возвращает службу ровно один раз.
        release_impl(&rec, Some(&ctl), "sess-1", false, false).unwrap();
        assert!(!rec.exists());
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "show\nstop\nshow\nstart\nshow\n"
        );

        // Повторный release идемпотентен.
        release_impl(&rec, Some(&ctl), "sess-1", false, false).unwrap();
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "show\nstop\nshow\nstart\nshow\n"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn inactive_and_masked_services_are_never_started_on_release() {
        let dir = std::env::temp_dir().join(format!("umiray-native-qd-off-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let rec_inactive = dir.join("owner-inactive.json");
        let (ctl_off, log_off) = fake_systemctl(&dir, "ctl-off", "inactive", "enabled");
        let (was_active, _) = acquire_impl(
            &rec_inactive,
            Some(&ctl_off),
            999999,
            1,
            "s-off",
            1000,
            || Ok(()),
        )
        .unwrap();
        assert!(!was_active);
        release_impl(&rec_inactive, Some(&ctl_off), "s-off", false, false).unwrap();
        assert_eq!(std::fs::read_to_string(&log_off).unwrap(), "show\n");

        let rec_masked = dir.join("owner-masked.json");
        let (ctl_mask, log_mask) = fake_systemctl(&dir, "ctl-mask", "active", "masked");
        acquire_impl(
            &rec_masked,
            Some(&ctl_mask),
            999999,
            1,
            "s-mask",
            1000,
            || Ok(()),
        )
        .unwrap();
        release_impl(&rec_masked, Some(&ctl_mask), "s-mask", false, false).unwrap();
        assert_eq!(
            std::fs::read_to_string(&log_mask).unwrap(),
            "show\nstop\nshow\n"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dead_owner_record_transfers_restoration_obligation_to_new_session() {
        let dir =
            std::env::temp_dir().join(format!("umiray-native-qd-dead-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rec = dir.join("owner.json");
        let (ctl, log) = fake_systemctl(&dir, "ctl", "inactive", "enabled");
        save_record(
            &rec,
            &OwnerRecord {
                session_id: "crashed".into(),
                profile: "dev".into(),
                owner_pid: 999999,
                owner_start_ticks: 42,
                owner_uid: 1000,
                service_was_active: true,
                watcher_unit: None,
            },
        )
        .unwrap();

        let (was_active, _) =
            acquire_impl(&rec, Some(&ctl), 999998, 2, "new-sess", 1000, || Ok(())).unwrap();
        assert!(was_active, "обязательство возврата службы наследуется");
        release_impl(&rec, Some(&ctl), "new-sess", false, false).unwrap();
        assert!(std::fs::read_to_string(&log).unwrap().contains("start\n"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn os_shutdown_skips_restarting_native_service_and_cleans_owner_record() {
        assert!(is_system_stopping_output("stopping\n", ""));
        assert!(is_system_stopping_output(
            "running\n",
            "123 shutdown.target start waiting\n"
        ));
        assert!(is_system_stopping_output(
            "degraded\n",
            "45 reboot.target start running\n"
        ));
        assert!(!is_system_stopping_output(
            "running\n",
            "No jobs running.\n"
        ));

        let dir =
            std::env::temp_dir().join(format!("umiray-native-qd-shutdown-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rec = dir.join("owner.json");
        let (ctl, log) = fake_systemctl(&dir, "ctl", "active", "enabled");

        acquire_impl(&rec, Some(&ctl), 999999, 1, "shut-sess", 1000, || Ok(())).unwrap();
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "show\nstop\n");

        // При остановке ОС запись удаляется, но `systemctl start` НЕ вызывается.
        release_impl(&rec, Some(&ctl), "shut-sess", false, true).unwrap();
        assert!(!rec.exists());
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "show\nstop\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
