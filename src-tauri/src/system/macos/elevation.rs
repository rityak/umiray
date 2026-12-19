//! Права на TUN под macOS: только ядро запускается с правами администратора.
//! Пароль или Touch ID запрашивает системный диалог `osascript` при подключении.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::error::{AppError, Result};

struct PrivilegedFiles {
    started_file: PathBuf,
    stop_file: PathBuf,
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static PENDING: OnceLock<Mutex<Option<PrivilegedFiles>>> = OnceLock::new();
static SESSIONS: OnceLock<Mutex<HashMap<u32, PrivilegedFiles>>> = OnceLock::new();

fn pending_slot() -> &'static Mutex<Option<PrivilegedFiles>> {
    PENDING.get_or_init(|| Mutex::new(None))
}

fn sessions_map() -> &'static Mutex<HashMap<u32, PrivilegedFiles>> {
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub struct Elevation;

impl Elevation {
    pub fn is_elevated() -> bool {
        Path::new("/usr/bin/osascript").is_file()
    }

    pub fn relaunch_as_admin() -> Result<()> {
        Err(AppError::NeedsElevation {
            message: Elevation::missing(),
        })
    }

    pub fn missing() -> String {
        "Для TUN нужно разрешить запуск ядра в системном диалоге администратора".into()
    }

    pub fn qd_missing() -> String {
        "qd на этой системе не поддерживается".into()
    }

    pub fn privileged_qd(binary: &Path, state_path: &Path) -> Command {
        let mut command = Command::new(binary);
        command
            .arg("-embedded")
            .arg("-ui-port")
            .arg("0")
            .arg("-state")
            .arg(state_path);
        command
    }

    pub fn can_run_qd_unprivileged() -> bool {
        false
    }

    pub fn unprivileged_qd(binary: &Path, state_path: &Path) -> Command {
        Self::privileged_qd(binary, state_path)
    }

    pub fn sweep_qd(_binary: &Path) {}

    pub fn takeover_external_qd(_own_binary: &Path) -> bool {
        false
    }

    pub fn sweep_own_qd(_own_binary: &Path) {}

    pub fn detect_external_qd(
        _own_binary: &Path,
        _own_pid: Option<u32>,
    ) -> Option<crate::system::process::ExternalQd> {
        None
    }

    pub fn refused(status: std::process::ExitStatus) -> Option<String> {
        (status.code() == Some(126)).then(|| "Запрос прав отклонён — TUN не поднят.".to_string())
    }

    pub fn privileged(binary: &Path, _device: &str) -> Command {
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let started_file = std::env::temp_dir().join(format!("umiray-core-started-{pid}-{seq}"));
        let stop_file = std::env::temp_dir().join(format!("umiray-core-stop-{pid}-{seq}"));
        let _ = std::fs::remove_file(&started_file);
        let _ = std::fs::remove_file(&stop_file);
        *pending_slot().lock().unwrap() = Some(PrivilegedFiles {
            started_file: started_file.clone(),
            stop_file: stop_file.clone(),
        });

        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg(
                r#"script="$1"; pid="$2"; started="$3"; stop="$4"; shift 4; /usr/bin/osascript -e "$script" -- "$pid" "$started" "$stop" "$@"; rc=$?; if [ "$rc" -ne 0 ] && [ -e "$stop" ] && [ ! -e "$started" ]; then rm -f "$stop"; exit 126; fi; exit "$rc""#,
            )
            .arg("_")
            .arg(
                r#"on run argv
set appPID to item 1 of argv
set startedFile to item 2 of argv
set stopFile to item 3 of argv
set binaryPath to item 4 of argv
set commandLine to ""
repeat with argumentIndex from 4 to count of argv
    set argumentValue to item argumentIndex of argv
    set commandLine to commandLine & quoted form of (argumentValue as text) & " "
end repeat
set firewallCommand to "if [ -x /usr/libexec/ApplicationFirewall/socketfilterfw ] && /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null | grep -qi enabled; then /usr/libexec/ApplicationFirewall/socketfilterfw --add " & quoted form of (binaryPath as text) & " --unblockapp " & quoted form of (binaryPath as text) & " >/dev/null 2>&1 || true; fi; "
set cleanupCommand to "rm -f " & quoted form of startedFile & " " & quoted form of stopFile
set monitorCommand to "(while kill -0 $core_pid 2>/dev/null && kill -0 " & appPID & " 2>/dev/null && [ ! -e " & quoted form of stopFile & " ]; do sleep 0.2; done; if kill -0 $core_pid 2>/dev/null; then kill -TERM $core_pid 2>/dev/null; for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do kill -0 $core_pid 2>/dev/null || break; sleep 0.1; done; kill -0 $core_pid 2>/dev/null && kill -KILL $core_pid 2>/dev/null; fi; " & cleanupCommand & ") >/dev/null 2>&1 & "
set commandToRun to "core_pid=$$; rm -f " & quoted form of stopFile & "; touch " & quoted form of startedFile & "; " & firewallCommand & monitorCommand & "exec " & commandLine
try
    do shell script commandToRun with administrator privileges
on error errMsg number errNum
    if errNum is -128 then
        do shell script "touch " & quoted form of stopFile
    end if
    error errMsg number errNum
end try
end run"#,
            )
            .arg(pid.to_string())
            .arg(started_file)
            .arg(stop_file)
            .arg(binary);
        command
    }

    pub fn acquire_native_qd(_session_id: &str, _own_binary: &Path) -> Result<(bool, bool)> {
        Ok((false, false))
    }

    pub fn release_native_qd(_session_id: &str) -> Result<()> {
        Ok(())
    }

    pub fn record_privileged(pid: u32) {
        if let Some(files) = pending_slot().lock().unwrap().take() {
            sessions_map().lock().unwrap().insert(pid, files);
        }
    }

    pub fn clear_privileged(pid: u32) {
        if let Some(files) = sessions_map().lock().unwrap().remove(&pid) {
            let _ = std::fs::remove_file(&files.started_file);
            let _ = std::fs::remove_file(&files.stop_file);
        }
    }

    pub fn waiting_for_auth(pid: u32) -> bool {
        sessions_map()
            .lock()
            .unwrap()
            .get(&pid)
            .is_some_and(|files| !files.started_file.exists())
    }

    pub fn qd_already_running_hint() -> String {
        "На компьютере уже запущен другой клиент qd — закройте его перед подключением.".into()
    }

    pub fn autoconnect_delay() -> Option<std::time::Duration> {
        None
    }

    pub fn interrupt(pid: u32) -> bool {
        if let Some(stop_file) = sessions_map()
            .lock()
            .unwrap()
            .get(&pid)
            .map(|files| files.stop_file.clone())
        {
            return std::fs::write(stop_file, pid.to_string()).is_ok();
        }
        // SAFETY: локальное ядро запущено в собственной группе процессов.
        unsafe { libc::kill(-(pid as libc::pid_t), libc::SIGTERM) == 0 }
    }
}
