//! Защита от гонки и конфликта владельцев службы (`InstanceLock`, Q-003, S-007).
//!
//! Гарантирует, что повторный запуск GUI/CLI или on-demand старт не поднимет второй экземпляр
//! службы и не сломает сеть при конфликте с другим процессом или активным Umiray 1.x.

use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockHolder {
    pub pid: u32,
    pub owner_tag: String,
    pub app_version: String,
    pub socket_path: String,
}

#[derive(Debug, Error)]
pub enum LockError {
    #[error("служба уже запущена процессом PID {pid} (владелец {owner_tag}, версия {app_version}); повторный запуск отклонён без изменения сети")]
    AlreadyRunning {
        pid: u32,
        owner_tag: String,
        app_version: String,
        socket_path: String,
    },
    #[error("обнаружен запущенный экземпляр Umiray 1.x ({detail}); остановите 1.x перед запуском 2.0")]
    Legacy1xActive { detail: String },
    #[error("ошибка работы с lockfile: {0}")]
    Io(#[from] std::io::Error),
}

/// Эксклюзивный lockfile экземпляра `umiray-service`.
#[derive(Debug)]
pub struct InstanceLock {
    path: PathBuf,
    holder: LockHolder,
}

impl InstanceLock {
    pub fn acquire(
        path: impl Into<PathBuf>,
        owner_tag: impl Into<String>,
        socket_path: impl Into<String>,
    ) -> Result<Self, LockError> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let holder = LockHolder {
            pid: std::process::id(),
            owner_tag: owner_tag.into(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            socket_path: socket_path.into(),
        };

        for _attempt in 0..2 {
            match try_create_lock(&path, &holder) {
                Ok(()) => return Ok(Self { path, holder }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if let Ok(raw) = fs::read_to_string(&path) {
                        if let Ok(existing) = serde_json::from_str::<LockHolder>(&raw) {
                            if is_process_alive(existing.pid) {
                                return Err(LockError::AlreadyRunning {
                                    pid: existing.pid,
                                    owner_tag: existing.owner_tag,
                                    app_version: existing.app_version,
                                    socket_path: existing.socket_path,
                                });
                            }
                        }
                    }
                    // Устаревший lockfile от завершившегося процесса — аккуратно удаляем и пробуем ещё раз
                    let _ = fs::remove_file(&path);
                }
                Err(e) => return Err(LockError::Io(e)),
            }
        }

        Err(LockError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "не удалось захватить lockfile службы после очистки устаревшей блокировки",
        )))
    }

    pub fn holder(&self) -> &LockHolder {
        &self.holder
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Проверяет наличие активного маркера/PID-файла Umiray 1.x для безопасного отказа (S-007).
pub fn check_legacy_1x_conflict(legacy_pid_file: &Path) -> Result<(), LockError> {
    if !legacy_pid_file.exists() {
        return Ok(());
    }
    let content = fs::read_to_string(legacy_pid_file).unwrap_or_default();
    if let Ok(pid) = content.trim().parse::<u32>() {
        if is_process_alive(pid) {
            return Err(LockError::Legacy1xActive {
                detail: format!("PID {pid} в {}", legacy_pid_file.display()),
            });
        }
    }
    Ok(())
}

fn try_create_lock(path: &Path, holder: &LockHolder) -> Result<(), std::io::Error> {
    let payload = serde_json::to_string(holder)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(payload.as_bytes())?;
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
        file.write_all(payload.as_bytes())?;
        file.sync_all()?;
    }
    Ok(())
}

fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        let mut cmd = Command::new("tasklist");
        cmd.args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        match cmd.output() {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                let needle = format!(",\"{pid}\",");
                text.contains(&needle)
            }
            _ => false,
        }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        use std::process::{Command, Stdio};
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_lock_prevents_second_owner_and_recovers_stale_lock() {
        let dir = std::env::temp_dir().join(format!("umiray-lock-{}", std::process::id()));
        let lock_path = dir.join("service.lock");

        let lock1 = InstanceLock::acquire(&lock_path, "uid:1000", "/tmp/svc.sock")
            .expect("first acquire");

        let conflict = InstanceLock::acquire(&lock_path, "uid:1000", "/tmp/svc.sock")
            .expect_err("second acquire must conflict");
        assert!(matches!(conflict, LockError::AlreadyRunning { .. }));

        drop(lock1);

        // Имитация зависшего lockfile от несуществующего PID
        let stale = LockHolder {
            pid: 999_999,
            owner_tag: "uid:1000".to_string(),
            app_version: "2.0.0-alpha.0".to_string(),
            socket_path: "/tmp/svc.sock".to_string(),
        };
        fs::write(&lock_path, serde_json::to_string(&stale).unwrap()).expect("write stale");

        #[cfg(target_os = "linux")]
        {
            let recovered = InstanceLock::acquire(&lock_path, "uid:1000", "/tmp/svc.sock")
                .expect("stale lock recovered");
            assert_eq!(recovered.holder().pid, std::process::id());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_active_legacy_1x_pid_file() {
        let dir = std::env::temp_dir().join(format!("umiray-legacy-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("mkdir");
        let legacy_pid = dir.join("umiray-1x.pid");
        fs::write(&legacy_pid, std::process::id().to_string()).expect("write current pid");

        let err = check_legacy_1x_conflict(&legacy_pid).expect_err("must detect active 1.x");
        assert!(matches!(err, LockError::Legacy1xActive { .. }));

        let _ = fs::remove_dir_all(&dir);
    }
}
