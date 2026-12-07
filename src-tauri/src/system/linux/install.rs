//! Место клиента на Linux: туда, куда его поставил пакет (D-173). Переноса в каталог
//! данных (D-171) здесь нет — бинарем владеет менеджер пакетов (dpkg, rpm или pacman, D-197).

use std::fs::{DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use crate::error::{AppError, Result};
use crate::system::helper;

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);
static PACMAN_MANAGED: OnceLock<bool> = OnceLock::new();

struct TempUpdateDir(PathBuf);

impl Drop for TempUpdateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub struct Installation;

impl Installation {
    /// Передавать запуск некому: эта копия и есть клиент.
    pub fn handoff(_identifier: &str) -> bool {
        false
    }

    /// Переопределение target для `tauri-plugin-updater` на Arch/pacman (D-197).
    pub fn updater_target() -> Option<&'static str> {
        is_pacman_managed()
            .then(|| arch_target_for(std::env::consts::ARCH))
            .flatten()
    }

    /// Есть ли в системе штатный способ поставить обновление пакета (dpkg, rpm или pacman).
    pub fn can_self_update() -> bool {
        if Self::updater_target().is_some() {
            return true;
        }
        match tauri::utils::platform::bundle_type() {
            Some(tauri::utils::config::BundleType::Deb) => helper::tool("dpkg").is_some(),
            Some(tauri::utils::config::BundleType::Rpm) => helper::tool("rpm").is_some(),
            _ => false,
        }
    }

    /// Устанавливает подписанный `.pkg.tar.zst` поверх текущего пакета через `pkexec pacman -U`.
    pub fn install_update(bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Err(AppError::io("Пакет обновления пустой."));
        }
        let pacman = helper::tool("pacman")
            .ok_or_else(|| AppError::io("Не найден pacman для установки обновления."))?;
        let pkexec = helper::tool("pkexec")
            .ok_or_else(|| AppError::io("Не найден pkexec для запроса прав при обновлении."))?;

        let seq = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let base_tmp = if Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let dir = base_tmp.join(format!("umiray-update-{}-{seq}", std::process::id()));
        DirBuilder::new()
            .mode(0o755)
            .create(&dir)
            .map_err(|error| {
                AppError::io(format!("Не удалось создать временный каталог: {error}"))
            })?;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755));
        let _guard = TempUpdateDir(dir.clone());

        let pkg_path = dir.join("umiray.pkg.tar.zst");
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o644)
            .open(&pkg_path)
            .map_err(|error| {
                AppError::io(format!("Не удалось сохранить пакет обновления: {error}"))
            })?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|error| {
                AppError::io(format!("Не удалось записать пакет обновления: {error}"))
            })?;
        drop(file);
        let _ = std::fs::set_permissions(&pkg_path, std::fs::Permissions::from_mode(0o644));

        let output = Command::new(pkexec)
            .arg(&pacman)
            .args(["-U", "--noconfirm", "--noprogressbar", "--"])
            .arg(&pkg_path)
            .stdin(Stdio::null())
            .output()
            .map_err(|error| {
                AppError::io(format!("Не удалось запустить pkexec pacman: {error}"))
            })?;

        if output.status.success() {
            return Ok(());
        }
        if matches!(output.status.code(), Some(126 | 127)) {
            return Err(AppError::io(
                "Запрос прав отклонён — обновление не установлено.",
            ));
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        if detail.is_empty() {
            Err(AppError::io(format!(
                "pacman завершился с кодом {:?}",
                output.status.code()
            )))
        } else {
            Err(AppError::io(format!("pacman: {detail}")))
        }
    }
}

fn is_pacman_managed() -> bool {
    *PACMAN_MANAGED.get_or_init(|| {
        let Some(pacman) = helper::tool("pacman") else {
            return false;
        };
        let Ok(exe) = std::env::current_exe() else {
            return false;
        };
        let exe = strip_deleted_suffix(&exe);
        Command::new(pacman)
            .args(["-Qo", "--"])
            .arg(&exe)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    })
}

fn strip_deleted_suffix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    PathBuf::from(raw.strip_suffix(" (deleted)").unwrap_or(&raw))
}

fn arch_target_for(arch: &str) -> Option<&'static str> {
    match arch {
        "x86_64" => Some("linux-x86_64-arch"),
        "aarch64" => Some("linux-aarch64-arch"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_arch_architecture_to_updater_target() {
        assert_eq!(arch_target_for("x86_64"), Some("linux-x86_64-arch"));
        assert_eq!(arch_target_for("aarch64"), Some("linux-aarch64-arch"));
        assert_eq!(arch_target_for("x86"), None);
    }

    #[test]
    fn strips_deleted_suffix_from_exe_path() {
        assert_eq!(
            strip_deleted_suffix(Path::new("/usr/bin/umiray (deleted)")),
            PathBuf::from("/usr/bin/umiray")
        );
        assert_eq!(
            strip_deleted_suffix(Path::new("/usr/bin/umiray")),
            PathBuf::from("/usr/bin/umiray")
        );
    }

    #[test]
    fn empty_update_package_is_rejected() {
        assert!(Installation::install_update(&[]).is_err());
    }
}
