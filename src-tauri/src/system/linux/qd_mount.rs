//! SQLite открывает файлы по имени. В отдельном пространстве монтирования помощника
//! закрепляем проверенный каталог за путём, которым управляет root (D-206).
use std::ffi::{CStr, CString};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use super::TRUSTED_QD_DIR;

pub(super) fn target(uid: u32) -> PathBuf {
    Path::new(TRUSTED_QD_DIR).join(format!("state-{uid}"))
}

fn mount(source: Option<&CStr>, dest: &CStr, flags: libc::c_ulong) -> Result<(), String> {
    // SAFETY: передаём живые строки C либо NULL для неиспользуемых аргументов.
    let rc = unsafe {
        libc::mount(
            source.map_or(std::ptr::null(), CStr::as_ptr),
            dest.as_ptr(),
            std::ptr::null(),
            flags,
            std::ptr::null(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!(
            "Не удалось изолировать каталог QD (mount {flags:#x}): {}",
            std::io::Error::last_os_error()
        ))
    }
}

pub(super) fn bind_state(dir: &OwnedFd, uid: u32) -> Result<PathBuf, String> {
    let dst = target(uid);
    // Родитель только что проверен при подготовке доверенного бинаря.
    match std::fs::DirBuilder::new().mode(0o700).create(&dst) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.to_string()),
    }
    let meta = dst.symlink_metadata().map_err(|e| e.to_string())?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o077 != 0 {
        return Err("Недопустимый каталог монтирования QD".into());
    }
    let fd = CString::new(format!("/proc/self/fd/{}", dir.as_raw_fd())).unwrap();
    let dest = CString::new(dst.as_os_str().as_encoded_bytes()).unwrap();
    mount(Some(&fd), &dest, libc::MS_BIND)?;
    mount(
        None,
        &dest,
        libc::MS_BIND
            | libc::MS_REMOUNT
            | libc::MS_NODEV
            | libc::MS_NOSUID
            | libc::MS_NOEXEC
            | libc::MS_NOSYMFOLLOW,
    )?;
    // Старое ядро может проигнорировать неизвестный флаг. Не открывать базу без защиты.
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").map_err(|e| e.to_string())?;
    if !mounts.lines().any(|line| {
        let mut fields = line.split_whitespace();
        fields.nth(4) == dst.to_str()
            && fields
                .next()
                .is_some_and(|options| options.split(',').any(|flag| flag == "nosymfollow"))
    }) {
        return Err("Для QD нужна поддержка nosymfollow в ядре Linux".into());
    }
    Ok(dst.join("client.db"))
}

// Дескриптор для bind нужно открыть уже внутри нового пространства монтирования.
pub(super) fn isolate() -> Result<(), String> {
    // SAFETY: только в отдельном однонитевом процессе --helper qd, до запуска ядра.
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return Err(format!(
            "Изоляция каталога QD недоступна: {}",
            std::io::Error::last_os_error()
        ));
    }
    mount(None, c"/", libc::MS_PRIVATE | libc::MS_REC)
}

// bindPane в qd v0.4.5 пишет токен API даже с -embedded. Не публикуем его
// в /run рядом с нативным окном и не оставляем там адрес мёртвого API.
pub(super) fn private_pane() -> Result<(), String> {
    std::fs::create_dir_all("/run/qd-client").map_err(|e| e.to_string())?;
    // SAFETY: статические строки, уже внутри приватного mount namespace.
    let rc = unsafe {
        libc::mount(
            c"tmpfs".as_ptr(),
            c"/run/qd-client".as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC,
            c"size=64k,mode=0700".as_ptr().cast(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!(
            "Изоляция API qd: {}",
            std::io::Error::last_os_error()
        ))
    }
}
