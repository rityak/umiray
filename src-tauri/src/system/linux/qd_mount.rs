//! SQLite открывает файлы по имени. В отдельном пространстве монтирования помощника
//! закрепляем проверенный каталог за путём, которым управляет root (D-206).
use std::ffi::{CStr, CString};
use std::io::Write;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::TRUSTED_QD_DIR;

const RUNTIME_DIR: &str = if cfg!(debug_assertions) {
    "/run/umiray-dev"
} else {
    "/run/umiray"
};

const MAX_HOSTS_ENTRIES: usize = 256;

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

fn hosts_path(uid: u32) -> PathBuf {
    Path::new(RUNTIME_DIR).join(format!("qd-hosts-{uid}"))
}

fn nsswitch_path() -> PathBuf {
    Path::new(RUNTIME_DIR).join("qd-nsswitch.conf")
}

fn ensure_runtime_dir() -> Result<(), String> {
    let dir = Path::new(RUNTIME_DIR);
    std::fs::create_dir_all(dir).map_err(|e| format!("каталог {RUNTIME_DIR}: {e}"))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("права {RUNTIME_DIR}: {e}"))?;
    Ok(())
}

/// Разбор и строгая валидация списка `ip=host,ip=host` для приватного `/etc/hosts` QD (T-216).
pub(super) fn format_hosts_body(raw_entries: &str) -> Result<String, String> {
    let mut body = String::from("127.0.0.1 localhost\n::1 localhost\n");
    let trimmed = raw_entries.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return Ok(body);
    }
    let mut count = 0usize;
    for pair in trimmed.split(',') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        count += 1;
        if count > MAX_HOSTS_ENTRIES {
            return Err("слишком много записей в приватном hosts QD".into());
        }
        let Some((ip_raw, host_raw)) = pair.split_once('=') else {
            return Err(format!("некорректная запись hosts: {pair}"));
        };
        let ip: IpAddr = ip_raw
            .trim()
            .parse()
            .map_err(|_| format!("некорректный IP в hosts QD: {ip_raw}"))?;
        let host = host_raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if !valid_hostname(&host) {
            return Err(format!("некорректный домен в hosts QD: {host_raw}"));
        }
        body.push_str(&format!("{ip} {host}\n"));
    }
    Ok(body)
}

fn valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Записывает приватный файл hosts для встроенного QD строго на месте (`O_TRUNC`),
/// чтобы уже примонтированный в mount namespace `/etc/hosts` сразу видел обновления.
pub(super) fn write_qd_hosts(uid: u32, raw_entries: &str) -> Result<(), String> {
    let body = format_hosts_body(raw_entries)?;
    ensure_runtime_dir()?;
    let path = hosts_path(uid);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .map_err(|e| format!("открытие {}: {e}", path.display()))?;
    file.write_all(body.as_bytes())
        .map_err(|e| format!("запись {}: {e}", path.display()))?;
    let _ = file.flush();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("права {}: {e}", path.display()))?;
    Ok(())
}

/// Приватное окружение разрешения имён встроенного QD внутри существующего mount namespace
/// (T-216): не меняет системные `/etc/hosts`, `/etc/nsswitch.conf` и `/etc/resolv.conf`.
pub(super) fn private_resolver(uid: u32) -> Result<(), String> {
    ensure_runtime_dir()?;
    let hosts = hosts_path(uid);
    if !hosts.exists() {
        write_qd_hosts(uid, "-")?;
    }
    let nss = nsswitch_path();
    std::fs::write(&nss, b"hosts: files dns\n")
        .map_err(|e| format!("запись {}: {e}", nss.display()))?;
    std::fs::set_permissions(&nss, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("права {}: {e}", nss.display()))?;

    if Path::new("/etc/hosts").is_file() {
        bind_readonly_file(&hosts, Path::new("/etc/hosts"))?;
    }
    if Path::new("/etc/nsswitch.conf").is_file() {
        bind_readonly_file(&nss, Path::new("/etc/nsswitch.conf"))?;
    }
    Ok(())
}

fn bind_readonly_file(src: &Path, dst: &Path) -> Result<(), String> {
    let src_c = CString::new(src.as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?;
    let dst_c = CString::new(dst.as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?;
    mount(Some(&src_c), &dst_c, libc::MS_BIND)?;
    mount(
        None,
        &dst_c,
        libc::MS_BIND
            | libc::MS_REMOUNT
            | libc::MS_RDONLY
            | libc::MS_NODEV
            | libc::MS_NOSUID
            | libc::MS_NOEXEC,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_formatter_validates_ips_and_hostnames_strictly() {
        let body =
            format_hosts_body("203.0.113.5=a.inb.example,2001:db8::5=a.inb.example").unwrap();
        assert!(body.contains("127.0.0.1 localhost\n"));
        assert!(body.contains("203.0.113.5 a.inb.example\n"));
        assert!(body.contains("2001:db8::5 a.inb.example\n"));

        assert!(format_hosts_body("not-an-ip=a.example").is_err());
        assert!(format_hosts_body("203.0.113.5=bad host").is_err());
        assert!(format_hosts_body("203.0.113.5=bad\nline").is_err());
    }
}
