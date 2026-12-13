//! Проверка каталога базы QD и возврат прав на открытых файлах.
use super::*;

/// Проверить и безопасно открыть каталог базы qd (`<home>/.../<APP_NAME>/qd`) без `create_dir_all`
/// от root и без следования по символическим ссылкам.
pub(super) fn validate_and_open_qd_state_dir(
    state_path: &Path,
    uid: u32,
    home: &Path,
) -> std::result::Result<(OwnedFd, PathBuf), String> {
    if state_path.file_name() != Some(OsStr::new("client.db")) {
        return Err("недопустимый путь базы qd".to_string());
    }
    let parent = state_path
        .parent()
        .ok_or_else(|| "у базы qd нет родительского каталога".to_string())?;
    if parent.file_name() != Some(OsStr::new(crate::paths::QD_DIR_NAME))
        || parent.parent().and_then(Path::file_name) != Some(OsStr::new(crate::paths::APP_NAME))
    {
        return Err(format!(
            "{} — недопустимый каталог базы qd",
            parent.display()
        ));
    }

    let canon_home = std::fs::canonicalize(home)
        .map_err(|e| format!("домашний каталог {}: {e}", home.display()))?;
    let rel = parent
        .strip_prefix(&canon_home)
        .or_else(|_| parent.strip_prefix(home))
        .map_err(|_| {
            format!(
                "{} — каталог базы qd вне домашнего каталога пользователя",
                parent.display()
            )
        })?;
    if rel.as_os_str().is_empty() {
        return Err("каталог базы qd не может совпадать с домашним каталогом".to_string());
    }

    // Открываем домашний каталог без ссылок, затем идём по относительным компонентам без ссылок.
    let mut cur_fd = open_dir_nofollow(&canon_home)?;
    let home_st = fstat_fd(cur_fd.as_raw_fd())?;
    if (home_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
        || home_st.st_uid != uid
        || (home_st.st_mode & 0o002) != 0
    {
        return Err(format!(
            "домашний каталог {} имеет небезопасные права",
            canon_home.display()
        ));
    }

    let mut cur_path = canon_home.clone();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                cur_path.push(part);
                cur_fd = open_subdir_at_nofollow(cur_fd.as_raw_fd(), part, &cur_path)?;
                let st = fstat_fd(cur_fd.as_raw_fd())?;
                if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
                    || st.st_uid != uid
                    || (st.st_mode & 0o002) != 0
                {
                    return Err(format!(
                        "каталог {} имеет небезопасного владельца или права",
                        cur_path.display()
                    ));
                }
            }
            _ => {
                return Err(format!(
                    "недопустимый компонент пути каталога базы qd: {}",
                    parent.display()
                ));
            }
        }
    }

    // Проверяем уже существующие файлы базы: никаких ссылок, FIFO, устройств, hardlink и чужих UID.
    for name in [
        "client.db",
        "client.db-wal",
        "client.db-shm",
        "client.db-journal",
    ] {
        match open_file_at_nofollow(
            cur_fd.as_raw_fd(),
            name,
            libc::O_RDONLY | libc::O_NONBLOCK,
            0,
        ) {
            Ok(fd) => {
                let st = fstat_fd(fd.as_raw_fd())?;
                if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                    return Err(format!("файл базы qd {name} не является обычным файлом"));
                }
                if st.st_nlink != 1 {
                    return Err(format!("файл базы qd {name} имеет жёсткие ссылки"));
                }
                if st.st_uid != uid && st.st_uid != 0 {
                    return Err(format!(
                        "файл базы qd {name} принадлежит постороннему пользователю"
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(format!(
                    "файл базы qd {name} является символической ссылкой"
                ));
            }
            Err(e) => {
                return Err(format!("файл базы qd {name}: {e}"));
            }
        }
    }

    Ok((cur_fd, cur_path.join("client.db")))
}

/// Гарантировать, что сама `client.db` изначально принадлежит пользователю (0600) ещё до старта root qd.
pub(super) fn ensure_client_db_owned_by_caller(
    dir_fd: RawFd,
    uid: u32,
    gid: u32,
) -> std::result::Result<(), String> {
    match open_file_at_nofollow(
        dir_fd,
        "client.db",
        libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
        0o600,
    ) {
        Ok(fd) => {
            if is_root() {
                // SAFETY: только что созданный обычный файл в проверенном каталоге.
                if unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) } != 0 {
                    return Err(format!(
                        "fchown client.db: {}",
                        std::io::Error::last_os_error()
                    ));
                }
            }
            // SAFETY: валидный fd.
            if unsafe { libc::fchmod(fd.as_raw_fd(), 0o600) } != 0 {
                return Err(format!(
                    "fchmod client.db: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // Если база осталась от старого запуска с владельцем root — безопасно вернуть пользователю.
            reclaim_qd_state_fds(dir_fd, uid, gid, is_root())
        }
        Err(e) => Err(format!("создание client.db: {e}")),
    }
}

/// Безопасно вернуть владельца `client.db*` пользователю, работая исключительно с открытыми
/// дескрипторами (`openat(O_NOFOLLOW | O_NONBLOCK)` + `fstat` + `fchown` + `fchmod`).
///
/// Отклоняет символические ссылки, не-обычные файлы, жёсткие ссылки (`nlink != 1`) и файлы
/// посторонних пользователей. Никогда не игнорирует ошибки.
pub(super) fn reclaim_qd_state_fds(
    dir_fd: RawFd,
    uid: u32,
    gid: u32,
    do_fchown: bool,
) -> std::result::Result<(), String> {
    for name in [
        "client.db",
        "client.db-wal",
        "client.db-shm",
        "client.db-journal",
    ] {
        let fd = match open_file_at_nofollow(dir_fd, name, libc::O_RDONLY | libc::O_NONBLOCK, 0) {
            Ok(fd) => fd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(format!(
                    "отказ смены владельца: {name} является символической ссылкой"
                ));
            }
            Err(e) => return Err(format!("открытие {name}: {e}")),
        };
        let st = fstat_fd(fd.as_raw_fd())?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(format!(
                "отказ смены владельца: {name} не является обычным файлом"
            ));
        }
        if st.st_nlink != 1 {
            return Err(format!(
                "отказ смены владельца: {name} имеет жёсткие ссылки"
            ));
        }
        if st.st_uid == uid && st.st_gid == gid {
            continue;
        }
        if st.st_uid != 0 {
            return Err(format!(
                "отказ смены владельца: {name} принадлежит другому пользователю"
            ));
        }
        if do_fchown {
            // SAFETY: работаем строго по проверенному открытому fd обычного файла (без TOCTOU).
            if unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) } != 0 {
                return Err(format!(
                    "fchown {name}: {}",
                    std::io::Error::last_os_error()
                ));
            }
            if unsafe { libc::fchmod(fd.as_raw_fd(), 0o600) } != 0 {
                return Err(format!(
                    "fchmod {name}: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
    }
    Ok(())
}
