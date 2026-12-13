//! Проверка и размещение доверенного бинаря QD.
use super::*;

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn read_regular_fd_bounded(
    fd: RawFd,
    limit: u64,
    label: &str,
) -> std::result::Result<Vec<u8>, String> {
    let st = fstat_fd(fd)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(format!("{label}: не обычный файл"));
    }
    if st.st_size <= 0 || (st.st_size as u64) > limit {
        return Err(format!("{label}: недопустимый размер файла"));
    }
    // SAFETY: дублируем fd, чтобы не закрывать переданный OwnedFd вызывающего.
    let dup_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(format!(
            "{label}: fcntl dup: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: владеем уникальным dup_fd.
    let file = unsafe { std::fs::File::from_raw_fd(dup_fd) };
    let mut bytes = Vec::with_capacity(st.st_size as usize);
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{label}: чтение: {e}"))?;
    if bytes.is_empty() || (bytes.len() as u64) > limit {
        return Err(format!("{label}: недопустимый размер файла"));
    }
    Ok(bytes)
}

/// Проверить источник qd по SHA-256 (с одного открытого fd без TOCTOU) и подготовить/сверить
/// неизменяемую копию в доверенном каталоге `trusted_dir`.
///
/// Никогда не возвращает путь к изменяемому пользовательскому файлу: для запуска от root
/// возвращается исключительно путь внутри `trusted_dir`.
pub(super) fn prepare_trusted_qd_binary_in(
    source_binary: &Path,
    trusted_dir: &Path,
    expected_sha256: &str,
    trusted_owner_uid: u32,
    caller_uid: u32,
    check_root_ancestors: bool,
) -> std::result::Result<PathBuf, String> {
    if source_binary.file_name() != Some(OsStr::new(crate::paths::QD_NAME)) {
        return Err(format!(
            "{} — не бинарь qd клиента",
            source_binary.display()
        ));
    }

    // 1. Читаем источник один раз с O_NOFOLLOW | O_NONBLOCK и сверяем ELF + SHA-256.
    let c_src = CString::new(source_binary.as_os_str().as_bytes())
        .map_err(|_| "путь бинаря qd содержит нулевой байт".to_string())?;
    // SAFETY: валидный CString, без следования по ссылкам и без блокировки на FIFO.
    let raw_src_fd = unsafe {
        libc::open(
            c_src.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_src_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(format!(
                "бинарь qd {} не может быть символической ссылкой",
                source_binary.display()
            ));
        }
        return Err(format!("qd {}: {err}", source_binary.display()));
    }
    // SAFETY: только что открытый дескриптор.
    let src_fd = unsafe { OwnedFd::from_raw_fd(raw_src_fd) };
    let src_st = fstat_fd(src_fd.as_raw_fd())?;
    if (src_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(format!("qd {} — не обычный файл", source_binary.display()));
    }
    if src_st.st_uid != caller_uid && src_st.st_uid != trusted_owner_uid {
        return Err(format!(
            "qd {} принадлежит постороннему пользователю",
            source_binary.display()
        ));
    }
    let verified_bytes = read_regular_fd_bounded(src_fd.as_raw_fd(), MAX_QD_BINARY_SIZE, "qd")?;
    if !verified_bytes.starts_with(b"\x7fELF") {
        return Err("бинарь qd не является ELF-файлом".to_string());
    }
    let actual_sha = sha256_hex(&verified_bytes);
    if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
        return Err(format!(
            "контрольная сумма qd не совпадает с доверенной версией (ожидалось {expected_sha256}, получено {actual_sha})"
        ));
    }
    drop(src_fd);

    // 2. Проверяем доверенный каталог (root-owned, не доступен на запись группе/всем).
    let parent_dir = trusted_dir
        .parent()
        .ok_or_else(|| "у доверенного каталога qd нет родителя".to_string())?;
    if check_root_ancestors {
        verify_root_owned_ancestors(parent_dir, trusted_owner_uid)?;
    }
    if !trusted_dir.exists() {
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(trusted_dir)
            .map_err(|e| format!("каталог {}: {e}", trusted_dir.display()))?;
    }
    let trusted_dir_fd = open_dir_nofollow(trusted_dir)?;
    let dir_st = fstat_fd(trusted_dir_fd.as_raw_fd())?;
    if (dir_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
        || dir_st.st_uid != trusted_owner_uid
        || (dir_st.st_mode & 0o022) != 0
    {
        return Err(format!(
            "доверенный каталог {} имеет небезопасного владельца или права",
            trusted_dir.display()
        ));
    }

    let target_path = trusted_dir.join(crate::paths::QD_NAME);

    // 3. Если неизменяемая копия уже на месте и совпадает по правам и SHA-256 — используем её.
    if let Ok(existing_fd) = open_file_at_nofollow(
        trusted_dir_fd.as_raw_fd(),
        crate::paths::QD_NAME,
        libc::O_RDONLY | libc::O_NONBLOCK,
        0,
    ) {
        if let Ok(st) = fstat_fd(existing_fd.as_raw_fd()) {
            let safe_meta = (st.st_mode & libc::S_IFMT) == libc::S_IFREG
                && st.st_uid == trusted_owner_uid
                && (st.st_mode & 0o022) == 0
                && (st.st_mode & 0o111) != 0
                && st.st_nlink == 1;
            if safe_meta {
                if let Ok(existing_bytes) = read_regular_fd_bounded(
                    existing_fd.as_raw_fd(),
                    MAX_QD_BINARY_SIZE,
                    "trusted qd",
                ) {
                    if existing_bytes.starts_with(b"\x7fELF")
                        && sha256_hex(&existing_bytes).eq_ignore_ascii_case(expected_sha256)
                    {
                        return Ok(target_path);
                    }
                }
            }
        }
    }

    // 4. Атомарно записываем проверенные байты из памяти в root-owned каталог (без TOCTOU).
    use std::io::Write;
    let tmp_name = format!(
        ".{}.install.{}.tmp",
        crate::paths::QD_NAME,
        std::process::id()
    );
    let tmp_fd = open_file_at_nofollow(
        trusted_dir_fd.as_raw_fd(),
        &tmp_name,
        libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
        0o755,
    )
    .map_err(|e| format!("временный файл доверенного qd: {e}"))?;

    let write_res = (|| -> std::result::Result<(), String> {
        let mut file = std::fs::File::from(tmp_fd);
        file.write_all(&verified_bytes)
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("запись доверенного qd: {e}"))?;
        // SAFETY: валидный fd.
        if unsafe { libc::fchmod(file.as_raw_fd(), 0o755) } != 0 {
            return Err(format!(
                "fchmod доверенного qd: {}",
                std::io::Error::last_os_error()
            ));
        }
        if is_root() {
            // SAFETY: валидный fd; закрепляем владельца root:root.
            if unsafe { libc::fchown(file.as_raw_fd(), 0, 0) } != 0 {
                return Err(format!(
                    "fchown доверенного qd: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        Ok(())
    })();

    let c_tmp = CString::new(tmp_name.as_str()).unwrap();
    let c_target = CString::new(crate::paths::QD_NAME).unwrap();
    if let Err(err) = write_res {
        // SAFETY: убираем временный файл в нашем trusted_dir_fd.
        unsafe { libc::unlinkat(trusted_dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0) };
        return Err(err);
    }

    // SAFETY: атомарная замена внутри доверенного каталога.
    if unsafe {
        libc::renameat(
            trusted_dir_fd.as_raw_fd(),
            c_tmp.as_ptr(),
            trusted_dir_fd.as_raw_fd(),
            c_target.as_ptr(),
        )
    } != 0
    {
        let err = std::io::Error::last_os_error();
        unsafe { libc::unlinkat(trusted_dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0) };
        return Err(format!("установка доверенного qd: {err}"));
    }
    // SAFETY: синхронизируем запись каталога.
    unsafe { libc::fsync(trusted_dir_fd.as_raw_fd()) };

    Ok(target_path)
}
