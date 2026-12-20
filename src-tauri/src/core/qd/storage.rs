//! Безопасное восстановление прав записи для базы `client.db` ядра qd (T-199 #4, D-206).
//!
//! qd работает с SQLite в режиме WAL (`client.db` + `client.db-wal` + `client.db-shm`).
//! Копировать основной файл и удалять `-wal` нельзя — в WAL лежат зафиксированные транзакции.
//! Если вернуть права на месте нельзя, проверяем копию средствами SQLite.
//! Подменяем только недоступные для записи файлы побайтово идентичными копиями.
//! При прерывании между заменами исходный WAL по-прежнему соответствует базе.

use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rusqlite::Connection;

use crate::error::{AppError, Result};

static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Перенести или убрать устаревший ELF-бинарь qd, занявший путь каталога базы `qd/`
/// (B-055: регрессия v1.13.0 на Linux release). Симлинки, каталоги и не-ELF файлы не трогаем.
pub(super) fn repair_legacy_binary(dir: &Path, binary: &Path) -> Result<()> {
    #[cfg(not(unix))]
    {
        let _ = (dir, binary);
        Ok(())
    }
    #[cfg(unix)]
    {
        use std::io::Read;

        if dir == binary {
            return Ok(());
        }
        let meta = match fs::symlink_metadata(dir) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(AppError::io(format!("Не удалось проверить путь qd: {e}"))),
        };
        if !meta.is_file() {
            return Ok(());
        }
        let mut magic = [0u8; 4];
        let is_elf = fs::File::open(dir)
            .and_then(|mut file| file.read_exact(&mut magic))
            .is_ok()
            && &magic == b"\x7fELF";
        if !is_elf {
            return Ok(());
        }
        match fs::symlink_metadata(binary) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::rename(dir, binary)
                    .map_err(|e| AppError::io(format!("Не удалось перенести бинарь qd: {e}")))?;
            }
            Ok(_) => {
                fs::remove_file(dir).map_err(|e| {
                    AppError::io(format!("Не удалось убрать старый бинарь qd: {e}"))
                })?;
            }
            Err(e) => return Err(AppError::io(format!("Не удалось проверить бинарь qd: {e}"))),
        }
        Ok(())
    }
}

/// Убедиться, что база `client.db` и её файлы WAL/SHM доступны текущему пользователю
/// на запись. Вызывается только после остановки писателей под замком жизненного цикла qd.
pub(super) fn ensure_writable_db(path: &Path) -> Result<()> {
    let wal = sidecar(path, "-wal");
    let shm = sidecar(path, "-shm");
    let journal = sidecar(path, "-journal");
    check_files(&[path, &wal, &shm, &journal])?;
    if exists_no_follow(&journal)? && !is_writable(&journal) {
        return Err(AppError::io(
            "Журнал восстановления qd недоступен для записи",
        ));
    }

    if !exists_no_follow(path)? {
        if exists_no_follow(&wal)? || exists_no_follow(&shm)? {
            return Err(AppError::io("Остался журнал без основной базы qd"));
        }
        return Ok(());
    }

    if all_existing_writable(&[path, &wal, &shm])? {
        return Ok(());
    }

    // Шаг 1: исправить права на месте без смены содержимого и без удаления WAL.
    for file in [path, &wal, &shm] {
        if exists_no_follow(file)? && !is_writable(file) {
            let _ = make_user_writable(file);
        }
    }
    if all_existing_writable(&[path, &wal, &shm])? {
        return Ok(());
    }

    // Шаг 2: владелец чужой (например, root) — перенос через SQLite с сохранением WAL.
    migrate_db_via_sqlite(path)
}

/// Вызывается после остановки писателей. SQLite может изменить файлы при открытии,
/// поэтому проверяем отдельную копию и никогда не публикуем её вместо исходной пары.
fn migrate_db_via_sqlite(path: &Path) -> Result<()> {
    let wal = sidecar(path, "-wal");
    let shm = sidecar(path, "-shm");
    let journal = sidecar(path, "-journal");
    check_files(&[path, &wal, &shm, &journal])?;
    let parent = path
        .parent()
        .ok_or_else(|| AppError::io("Не найден каталог qd"))?;
    let stage = StageDir::create(parent)?;
    let mut replacements = Vec::new();
    for (source, suffix) in [
        (path, ""),
        (&wal, "-wal"),
        (&shm, "-shm"),
        (&journal, "-journal"),
    ] {
        if !exists_no_follow(source)? {
            continue;
        }
        let copy = stage.path.join(format!("copy.db{suffix}"));
        fs::copy(source, &copy)
            .map_err(|e| AppError::io(format!("Не удалось прочитать файл qd: {e}")))?;
        set_private_rw(&copy)?;
        if suffix != "-shm" {
            fs::copy(&copy, stage.path.join(format!("check.db{suffix}")))
                .map_err(|e| AppError::io(e.to_string()))?;
        }
        if !is_writable(source) {
            sync_file(&copy).map_err(|e| AppError::io(e.to_string()))?;
            replacements.push((copy, source));
        }
    }
    let check = Connection::open(stage.path.join("check.db"))
        .map_err(|e| AppError::io(format!("Не удалось открыть копию базы qd: {e}")))?;
    verify_integrity(&check, "базы qd")?;
    drop(check);
    for (copy, source) in replacements {
        fs::rename(copy, source)
            .map_err(|e| AppError::io(format!("Не удалось восстановить доступ к базе qd: {e}")))?;
    }
    Ok(())
}

/// Защищённый самодостаточный SQLite-снимок базы `client.db`, снятый через `VACUUM INTO`
/// с учётом WAL-журнала (без копирования главного файла в отрыве от WAL и без открытого
/// извлечения секретов). Временный каталог `0700` удаляется при выходе из области видимости.
pub(super) struct DbSnapshot {
    _stage: StageDir,
    path: PathBuf,
}

/// Снять консистентный снимок базы `client.db` (вместе с зафиксированными кадрами WAL)
/// перед разрушительной заменой подписки (`resolve_pending("replace")`).
pub(super) fn snapshot_db(db_path: &Path) -> Result<DbSnapshot> {
    let wal = sidecar(db_path, "-wal");
    let shm = sidecar(db_path, "-shm");
    let journal = sidecar(db_path, "-journal");
    check_files(&[db_path, &wal, &shm, &journal])?;
    if !exists_no_follow(db_path)? {
        return Err(AppError::io(
            "Не найдена база qd для резервной копии перед заменой подписки",
        ));
    }
    let parent = db_path
        .parent()
        .ok_or_else(|| AppError::io("Не найден каталог базы qd"))?;
    let stage = StageDir::create(parent)?;
    let snapshot_path = stage.path.join("snapshot.db");

    let conn = Connection::open(db_path)
        .map_err(|e| AppError::io(format!("Не удалось открыть базу qd для снимка: {e}")))?;
    let _ = conn.busy_timeout(Duration::from_secs(5));
    verify_integrity(&conn, "исходной базы qd")?;
    let target_str = snapshot_path
        .to_str()
        .ok_or_else(|| AppError::io("Некорректный путь временного снимка базы qd"))?;
    conn.execute("VACUUM INTO ?1", [target_str]).map_err(|e| {
        AppError::io(format!(
            "Не удалось создать консистентный снимок базы qd: {e}"
        ))
    })?;
    drop(conn);

    set_private_rw(&snapshot_path)?;
    sync_file(&snapshot_path)
        .map_err(|e| AppError::io(format!("Не удалось синхронизировать снимок базы qd: {e}")))?;
    let check = Connection::open(&snapshot_path)
        .map_err(|e| AppError::io(format!("Не удалось проверить снимок базы qd: {e}")))?;
    verify_integrity(&check, "снимка базы qd")?;
    drop(check);

    Ok(DbSnapshot {
        _stage: stage,
        path: snapshot_path,
    })
}

/// Восстановить `client.db` из снимка `DbSnapshot` после остановки писателей qd.
/// Удаляет устаревшие sidecar-файлы `-wal`/`-shm`/`-journal` от прерванного сброса и
/// проверяет целостность восстановленной базы через `PRAGMA quick_check`.
pub(super) fn restore_db(snapshot: &DbSnapshot, db_path: &Path) -> Result<()> {
    let wal = sidecar(db_path, "-wal");
    let shm = sidecar(db_path, "-shm");
    let journal = sidecar(db_path, "-journal");
    check_files(&[db_path, &wal, &shm, &journal])?;
    let parent = db_path
        .parent()
        .ok_or_else(|| AppError::io("Не найден каталог базы qd"))?;
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let staged = parent.join(format!(".client.db.restore.{}.{seq}", std::process::id()));
    fs::copy(&snapshot.path, &staged).map_err(|e| {
        AppError::io(format!(
            "Не удалось подготовить восстановление базы qd: {e}"
        ))
    })?;
    set_private_rw(&staged)?;
    if let Err(e) = sync_file(&staged) {
        let _ = fs::remove_file(&staged);
        return Err(AppError::io(format!(
            "Не удалось синхронизировать восстановление базы qd: {e}"
        )));
    }

    for side in [&wal, &shm, &journal] {
        if exists_no_follow(side)? {
            if let Err(e) = fs::remove_file(side) {
                let _ = fs::remove_file(&staged);
                return Err(AppError::io(format!(
                    "Не удалось очистить журнал {} перед восстановлением базы qd: {e}",
                    side.display()
                )));
            }
        }
    }

    let renamed = match fs::rename(&staged, db_path) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(_) => {
            if exists_no_follow(db_path)? {
                let _ = fs::remove_file(db_path);
            }
            fs::rename(&staged, db_path)
        }
        #[cfg(not(windows))]
        Err(e) => Err(e),
    };
    if let Err(e) = renamed {
        let _ = fs::remove_file(&staged);
        return Err(AppError::io(format!(
            "Не удалось восстановить файл базы qd: {e}"
        )));
    }

    let check = Connection::open(db_path).map_err(|e| {
        AppError::io(format!(
            "Не удалось открыть восстановленную базу qd для проверки: {e}"
        ))
    })?;
    verify_integrity(&check, "восстановленной базы qd")?;
    Ok(())
}

fn verify_integrity(conn: &Connection, label: &str) -> Result<()> {
    let check: String = conn
        .query_row("PRAGMA quick_check", [], |row| row.get(0))
        .map_err(|e| AppError::io(format!("Проверка целостности {label} не удалась: {e}")))?;
    if check != "ok" {
        return Err(AppError::io(format!(
            "Проверка целостности {label} вернула ошибку: {check}"
        )));
    }
    Ok(())
}

fn sidecar(base: &Path, suffix: &str) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn exists_no_follow(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(AppError::io(format!(
            "Не удалось проверить {}: {e}",
            path.display()
        ))),
    }
}

fn check_files(paths: &[&Path]) -> Result<()> {
    for path in paths {
        match fs::symlink_metadata(path) {
            Ok(meta) if !meta.is_file() => {
                return Err(AppError::invalid(format!(
                    "Ожидался обычный файл базы qd: {}",
                    path.display()
                )));
            }
            #[cfg(unix)]
            Ok(meta) if std::os::unix::fs::MetadataExt::nlink(&meta) != 1 => {
                return Err(AppError::invalid(
                    "Обнаружена жёсткая ссылка на файл базы qd",
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(AppError::io(format!(
                    "Не удалось проверить {}: {e}",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

fn is_writable(path: &Path) -> bool {
    OpenOptions::new().write(true).open(path).is_ok()
}

/// Windows `FlushFileBuffers` (внутри `File::sync_all`) требует `GENERIC_WRITE`:
/// открытый только на чтение `File::open` возвращает `Access is denied (os error 5)`.
fn sync_file(path: &Path) -> io::Result<()> {
    OpenOptions::new().write(true).open(path)?.sync_all()
}

fn all_existing_writable(paths: &[&Path]) -> Result<bool> {
    for path in paths {
        if exists_no_follow(path)? && !is_writable(path) {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(unix)]
fn make_user_writable(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path)?.permissions().mode();
    fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o200))
}

#[cfg(not(unix))]
fn make_user_writable(path: &Path) -> io::Result<()> {
    let mut perms = fs::metadata(path)?.permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    fs::set_permissions(path, perms)
}

#[cfg(unix)]
fn set_private_rw(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| AppError::io(format!("Не удалось задать права {}: {e}", path.display())))
}

#[cfg(not(unix))]
fn set_private_rw(path: &Path) -> Result<()> {
    make_user_writable(path)
        .map_err(|e| AppError::io(format!("Не удалось задать права {}: {e}", path.display())))
}

struct StageDir {
    path: PathBuf,
}

impl StageDir {
    fn create(parent: &Path) -> Result<Self> {
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(".client.db.reclaim.{}.{seq}", std::process::id()));
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            let mut private = builder;
            std::os::unix::fs::DirBuilderExt::mode(&mut private, 0o700);
            private
        };
        builder
            .create(&path)
            .map_err(|e| AppError::io(e.to_string()))?;
        Ok(Self { path })
    }
}

impl Drop for StageDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Извлекает действующие доменные имена входных узлов и подписки из базы `client.db`
/// (без секретов, ключей и параметров запросов) для предварительного разрешения через
/// служебный DNS (T-216).
pub(super) fn read_entry_domains(db_path: &Path) -> Vec<String> {
    use rusqlite::OpenFlags;
    use std::collections::BTreeSet;

    let mut domains = BTreeSet::new();
    let Ok(conn) = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return Vec::new();
    };
    let _ = conn.busy_timeout(Duration::from_millis(500));

    if let Ok(mut stmt) = conn.prepare("SELECT DISTINCT address FROM nodes WHERE address != ''") {
        if let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) {
            for addr in rows.flatten() {
                push_if_domain(&mut domains, &addr);
            }
        }
    }
    if let Ok(mut stmt) = conn.prepare("SELECT uri FROM subscription WHERE uri != ''") {
        if let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) {
            for uri in rows.flatten() {
                for host in extract_domains_from_uri(&uri) {
                    push_if_domain(&mut domains, &host);
                }
            }
        }
    }
    if let Ok(mut stmt) = conn.prepare("SELECT link FROM relays WHERE enabled = 1 AND link != ''") {
        if let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) {
            for link in rows.flatten() {
                for host in extract_domains_from_uri(&link) {
                    push_if_domain(&mut domains, &host);
                }
            }
        }
    }
    domains.into_iter().collect()
}

pub(super) fn extract_domains_from_uri(uri: &str) -> Vec<String> {
    let mut out = Vec::new();
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return out;
    }
    if let Ok(parsed) = reqwest::Url::parse(trimmed) {
        if let Some(host) = parsed.host_str() {
            out.push(host.to_string());
        }
        for (k, v) in parsed.query_pairs() {
            if k == "alt" {
                for item in v.split(',') {
                    if let Some(host) = host_from_hostport(item) {
                        out.push(host);
                    }
                }
            }
        }
    } else if let Some(host) = host_from_hostport(trimmed) {
        out.push(host);
    }
    out
}

fn host_from_hostport(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (inside, _) = rest.split_once(']')?;
        return Some(inside.to_string());
    }
    match s.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && port.chars().all(|c| c.is_ascii_digit()) => {
            Some(host.to_string())
        }
        _ => Some(s.to_string()),
    }
}

fn push_if_domain(set: &mut std::collections::BTreeSet<String>, raw: &str) {
    let clean = raw
        .trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if clean.is_empty()
        || clean == "localhost"
        || clean.parse::<std::net::IpAddr>().is_ok()
        || !clean.contains('.')
    {
        return;
    }
    if clean
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        set.insert(clean);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "umiray-qd-storage-{name}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Создаёт WAL-базу с зафиксированной, но НЕ сброшенной в основной файл строкой
    /// (точным аналогом внезапного завершения второго процесса из T-199 #4).
    fn create_uncheckpointed_wal_db(db_path: &Path) {
        let conn = Connection::open(db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT NOT NULL);",
        )
        .unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        // Теперь пишем строку и НЕ закрываем соединение штатно: кадр остаётся только в -wal.
        conn.execute(
            "INSERT INTO items (id, val) VALUES (1, 'committed-in-wal')",
            [],
        )
        .unwrap();
        let wal = sidecar(db_path, "-wal");
        assert!(
            fs::metadata(&wal).unwrap().len() > 0,
            "транзакция должна лежать в WAL"
        );
        // Имитация аварийного завершения процесса без чекпойнта: утекаем хендл в тесте нельзя,
        // поэтому копируем сырые файлы до закрытия, затем закрываем и восстанавливаем пару.
        let main_bytes = fs::read(db_path).unwrap();
        let wal_bytes = fs::read(&wal).unwrap();
        drop(conn);
        fs::write(db_path, main_bytes).unwrap();
        fs::write(&wal, wal_bytes).unwrap();
    }

    #[cfg(unix)]
    fn set_readonly(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o444)).unwrap();
    }

    #[cfg(not(unix))]
    fn set_readonly(path: &Path) {
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms).unwrap();
    }

    #[test]
    fn in_place_repair_preserves_uncheckpointed_wal_transaction() {
        let dir = temp_dir("in-place");
        let db_path = dir.join("client.db");
        create_uncheckpointed_wal_db(&db_path);
        set_readonly(&db_path);

        ensure_writable_db(&db_path).unwrap();

        let conn = Connection::open(&db_path).unwrap();
        let val: String = conn
            .query_row("SELECT val FROM items WHERE id = 1", [], |row| row.get(0))
            .unwrap();
        assert_eq!(val, "committed-in-wal");
        conn.execute("INSERT INTO items (id, val) VALUES (2, 'after-repair')", [])
            .unwrap();
        drop(conn);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn sqlite_migration_preserves_uncheckpointed_wal_transaction_when_readonly() {
        let dir = temp_dir("migrate");
        let db_path = dir.join("client.db");
        let wal = sidecar(&db_path, "-wal");
        create_uncheckpointed_wal_db(&db_path);
        set_readonly(&db_path);
        set_readonly(&wal);

        let original = (fs::read(&db_path).unwrap(), fs::read(&wal).unwrap());
        migrate_db_via_sqlite(&db_path).unwrap();

        assert!(is_writable(&db_path));
        assert!(is_writable(&wal));
        assert_eq!(
            original,
            (fs::read(&db_path).unwrap(), fs::read(&wal).unwrap())
        );
        let conn = Connection::open(&db_path).unwrap();
        let val: String = conn
            .query_row("SELECT val FROM items WHERE id = 1", [], |row| row.get(0))
            .unwrap();
        assert_eq!(val, "committed-in-wal");
        conn.execute("INSERT INTO items (id, val) VALUES (2, 'writable-now')", [])
            .unwrap();
        drop(conn);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_migration_leaves_original_db_and_wal_untouched() {
        let dir = temp_dir("failure-keeps-wal");
        let db_path = dir.join("client.db");
        let wal = sidecar(&db_path, "-wal");
        let corrupt_main = b"not a valid sqlite database";
        let original_wal = b"precious-wal-bytes";
        fs::write(&db_path, corrupt_main).unwrap();
        fs::write(&wal, original_wal).unwrap();

        assert!(migrate_db_via_sqlite(&db_path).is_err());

        assert_eq!(fs::read(&db_path).unwrap(), corrupt_main);
        assert_eq!(fs::read(&wal).unwrap(), original_wal);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_wal_aborts_migration_without_losing_files() {
        use std::os::unix::fs::PermissionsExt;
        // Тест корректен под обычным пользователем (не root).
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = temp_dir("unreadable-wal");
        let db_path = dir.join("client.db");
        let wal = sidecar(&db_path, "-wal");
        create_uncheckpointed_wal_db(&db_path);
        let orig_main = fs::read(&db_path).unwrap();
        let orig_wal = fs::read(&wal).unwrap();
        fs::set_permissions(&wal, fs::Permissions::from_mode(0o000)).unwrap();

        assert!(migrate_db_via_sqlite(&db_path).is_err());

        fs::set_permissions(&wal, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(fs::read(&db_path).unwrap(), orig_main);
        assert_eq!(fs::read(&wal).unwrap(), orig_wal);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_hardlinks_and_orphan_wal() {
        let dir = temp_dir("orphan");
        let path = dir.join("client.db");
        let wal = sidecar(&path, "-wal");
        fs::write(&wal, b"journal").unwrap();
        assert!(ensure_writable_db(&path).is_err());
        fs::hard_link(&wal, &path).unwrap();
        assert!(ensure_writable_db(&path).is_err());
        assert_eq!(fs::read(&wal).unwrap(), b"journal");
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlink_db_is_rejected_without_touching_target() {
        let dir = temp_dir("symlink");
        let target = dir.join("outside.db");
        fs::write(&target, b"untouched").unwrap();
        let link = dir.join("client.db");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(ensure_writable_db(&link).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"untouched");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn legacy_colliding_qd_elf_is_migrated_or_cleaned_without_touching_symlinks_or_other_files() {
        let root = temp_dir("legacy-repair");
        let dir = root.join("qd");
        let binary = root.join("qd-client");

        // 1. Обычный ELF на месте папки `qd/` без нового бинаря → переносится в `qd-client`.
        fs::write(&dir, b"\x7fELF-old-v1130").unwrap();
        repair_legacy_binary(&dir, &binary).unwrap();
        assert!(!dir.exists());
        assert_eq!(fs::read(&binary).unwrap(), b"\x7fELF-old-v1130");
        fs::create_dir_all(&dir).unwrap();
        assert!(dir.is_dir());

        // 2. Если `qd-client` уже есть, а на месте `qd/` снова лежит ELF → старый файл убирается.
        fs::remove_dir_all(&dir).unwrap();
        fs::write(&binary, b"\x7fELF-current").unwrap();
        fs::write(&dir, b"\x7fELF-stale").unwrap();
        repair_legacy_binary(&dir, &binary).unwrap();
        assert!(!dir.exists());
        assert_eq!(fs::read(&binary).unwrap(), b"\x7fELF-current");

        // 3. Симлинк на внешний ELF-файл не трогается.
        let outside = root.join("outside-elf");
        fs::write(&outside, b"\x7fELF-outside").unwrap();
        std::os::unix::fs::symlink(&outside, &dir).unwrap();
        repair_legacy_binary(&dir, &binary).unwrap();
        assert!(fs::symlink_metadata(&dir).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&outside).unwrap(), b"\x7fELF-outside");
        fs::remove_file(&dir).unwrap();

        // 4. Не-ELF файл не удаляется.
        fs::write(&dir, b"plain text").unwrap();
        repair_legacy_binary(&dir, &binary).unwrap();
        assert_eq!(fs::read(&dir).unwrap(), b"plain text");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn snapshot_and_restore_preserves_uncheckpointed_wal_rows_after_wipe() {
        let dir = temp_dir("snapshot-wal-restore");
        let db_path = dir.join("client.db");
        create_uncheckpointed_wal_db(&db_path);

        // Снимаем WAL-консистентный снимок до разрушительного сброса.
        let snap = snapshot_db(&db_path).expect("snapshot must succeed on WAL database");
        // Имитируем reset(true): очищаем таблицу и пишем новые кадры в WAL.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "DELETE FROM items; INSERT INTO items (id, val) VALUES (2, 'wiped');",
            )
            .unwrap();
        }
        // Восстанавливаем исходное состояние из снимка и проверяем, что данные из WAL вернулись.
        restore_db(&snap, &db_path).expect("restore must succeed");
        let conn = Connection::open(&db_path).unwrap();
        let rows: Vec<(i64, String)> = conn
            .prepare("SELECT id, val FROM items ORDER BY id")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(std::result::Result::unwrap)
            .collect();
        assert_eq!(rows, vec![(1, "committed-in-wal".to_string())]);
        drop(conn);
        drop(snap);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_db_refuses_missing_or_corrupt_database() {
        let dir = temp_dir("snapshot-missing");
        let missing = dir.join("client.db");
        assert!(snapshot_db(&missing).is_err());

        fs::write(&missing, b"not a sqlite file").unwrap();
        assert!(snapshot_db(&missing).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reads_unique_entry_domains_from_nodes_subscription_and_relays() {
        let dir = temp_dir("entry-domains");
        let db_path = dir.join("client.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE subscription (id INTEGER PRIMARY KEY, uri TEXT NOT NULL);
             INSERT INTO subscription(id, uri) VALUES (1, 'qd://a.inb.example:443?k=secret&alt=b.inb.example:443,203.0.113.1:443#label');
             CREATE TABLE nodes (id INTEGER PRIMARY KEY, address TEXT NOT NULL);
             INSERT INTO nodes(id, address) VALUES (1, 'a.inb.example'), (2, 'c.inb.example'), (3, '198.51.100.5');
             CREATE TABLE relays (id INTEGER PRIMARY KEY, link TEXT NOT NULL, enabled INTEGER NOT NULL);
             INSERT INTO relays(id, link, enabled) VALUES (1, 'qd://relay.inb.example:8443?k=x', 1), (2, 'qd://disabled.example:443?k=x', 0);",
        )
        .unwrap();
        drop(conn);

        let found = read_entry_domains(&db_path);
        assert_eq!(
            found,
            vec![
                "a.inb.example",
                "b.inb.example",
                "c.inb.example",
                "relay.inb.example",
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
