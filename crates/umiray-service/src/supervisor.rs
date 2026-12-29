//! `CoreSupervisor` — управление жизненным циклом сетевого ядра, SHA-256 проверкой и временным конфигом (T-009, D-015, D-016).
//!
//! Гарантии:
//! - проверяет SHA-256 хэш запускаемого бинарника ядра до старта (D-015);
//! - записывает скомпилированный конфиг только во временный приватный файл `0600` (не в домашний каталог)
//!   и автоматически удаляет его при остановке/переключении/падении (`RuntimeConfigGuard`);
//! - считает backoff при перезапусках.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use thiserror::Error;
use umiray_core::compiler::CompiledConfig;
use umiray_core::diagnostics::PingRateLimiter;
use umiray_core::domain::EngineKind;
use umiray_core::verify::{sha256_hex, verify_sha256_hex};

#[derive(Debug, Error)]
pub enum SupervisorError {
    #[error("контрольная сумма SHA-256 бинарника «{path}» не совпала с ожидаемой")]
    BinaryHashMismatch { path: String },
    #[error("проверка конфигурации бинарником {engine:?} завершилась ошибкой: {stderr}")]
    CoreValidationFailed { engine: EngineKind, stderr: String },
    #[cfg(target_os = "linux")]
    #[error("Порт прокси открыт, но TUN ядра {engine:?} не подтверждён. Проверьте права на /dev/net/tun, CAP_NET_ADMIN и доступ к /proc.")]
    TunNotReady { engine: EngineKind },
    #[error("ядро {engine:?} не подняло локальный порт {port} за {timeout_ms} мс: {detail}")]
    CoreStartupTimeout {
        engine: EngineKind,
        port: u16,
        timeout_ms: u64,
        detail: String,
    },
    #[error("ошибка файловой системы супервизора: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum CoreSessionState {
    Stopped,
    Running {
        engine: EngineKind,
        config_sha256: String,
        restart_count: u32,
    },
    Failed {
        reason: String,
        next_backoff_ms: u64,
    },
}

/// Удаляет конфиги только заведомо завершившихся процессов. Вызывать под instance lock.
pub fn cleanup_stale_runtime_configs(dir: &Path) -> std::io::Result<usize> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err),
    };
    let mut removed = 0;
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_file() { continue; }
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(runtime_config_pid) else { continue; };
        if !process_definitely_dead(pid) { continue; }
        match fs::remove_file(entry.path()) {
            Ok(()) => removed += 1,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {},
            Err(err) => return Err(err),
        }
    }
    Ok(removed)
}

fn runtime_config_pid(name: &str) -> Option<u32> {
    let (stem, ext) = name.rsplit_once('.')?;
    if !matches!(ext, "json" | "yaml") { return None; }
    let mut parts = stem.strip_prefix("runtime-")?.split('-');
    if !matches!(parts.next()?, "mihomo" | "miray" | "singbox" | "qd") { return None; }
    let decimal = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let raw_pid = parts.next()?;
    if !decimal(raw_pid) { return None; }
    let pid = raw_pid.parse::<u32>().ok()?;
    if pid == 0 { return None; }
    if let Some(seq) = parts.next() {
        if !decimal(seq) || seq.parse::<u64>().is_err() { return None; }
    }
    if parts.next().is_some() { return None; }
    Some(pid)
}

#[cfg(unix)]
fn process_definitely_dead(pid: u32) -> bool {
    // kill(pid, 0) проверяет существование без отправки сигнала. EPERM и прочие
    // ошибки не доказывают завершение процесса; ESRCH имеет значение 3 на Unix.
    let Ok(pid) = i32::try_from(pid) else { return false; };
    unsafe extern "C" { fn kill(pid: i32, signal: i32) -> i32; }
    unsafe { kill(pid, 0) == -1 && std::io::Error::last_os_error().raw_os_error() == Some(3) }
}

#[cfg(windows)]
fn process_definitely_dead(pid: u32) -> bool {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn GetExitCodeProcess(handle: *mut c_void, code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }
    unsafe {
        let handle = OpenProcess(0x1000, 0, pid); // PROCESS_QUERY_LIMITED_INFORMATION
        if handle.is_null() {
            return GetLastError() == 87; // ERROR_INVALID_PARAMETER: PID отсутствует
        }
        let mut code = 259; // STILL_ACTIVE
        let known_dead = GetExitCodeProcess(handle, &mut code) != 0 && code != 259;
        CloseHandle(handle);
        known_dead
    }
}

#[cfg(not(any(unix, windows)))]
fn process_definitely_dead(_pid: u32) -> bool {
    // Без надёжного результата проверки оставляем файл для следующего запуска.
    false
}

/// RAII-обёртка временного файла конфигурации ядра с правами `0600` и автоудалением при `Drop`.
#[derive(Debug)]
pub struct RuntimeConfigGuard {
    path: PathBuf,
    sha256: String,
}

impl RuntimeConfigGuard {
    pub fn write_private(
        runtime_dir: &Path,
        engine: EngineKind,
        compiled: &CompiledConfig,
    ) -> Result<Self, SupervisorError> {
        fs::create_dir_all(runtime_dir)?;
        let ext = if compiled.format == "yaml" { "yaml" } else { "json" };
        // Валидация и работающий процесс могут держать разные поколения конфига.
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let filename = format!("runtime-{engine:?}-{}-{seq}.{ext}", std::process::id()).to_ascii_lowercase();
        let path = runtime_dir.join(filename);
        let bytes = compiled.rendered.as_bytes();
        let sha256 = sha256_hex(bytes);

        if path.exists() {
            let _ = fs::remove_file(&path);
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }

        Ok(Self { path, sha256 })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

impl Drop for RuntimeConfigGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Супервизор сетевого ядра в `umiray-service`.
#[derive(Debug)]
pub struct CoreSupervisor {
    runtime_dir: PathBuf,
    /// Дополнительные разрешённые каталоги (`SAFE_PATHS` для Mihomo/Miray),
    /// например каталог скомпилированных бинарных rule-set `.mrs`.
    safe_paths: Vec<PathBuf>,
    state: CoreSessionState,
    active_config: Option<RuntimeConfigGuard>,
    restart_attempts: u32,
}

// Mihomo может открыть mixed_port даже после отказа в создании TUN.
// Проверяем привязку интерфейса к дескриптору именно запущенного ядра.
#[cfg(target_os = "linux")]
fn has_tun_interface(pid: u32) -> bool {
    let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fdinfo")) else {
        return false;
    };
    entries.flatten().any(|entry| {
        fs::read_to_string(entry.path()).is_ok_and(|info| {
            info.lines().any(|line| {
                line.strip_prefix("iff:")
                    .is_some_and(|name| !name.trim().is_empty())
            })
        })
    })
}

impl CoreSupervisor {
    pub fn new(runtime_dir: impl Into<PathBuf>) -> Self {
        Self {
            runtime_dir: runtime_dir.into(),
            safe_paths: Vec::new(),
            state: CoreSessionState::Stopped,
            active_config: None,
            restart_attempts: 0,
        }
    }

    pub fn with_safe_paths(mut self, paths: Vec<PathBuf>) -> Self {
        self.safe_paths = paths;
        self
    }

    pub fn add_safe_path(&mut self, path: impl Into<PathBuf>) {
        let p = path.into();
        if !self.safe_paths.contains(&p) {
            self.safe_paths.push(p);
        }
    }

    fn apply_mihomo_safe_paths(&self, cmd: &mut Command) {
        if self.safe_paths.is_empty() {
            return;
        }
        let mut all = Vec::with_capacity(self.safe_paths.len() + 1);
        all.push(self.runtime_dir.clone());
        for p in &self.safe_paths {
            if !all.contains(p) {
                all.push(p.clone());
            }
        }
        if let Ok(joined) = std::env::join_paths(all) {
            cmd.env("SAFE_PATHS", joined);
        }
    }

    pub fn state(&self) -> &CoreSessionState {
        &self.state
    }

    pub fn active_config_path(&self) -> Option<&Path> {
        self.active_config.as_ref().map(RuntimeConfigGuard::path)
    }

    /// Проверяет SHA-256 бинарного файла ядра перед запуском (D-015).
    pub fn verify_binary_hash(binary_path: &Path, expected_sha256: &str) -> Result<(), SupervisorError> {
        let bytes = fs::read(binary_path)?;
        if !verify_sha256_hex(&bytes, expected_sha256) {
            return Err(SupervisorError::BinaryHashMismatch {
                path: binary_path.display().to_string(),
            });
        }
        Ok(())
    }

    /// Подготавливает и активирует временную конфигурацию ядра без сохранения открытых файлов в `$HOME`.
    pub fn stage_and_activate(&mut self, compiled: &CompiledConfig) -> Result<String, SupervisorError> {
        let guard = RuntimeConfigGuard::write_private(
            &self.runtime_dir,
            compiled.plan.engine,
            compiled,
        )?;
        let hash = guard.sha256().to_string();
        self.active_config = Some(guard);
        self.restart_attempts = 0;
        self.state = CoreSessionState::Running {
            engine: compiled.plan.engine,
            config_sha256: hash.clone(),
            restart_count: 0,
        };
        Ok(hash)
    }

    pub fn record_crash(&mut self, reason: impl Into<String>) -> u64 {
        let backoff = PingRateLimiter::backoff_ms(self.restart_attempts);
        self.restart_attempts = self.restart_attempts.saturating_add(1);
        self.active_config = None;
        self.state = CoreSessionState::Failed {
            reason: reason.into(),
            next_backoff_ms: backoff,
        };
        backoff
    }

    pub fn stop(&mut self) {
        self.active_config = None;
        self.restart_attempts = 0;
        self.state = CoreSessionState::Stopped;
    }

    /// В dev-сборке (`cfg!(debug_assertions)`) запускает ядро под именем `*-dev` (симлинк в `runtime_dir/bin/`),
    /// чтобы процессы dev-клиента не пересекались с боевым Umiray на той же машине.
    fn prepare_launch_binary(
        runtime_dir: &Path,
        engine: EngineKind,
        binary_path: &Path,
    ) -> Result<PathBuf, SupervisorError> {
        #[cfg(all(unix, debug_assertions))]
        {
            let bin_dir = runtime_dir.join("bin");
            fs::create_dir_all(&bin_dir)?;
            let link_path = bin_dir.join(umiray_core::paths::core_binary_name(engine));
            let target = fs::canonicalize(binary_path).unwrap_or_else(|_| binary_path.to_path_buf());
            let needs_link = match fs::read_link(&link_path) {
                Ok(existing) => existing != target,
                Err(_) => true,
            };
            if needs_link {
                if link_path.exists() || link_path.symlink_metadata().is_ok() {
                    let _ = fs::remove_file(&link_path);
                }
                std::os::unix::fs::symlink(&target, &link_path)?;
            }
            Ok(link_path)
        }
        #[cfg(not(all(unix, debug_assertions)))]
        {
            let _ = (runtime_dir, engine);
            Ok(binary_path.to_path_buf())
        }
    }

    /// Проверяет скомпилированную конфигурацию реальным бинарником `mihomo -t` или `sing-box check`
    /// после обязательной сверки SHA-256 бинарника (D-015, S-003).
    pub fn validate_config_with_binary(
        &self,
        binary_path: &Path,
        expected_sha256: &str,
        compiled: &CompiledConfig,
    ) -> Result<String, SupervisorError> {
        Self::verify_binary_hash(binary_path, expected_sha256)?;
        let cfg_guard = RuntimeConfigGuard::write_private(
            &self.runtime_dir,
            compiled.plan.engine,
            compiled,
        )?;
        let output = match compiled.plan.engine {
            EngineKind::Mihomo | EngineKind::Miray => {
                let launch_binary = Self::prepare_launch_binary(
            &self.runtime_dir,
            compiled.plan.engine,
            binary_path,
        )?;
        let mut cmd = Command::new(&launch_binary);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
                cmd.arg("-t")
                    .arg("-d")
                    .arg(&self.runtime_dir)
                    .arg("-f")
                    .arg(cfg_guard.path());
                self.apply_mihomo_safe_paths(&mut cmd);
                cmd.output()?
            }
            EngineKind::SingBox => Command::new(binary_path)
                .arg("check")
                .arg("-c")
                .arg(cfg_guard.path())
                .output()?,
            EngineKind::Xray => {
                return Err(SupervisorError::CoreValidationFailed {
                    engine: EngineKind::Xray,
                    stderr: "Xray доступен только на Android".to_string(),
                });
            }
            EngineKind::Qd => {
                return Err(SupervisorError::CoreValidationFailed {
                    engine: EngineKind::Qd,
                    stderr: "QD проверяется собственным адаптером".to_string(),
                });
            }
        };

        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        if !output.status.success() {
            return Err(SupervisorError::CoreValidationFailed {
                engine: compiled.plan.engine,
                stderr: format!("{stdout}\n{stderr}").trim().to_string(),
            });
        }
        Ok(format!("{stdout}{stderr}").trim().to_string())
    }

    /// Запускает реальный процесс ядра (`mihomo` / `sing-box`) в loopback-режиме после сверки SHA-256,
    /// ждёт открытия `mixed_port` и автоматически останавливает процесс + удаляет `0600`-конфиг при `Drop`.
    pub fn spawn_core_process(
        &mut self,
        binary_path: &Path,
        expected_sha256: &str,
        compiled: &CompiledConfig,
        mixed_port: u16,
        startup_timeout: Duration,
    ) -> Result<RunningCoreProcess, SupervisorError> {
        // Иначе чужой слушатель может подтвердить готовность ещё не запущенного ядра.
        if TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], mixed_port)),
            Duration::from_millis(100),
        ).is_ok() {
            return Err(std::io::Error::new(std::io::ErrorKind::AddrInUse, "mixed_port уже занят").into());
        }
        Self::verify_binary_hash(binary_path, expected_sha256)?;
        let cfg_guard = RuntimeConfigGuard::write_private(
            &self.runtime_dir,
            compiled.plan.engine,
            compiled,
        )?;

        let launch_binary = Self::prepare_launch_binary(
            &self.runtime_dir,
            compiled.plan.engine,
            binary_path,
        )?;
        let mut cmd = Command::new(&launch_binary);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        match compiled.plan.engine {
            EngineKind::Mihomo | EngineKind::Miray => {
                cmd.arg("-d")
                    .arg(&self.runtime_dir)
                    .arg("-f")
                    .arg(cfg_guard.path());
                self.apply_mihomo_safe_paths(&mut cmd);
            }
            EngineKind::SingBox => {
                cmd.arg("run").arg("-c").arg(cfg_guard.path());
            }
            EngineKind::Xray => {
                return Err(SupervisorError::CoreValidationFailed {
                    engine: EngineKind::Xray,
                    stderr: "Xray доступен только на Android".to_string(),
                });
            }
            EngineKind::Qd => {
                return Err(SupervisorError::CoreValidationFailed {
                    engine: EngineKind::Qd,
                    stderr: "QD запускается автономным адаптером".to_string(),
                });
            }
        }
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let log_buffer: Arc<Mutex<VecDeque<String>>> = Arc::new(Mutex::new(VecDeque::new()));
        if let Some(stderr) = child.stderr.take() {
            spawn_pipe_drainer(stderr, Arc::clone(&log_buffer));
        }
        if let Some(stdout) = child.stdout.take() {
            spawn_pipe_drainer(stdout, Arc::clone(&log_buffer));
        }

        let deadline = Instant::now() + startup_timeout;
        let addr = format!("127.0.0.1:{mixed_port}");
        #[cfg(target_os = "linux")]
        let mut waiting_for_tun = false;
        let mut ready = false;
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait()? {
                thread::sleep(Duration::from_millis(30));
                let err_buf = log_buffer
                    .lock()
                    .map(|q| q.iter().cloned().collect::<Vec<_>>().join("\n"))
                    .unwrap_or_default();
                return Err(SupervisorError::CoreStartupTimeout {
                    engine: compiled.plan.engine,
                    port: mixed_port,
                    timeout_ms: startup_timeout.as_millis() as u64,
                    detail: format!("процесс завершился досрочно ({status}): {err_buf}"),
                });
            }
            if TcpStream::connect_timeout(
                &addr.parse().expect("valid loopback addr"),
                Duration::from_millis(100),
            )
            .is_ok()
            {
                #[cfg(target_os = "linux")]
                if compiled.enable_tun && !has_tun_interface(child.id()) {
                    waiting_for_tun = true;
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }

        if !ready {
            let _ = child.kill();
            let _ = child.wait();
            #[cfg(target_os = "linux")]
            if waiting_for_tun {
                return Err(SupervisorError::TunNotReady {
                    engine: compiled.plan.engine,
                });
            }
            return Err(SupervisorError::CoreStartupTimeout {
                engine: compiled.plan.engine,
                port: mixed_port,
                timeout_ms: startup_timeout.as_millis() as u64,
                detail: "порт mixed_port не открылся в отведённое время".to_string(),
            });
        }

        let config_sha256 = cfg_guard.sha256().to_string();
        self.state = CoreSessionState::Running {
            engine: compiled.plan.engine,
            config_sha256: config_sha256.clone(),
            restart_count: 0,
        };

        // Ядро прочитало конфигурацию. При блокировке файла в Windows Drop повторит удаление.
        let _ = fs::remove_file(cfg_guard.path());
        Ok(RunningCoreProcess {
            engine: compiled.plan.engine,
            mixed_port,
            config_sha256,
            child,
            log_buffer,
            _config_guard: cfg_guard,
        })
    }
}

const MAX_CAPTURED_LOG_LINES: usize = 256;

fn spawn_pipe_drainer<R: std::io::Read + Send + 'static>(
    pipe: R,
    buf: Arc<Mutex<VecDeque<String>>>,
) {
    thread::spawn(move || {
        let reader = BufReader::new(pipe);
        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(mut guard) = buf.lock() {
                if guard.len() >= MAX_CAPTURED_LOG_LINES {
                    guard.pop_front();
                }
                guard.push_back(trimmed.to_string());
            }
        }
    });
}

/// Живой дочерний процесс сетевого ядра с автоматической остановкой, дренированием логов и очисткой временного конфига.
pub struct RunningCoreProcess {
    engine: EngineKind,
    mixed_port: u16,
    config_sha256: String,
    child: Child,
    log_buffer: Arc<Mutex<VecDeque<String>>>,
    _config_guard: RuntimeConfigGuard,
}

impl RunningCoreProcess {
    pub fn engine(&self) -> EngineKind {
        self.engine
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn mixed_port(&self) -> u16 {
        self.mixed_port
    }

    pub fn config_sha256(&self) -> &str {
        &self.config_sha256
    }

    pub fn config_path(&self) -> &Path {
        self._config_guard.path()
    }

    /// Забирает накопленные строки stdout/stderr живого процесса ядра (для `EventJournal`, S-008).
    pub fn drain_logs(&self) -> Vec<String> {
        let Ok(mut guard) = self.log_buffer.lock() else {
            return Vec::new();
        };
        guard.drain(..).collect()
    }

    pub fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for RunningCoreProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use umiray_core::compiler::{compile_profile, CompileOptions};
    use umiray_core::domain::ProfileDocument;

    #[test]
    fn supervisor_verifies_binary_sha256_and_cleans_up_private_runtime_config() {
        let dir = std::env::temp_dir().join(format!("umiray-sup-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        // 1. Проверка SHA-256 бинарника
        let fake_bin = dir.join("mihomo-bin");
        fs::write(&fake_bin, b"fake-core-binary-v1").expect("write fake bin");
        let good_hash = sha256_hex(b"fake-core-binary-v1");
        assert!(CoreSupervisor::verify_binary_hash(&fake_bin, &good_hash).is_ok());
        assert!(matches!(
            CoreSupervisor::verify_binary_hash(&fake_bin, &"0".repeat(64)),
            Err(SupervisorError::BinaryHashMismatch { .. })
        ));

        // 2. Временный конфиг создаётся с 0600 и удаляется при stop()
        let doc = ProfileDocument::default();
        let compiled = compile_profile(&doc, &CompileOptions::default()).expect("compile");
        let mut sup = CoreSupervisor::new(dir.join("runtime"));
        let cfg_hash = sup.stage_and_activate(&compiled).expect("stage");
        assert_eq!(cfg_hash.len(), 64);

        let cfg_path = sup.active_config_path().expect("active path").to_path_buf();
        assert!(cfg_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        sup.stop();
        assert!(!cfg_path.exists());
        assert_eq!(sup.state(), &CoreSessionState::Stopped);

        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod stale_runtime_tests {
    use super::*;

    #[test]
    fn accepts_only_owned_runtime_names() {
        for name in ["runtime-mihomo-123.yaml", "runtime-singbox-123-45.json"] {
            assert_eq!(runtime_config_pid(name), Some(123));
        }
        for name in ["runtime-other-123.json", "runtime-mihomo-0.json", "runtime-mihomo-123-.json", "runtime-mihomo-123-1-extra.json", "runtime-mihomo-123.json.bak", "runtime-mihomo-+123.json"] {
            assert_eq!(runtime_config_pid(name), None, "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn cleans_dead_process_files_but_preserves_live_files_and_symlinks() {
        let dir = std::env::temp_dir().join(format!("umiray-stale-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut child = Command::new("sh").args(["-c", "exit 0"]).spawn().unwrap();
        let dead = child.id();
        child.wait().unwrap();
        let old = dir.join(format!("runtime-mihomo-{dead}.yaml"));
        let new = dir.join(format!("runtime-singbox-{dead}-7.json"));
        let live = dir.join(format!("runtime-mihomo-{}.yaml", std::process::id()));
        let other = dir.join("unrelated.json");
        for path in [&old, &new, &live, &other] { fs::write(path, "private").unwrap(); }
        let link = dir.join(format!("runtime-miray-{dead}.json"));
        std::os::unix::fs::symlink(&other, &link).unwrap();
        assert_eq!(cleanup_stale_runtime_configs(&dir).unwrap(), 2);
        assert!(live.exists());
        assert!(other.exists());
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        fs::remove_dir_all(dir).unwrap();
    }
}
