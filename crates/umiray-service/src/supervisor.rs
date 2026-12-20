//! `CoreSupervisor` — управление жизненным циклом сетевого ядра, SHA-256 проверкой и временным конфигом (T-009, D-015, D-016).
//!
//! Гарантии:
//! - проверяет SHA-256 хэш запускаемого бинарника ядра до старта (D-015);
//! - записывает скомпилированный конфиг только во временный приватный файл `0600` (не в домашний каталог)
//!   и автоматически удаляет его при остановке/переключении/падении (`RuntimeConfigGuard`);
//! - считает backoff при перезапусках.

use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;
use umiray_core::compiler::CompiledConfig;
use umiray_core::diagnostics::PingRateLimiter;
use umiray_core::domain::EngineKind;
use umiray_core::verify::{sha256_hex, verify_sha256_hex};

#[derive(Debug, Error)]
pub enum SupervisorError {
    #[error("контрольная сумма SHA-256 бинарника «{path}» не совпала с ожидаемой")]
    BinaryHashMismatch { path: String },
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
        let filename = format!("runtime-{:?}-{}.{ext}", engine, std::process::id()).to_ascii_lowercase();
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
    state: CoreSessionState,
    active_config: Option<RuntimeConfigGuard>,
    restart_attempts: u32,
}

impl CoreSupervisor {
    pub fn new(runtime_dir: impl Into<PathBuf>) -> Self {
        Self {
            runtime_dir: runtime_dir.into(),
            state: CoreSessionState::Stopped,
            active_config: None,
            restart_attempts: 0,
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
