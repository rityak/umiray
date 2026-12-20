//! Изолированный адаптер запуска автономного режима `QD` (`qd-client`, MIT, D-015, D-018).
//!
//! Гарантии:
//! - работает только на ПК (на Android исключён по D-013);
//! - проверяет SHA-256 бинарника `qd-client` до запуска;
//! - гарантирует, что отдельная база `client.db` QD не пересекается с `profile.db` Umiray;
//! - формирует аргументы `-embedded -state <client.db> -mtu <N> -dns=<bool> -readers <N>` из `QdSettings`.

use crate::supervisor::{CoreSupervisor, SupervisorError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;
use umiray_core::deps::InstalledCoreRecord;
use umiray_core::domain::EngineKind;
use umiray_core::settings::{validate_qd_settings, QdSettings, SettingsValidationError};
use umiray_core::storage::is_qd_database_isolated;

#[derive(Debug, Error)]
pub enum QdAdapterError {
    #[error("режим QD не поддерживается на Android (D-013)")]
    UnsupportedOnAndroid,
    #[error("передан артефакт не для движка QD ({0:?})")]
    WrongEngine(EngineKind),
    #[error("база QD «{qd_db}» не должна совпадать с базой Umiray «{umiray_db}» (D-015)")]
    DatabaseNotIsolated { qd_db: String, umiray_db: String },
    #[error("некорректные настройки QD: {0}")]
    InvalidSettings(#[from] SettingsValidationError),
    #[error("ошибка проверки бинарника QD: {0}")]
    Supervisor(#[from] SupervisorError),
}

/// Проверенный план запуска встроенного процесса `qd-client -embedded`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QdLaunchPlan {
    pub binary_path: PathBuf,
    pub binary_sha256: String,
    pub state_db_path: PathBuf,
    pub args: Vec<String>,
    pub manage_external_service: bool,
}

impl QdLaunchPlan {
    pub fn build(
        settings: &QdSettings,
        installed: &InstalledCoreRecord,
        umiray_profile_db: &Path,
        default_qd_state_dir: &Path,
    ) -> Result<Self, QdAdapterError> {
        if installed.engine != EngineKind::Qd {
            return Err(QdAdapterError::WrongEngine(installed.engine));
        }
        validate_qd_settings(settings)?;
        CoreSupervisor::verify_binary_hash(&installed.binary_path, &installed.binary_sha256)?;

        let state_db_path = settings
            .state_db_path
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| default_qd_state_dir.join("client.db"));

        if !is_qd_database_isolated(umiray_profile_db, &state_db_path) {
            return Err(QdAdapterError::DatabaseNotIsolated {
                qd_db: state_db_path.display().to_string(),
                umiray_db: umiray_profile_db.display().to_string(),
            });
        }

        let args = vec![
            "-embedded".to_string(),
            "-state".to_string(),
            state_db_path.display().to_string(),
            "-mtu".to_string(),
            settings.mtu.to_string(),
            format!("-dns={}", settings.dns_enabled),
            "-readers".to_string(),
            settings.capture_readers.to_string(),
        ];

        Ok(Self {
            binary_path: installed.binary_path.clone(),
            binary_sha256: installed.binary_sha256.clone(),
            state_db_path,
            args,
            manage_external_service: settings.manage_external_service,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use umiray_core::verify::sha256_hex;

    #[test]
    fn qd_launch_plan_enforces_db_isolation_and_builds_embedded_flags() {
        let dir = std::env::temp_dir().join(format!("umiray-qd-plan-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("qd-client");
        std::fs::write(&bin, b"fake-qd-elf").unwrap();

        let rec = InstalledCoreRecord {
            engine: EngineKind::Qd,
            version: "v0.4.5-alpha".to_string(),
            license: "MIT".to_string(),
            binary_path: bin,
            archive_sha256: "a".repeat(64),
            binary_sha256: sha256_hex(b"fake-qd-elf"),
        };
        let umiray_db = dir.join("profile.db");

        // Попытка направить QD в profile.db Umiray -> отказ!
        let bad = QdSettings {
            state_db_path: Some(umiray_db.display().to_string()),
            ..QdSettings::default()
        };
        assert!(matches!(
            QdLaunchPlan::build(&bad, &rec, &umiray_db, &dir),
            Err(QdAdapterError::DatabaseNotIsolated { .. })
        ));

        // Изолированная client.db -> корректные флаги -embedded
        let ok_settings = QdSettings {
            mtu: 1420,
            dns_enabled: true,
            capture_readers: 2,
            state_db_path: None,
            manage_external_service: true,
        };
        let plan =
            QdLaunchPlan::build(&ok_settings, &rec, &umiray_db, &dir.join("qd")).expect("qd plan");
        assert!(plan.args.contains(&"-embedded".to_string()));
        assert!(plan.args.contains(&"1420".to_string()));
        assert!(plan.args.contains(&"-dns=true".to_string()));
        assert!(plan.args.contains(&"2".to_string()));
        assert!(plan.state_db_path.ends_with("client.db"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
