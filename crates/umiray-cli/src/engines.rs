//! Менеджер загрузки и проверки сетевых ядер (`umiray engines`, D-015, T-019).
//!
//! Скачивает официальный релиз по закреплённому URL, сверяет SHA-256 архива ДО распаковки,
//! распаковывает бинарник атомарно (`0755`) и проверяет ответ на `-v` / `version`.

use std::io::Read;
use std::path::Path;
use std::process::Command;
use umiray_core::deps::{
    install_verified_archive, load_verified_installed_core, pinned_core_for_current_platform,
    pinned_cores_for_current_platform, InstalledCoreRecord, MAX_CORE_ARCHIVE_BYTES,
};
use umiray_core::domain::EngineKind;

/// Скачивает (или переиспользует проверенный кэш), сверяет SHA-256 и проверяет `-v`/`version`.
pub fn ensure_core_installed(
    engine: EngineKind,
    cores_root: &Path,
) -> Result<(InstalledCoreRecord, String), String> {
    let spec = pinned_core_for_current_platform(engine)
        .ok_or_else(|| format!("для текущей ОС нет закреплённой сборки {engine:?}"))?;

    if let Some(existing) = load_verified_installed_core(spec, cores_root) {
        let version_out = probe_binary_version(engine, &existing.binary_path)?;
        return Ok((existing, version_out));
    }

    let agent = ureq::AgentBuilder::new()
        .user_agent("umiray-client/2.0")
        .build();
    let resp = agent
        .get(spec.url)
        .call()
        .map_err(|e| format!("ошибка скачивания {}: {e}", spec.url))?;

    let mut bytes = Vec::new();
    resp.into_reader()
        .take((MAX_CORE_ARCHIVE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("ошибка чтения потока {}: {e}", spec.asset_name))?;

    let installed =
        install_verified_archive(spec, &bytes, cores_root).map_err(|e| e.to_string())?;
    let version_out = probe_binary_version(engine, &installed.binary_path)?;
    Ok((installed, version_out))
}

pub fn probe_binary_version(engine: EngineKind, binary_path: &Path) -> Result<String, String> {
    let args: &[&str] = match engine {
        EngineKind::Mihomo | EngineKind::Miray => &["-v"],
        EngineKind::SingBox => &["version"],
        EngineKind::Qd => &["--help"],
        EngineKind::Xray => return Err("Xray доступен только на Android".into()),
    };
    let out = Command::new(binary_path)
        .args(args)
        .output()
        .map_err(|e| format!("не удалось запустить {}: {e}", binary_path.display()))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() && stdout.is_empty() && stderr.is_empty() {
        return Err(format!(
            "бинарник {} вернул код {}",
            binary_path.display(),
            out.status
        ));
    }
    Ok(if !stdout.is_empty() { stdout } else { stderr })
}

pub fn list_pinned_manifest_json() -> String {
    serde_json::to_string_pretty(pinned_cores_for_current_platform()).unwrap_or_default()
}
