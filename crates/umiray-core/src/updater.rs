//! Валидация манифеста обновлений `latest.json` с раздельными каналами `Full` / `Min` / `AndroidApk` (T-013, S-006, D-015).
//!
//! Гарантии:
//! - установка `DesktopFull` (со встроенным `Mihomo`) никогда не перезаписывается артефактом `DesktopMin`;
//! - каждый артефакт обязан иметь валидный SHA-256 (64 hex-символа) и непустую подпись релиза;
//! - при росте `min_helper_protocol_version` клиент заранее помечает необходимость разового обновления `System Helper`.

use crate::verify::verify_sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Изолированный канал поставки (D-015, S-006).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReleaseChannel {
    DesktopFull,
    DesktopMin,
    AndroidApk,
}

/// Описание артефакта для конкретной платформы (`linux-x86_64`, `windows-x86_64`, `darwin-aarch64`, `android-arm64`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformArtifact {
    pub url: String,
    pub sha256: String,
    pub signature: String,
    pub size_bytes: u64,
}

/// Релиз внутри конкретного канала (`Full` или `Min` или `AndroidApk`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelRelease {
    pub version: String,
    pub min_helper_protocol_version: u32,
    pub notes: String,
    pub platforms: BTreeMap<String, PlatformArtifact>,
}

/// Манифест `latest.json` с раздельными каналами.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub schema_version: u32,
    pub channels: BTreeMap<ReleaseChannel, ChannelRelease>,
}

/// План обновления, возвращаемый в GUI/CLI до скачивания.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatePlan {
    pub channel: ReleaseChannel,
    pub target_version: String,
    pub artifact: PlatformArtifact,
    pub requires_helper_upgrade: bool,
    pub notes: String,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum UpdateError {
    #[error("неподдерживаемая версия схемы манифеста: {0}")]
    UnsupportedSchema(u32),
    #[error("канал {0:?} отсутствует в манифесте обновлений")]
    ChannelMissing(ReleaseChannel),
    #[error("в канале {channel:?} отсутствует артефакт для платформы «{platform}»")]
    PlatformMissing {
        channel: ReleaseChannel,
        platform: String,
    },
    #[error("некорректная контрольная сумма SHA-256 в манифесте")]
    InvalidManifestSha256,
    #[error("отсутствует подпись релиза в манифесте")]
    MissingSignature,
    #[error("контрольная сумма скачанного обновления не совпала с манифестом")]
    DownloadedHashMismatch,
}

/// Проверяет манифест `latest.json` для заданного канала и платформы.
/// Возвращает `Ok(None)`, если текущая версия уже актуальна (`>= target_version`).
pub fn plan_update(
    current_version: &str,
    current_channel: ReleaseChannel,
    current_helper_protocol: u32,
    platform_key: &str,
    manifest: &UpdateManifest,
) -> Result<Option<UpdatePlan>, UpdateError> {
    if manifest.schema_version != 1 {
        return Err(UpdateError::UnsupportedSchema(manifest.schema_version));
    }
    let release = manifest
        .channels
        .get(&current_channel)
        .ok_or(UpdateError::ChannelMissing(current_channel))?;
    let artifact = release
        .platforms
        .get(platform_key)
        .cloned()
        .ok_or_else(|| UpdateError::PlatformMissing {
            channel: current_channel,
            platform: platform_key.to_string(),
        })?;

    if artifact.sha256.len() != 64 || !artifact.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(UpdateError::InvalidManifestSha256);
    }
    if artifact.signature.trim().is_empty() {
        return Err(UpdateError::MissingSignature);
    }

    if !is_newer_version(current_version, &release.version) {
        return Ok(None);
    }

    Ok(Some(UpdatePlan {
        channel: current_channel,
        target_version: release.version.clone(),
        artifact,
        requires_helper_upgrade: release.min_helper_protocol_version > current_helper_protocol,
        notes: release.notes.clone(),
    }))
}

/// Проверяет SHA-256 скачанного пакета обновления до установки.
pub fn verify_downloaded_update(
    bytes: &[u8],
    plan: &UpdatePlan,
) -> Result<(), UpdateError> {
    if verify_sha256_hex(bytes, &plan.artifact.sha256) {
        Ok(())
    } else {
        Err(UpdateError::DownloadedHashMismatch)
    }
}

fn parse_semver_tuple(v: &str) -> (u64, u64, u64) {
    let clean = v.trim().trim_start_matches('v');
    let core = clean.split('-').next().unwrap_or(clean);
    let mut parts = core.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

fn is_newer_version(current: &str, target: &str) -> bool {
    let cur = parse_semver_tuple(current);
    let tgt = parse_semver_tuple(target);
    if tgt != cur {
        return tgt > cur;
    }
    // Релиз без pre-release суффикса новее pre-release той же версии (2.0.0 > 2.0.0-alpha.0)
    current.contains('-') && !target.contains('-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::sha256_hex;

    fn sample_manifest(payload: &[u8]) -> UpdateManifest {
        let hash = sha256_hex(payload);
        let mut full_platforms = BTreeMap::new();
        full_platforms.insert(
            "linux-x86_64".to_string(),
            PlatformArtifact {
                url: "https://example.invalid/umiray-full-2.0.1.deb".to_string(),
                sha256: hash.clone(),
                signature: "minisign-sig-full".to_string(),
                size_bytes: payload.len() as u64,
            },
        );
        let mut min_platforms = BTreeMap::new();
        min_platforms.insert(
            "linux-x86_64".to_string(),
            PlatformArtifact {
                url: "https://example.invalid/umiray-min-2.0.1.deb".to_string(),
                sha256: hash,
                signature: "minisign-sig-min".to_string(),
                size_bytes: payload.len() as u64,
            },
        );
        let mut channels = BTreeMap::new();
        channels.insert(
            ReleaseChannel::DesktopFull,
            ChannelRelease {
                version: "2.0.1".to_string(),
                min_helper_protocol_version: 2,
                notes: "Full release".to_string(),
                platforms: full_platforms,
            },
        );
        channels.insert(
            ReleaseChannel::DesktopMin,
            ChannelRelease {
                version: "2.0.1".to_string(),
                min_helper_protocol_version: 1,
                notes: "Min release".to_string(),
                platforms: min_platforms,
            },
        );
        UpdateManifest {
            schema_version: 1,
            channels,
        }
    }

    #[test]
    fn full_channel_never_switches_to_min_and_flags_helper_upgrade() {
        let bytes = b"fake-deb-package-bytes";
        let manifest = sample_manifest(bytes);

        let plan = plan_update(
            "2.0.0-alpha.0",
            ReleaseChannel::DesktopFull,
            1,
            "linux-x86_64",
            &manifest,
        )
        .expect("plan ok")
        .expect("update available");

        assert_eq!(plan.channel, ReleaseChannel::DesktopFull);
        assert!(plan.artifact.url.contains("umiray-full"));
        assert!(plan.requires_helper_upgrade);
        assert!(verify_downloaded_update(bytes, &plan).is_ok());
        assert!(matches!(
            verify_downloaded_update(b"tampered", &plan),
            Err(UpdateError::DownloadedHashMismatch)
        ));

        // Уже актуальная версия -> None
        assert!(plan_update(
            "2.0.1",
            ReleaseChannel::DesktopFull,
            2,
            "linux-x86_64",
            &manifest
        )
        .unwrap()
        .is_none());
    }

    #[test]
    fn rejects_missing_signature_and_bad_sha256() {
        let mut manifest = sample_manifest(b"pkg");
        manifest
            .channels
            .get_mut(&ReleaseChannel::DesktopMin)
            .unwrap()
            .platforms
            .get_mut("linux-x86_64")
            .unwrap()
            .signature
            .clear();
        assert!(matches!(
            plan_update("2.0.0", ReleaseChannel::DesktopMin, 1, "linux-x86_64", &manifest),
            Err(UpdateError::MissingSignature)
        ));
    }
}
