//! Реестр версий сетевых ядер, проверка SHA-256 и безопасная распаковка архивов (T-019, D-015).
//!
//! Гарантии:
//! - версии, URL релизов и контрольные суммы SHA-256 закреплены в клиенте (сервер не подменяет сумму);
//! - архив проверяется по SHA-256 ДО распаковки;
//! - распакованный бинарник записывается атомарно (`.tmp` → `rename`), получает права `0755`,
//!   а его собственный SHA-256 фиксируется в `installed.json` для повторной проверки `CoreSupervisor`.

use crate::domain::EngineKind;
use crate::verify::{sha256_hex, verify_sha256_hex};
use flate2::read::{DeflateDecoder, GzDecoder};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use tar::Archive;
use thiserror::Error;

pub const MAX_CORE_ARCHIVE_BYTES: usize = 100 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArchiveFormat {
    /// Одиночный gzip-файл бинарника (`mihomo-*.gz`, `miray-*.gz`).
    GzipSingleBinary,
    /// Tar.gz архив, внутри которого лежит нужный исполняемый файл (`sing-box-*.tar.gz`, `qd-*.tar.gz`).
    TarGzBinary,
    /// Zip-архив, внутри которого лежит нужный исполняемый файл (`mihomo-windows-*.zip`, `sing-box-*-windows-*.zip`).
    ZipBinary,
    /// Прямой исполняемый файл без упаковки (`qd-client-windows-amd64.exe`).
    RawBinary,
}

/// Закреплённый артефакт официального релиза ядра (T-019, D-015).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedCoreArtifact {
    pub engine: EngineKind,
    pub version: &'static str,
    pub repo: &'static str,
    pub license: &'static str,
    pub os_arch: &'static str,
    pub asset_name: &'static str,
    pub url: &'static str,
    pub archive_sha256: &'static str,
    pub format: ArchiveFormat,
    pub binary_name: &'static str,
}

/// Закреплённые официальные сборки для Linux x86-64 (сверенные 21.12.2026 по GitHub Releases и 1.x).
pub const PINNED_LINUX_X64_CORES: &[PinnedCoreArtifact] = &[
    PinnedCoreArtifact {
        engine: EngineKind::Mihomo,
        version: "v1.19.35",
        repo: "MetaCubeX/mihomo",
        license: "GPL-3.0-or-later",
        os_arch: "linux-x86_64",
        asset_name: "mihomo-linux-amd64-compatible-v1.19.35.gz",
        url: "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-linux-amd64-compatible-v1.19.35.gz",
        archive_sha256: "798912cbd19709af3851cfa774870c60750f6475d78dbf3379b56c68cd81ed6f",
        format: ArchiveFormat::GzipSingleBinary,
        binary_name: "mihomo",
    },
    PinnedCoreArtifact {
        engine: EngineKind::Miray,
        version: "v1.19.33-miray.1",
        repo: "rityak/miray",
        license: "GPL-3.0-or-later",
        os_arch: "linux-x86_64",
        asset_name: "miray-linux-amd64-v1-v1.19.33-miray.1.gz",
        url: "https://github.com/rityak/miray/releases/download/v1.19.33-miray.1/miray-linux-amd64-v1-v1.19.33-miray.1.gz",
        archive_sha256: "457c05c6f673c308ebbcb45cda759db61e396c4e1ae064d32b666e96e4cfeedf",
        format: ArchiveFormat::GzipSingleBinary,
        binary_name: "miray",
    },
    PinnedCoreArtifact {
        engine: EngineKind::SingBox,
        version: "v1.14.10",
        repo: "SagerNet/sing-box",
        license: "GPL-3.0-or-later",
        os_arch: "linux-x86_64",
        asset_name: "sing-box-1.14.10-linux-amd64.tar.gz",
        url: "https://github.com/SagerNet/sing-box/releases/download/v1.14.10/sing-box-1.14.10-linux-amd64.tar.gz",
        archive_sha256: "735c69efe07748af75f29ab5cb6c75b233980cc8591cb8439b037e2d1d1d00ef",
        format: ArchiveFormat::TarGzBinary,
        binary_name: "sing-box",
    },
    PinnedCoreArtifact {
        engine: EngineKind::Qd,
        version: "v0.4.5-alpha",
        repo: "jaywehosl/qd",
        license: "MIT",
        os_arch: "linux-x86_64",
        asset_name: "qd-client-linux-amd64.tar.gz",
        url: "https://github.com/jaywehosl/qd/releases/download/v0.4.5-alpha/qd-client-linux-amd64.tar.gz",
        archive_sha256: "5ab33d669d3e5c72feebb917c040cb28ba13433f95b843b10ce27969ba529480",
        format: ArchiveFormat::TarGzBinary,
        binary_name: "qd-client",
    },
];

/// Реестр источников геобаз и наборов правил (`.mrs` / `.srs` / `.dat`, T-019, D-015).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeodataComponentSpec {
    pub id: &'static str,
    pub repo: &'static str,
    pub license: &'static str,
    pub format: &'static str,
    pub bundled_in_desktop_full: bool,
    pub bundled_in_android_apk: bool,
    pub upstream_url: &'static str,
}

pub const GEODATA_COMPONENTS: &[GeodataComponentSpec] = &[
    GeodataComponentSpec {
        id: "mihomo-geoip-mrs",
        repo: "MetaCubeX/meta-rules-dat",
        license: "CC-BY-SA-4.0 / GPL-3.0-or-later",
        format: "mrs",
        bundled_in_desktop_full: true,
        bundled_in_android_apk: false,
        upstream_url: "https://github.com/MetaCubeX/meta-rules-dat/releases/latest",
    },
    GeodataComponentSpec {
        id: "singbox-ruleset-srs",
        repo: "SagerNet/sing-geosite",
        license: "GPL-3.0-or-later",
        format: "srs",
        bundled_in_desktop_full: false,
        bundled_in_android_apk: true,
        upstream_url: "https://github.com/SagerNet/sing-geosite/releases/latest",
    },
];

/// Закреплённые официальные сборки для Windows x86-64 (сверенные 21.12.2026 по GitHub Releases).
pub const PINNED_WINDOWS_X64_CORES: &[PinnedCoreArtifact] = &[
    PinnedCoreArtifact {
        engine: EngineKind::Mihomo,
        version: "v1.19.35",
        repo: "MetaCubeX/mihomo",
        license: "GPL-3.0-or-later",
        os_arch: "windows-x86_64",
        asset_name: "mihomo-windows-amd64-compatible-v1.19.35.zip",
        url: "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-windows-amd64-compatible-v1.19.35.zip",
        archive_sha256: "ef7dd4dfd66a3c0f89325b6a69a946ca0962f5419c2e35df70d64647cde5dc6a",
        format: ArchiveFormat::ZipBinary,
        binary_name: "mihomo.exe",
    },
    PinnedCoreArtifact {
        engine: EngineKind::Miray,
        version: "v1.19.33-miray.1",
        repo: "rityak/miray",
        license: "GPL-3.0-or-later",
        os_arch: "windows-x86_64",
        asset_name: "miray-windows-amd64-v1-v1.19.33-miray.1.zip",
        url: "https://github.com/rityak/miray/releases/download/v1.19.33-miray.1/miray-windows-amd64-v1-v1.19.33-miray.1.zip",
        archive_sha256: "e75b3997127f89e20829e8471d91638b626b2eb54ee56a79e8da9c7df67c7818",
        format: ArchiveFormat::ZipBinary,
        binary_name: "miray.exe",
    },
    PinnedCoreArtifact {
        engine: EngineKind::SingBox,
        version: "v1.14.10",
        repo: "SagerNet/sing-box",
        license: "GPL-3.0-or-later",
        os_arch: "windows-x86_64",
        asset_name: "sing-box-1.14.10-windows-amd64.zip",
        url: "https://github.com/SagerNet/sing-box/releases/download/v1.14.10/sing-box-1.14.10-windows-amd64.zip",
        archive_sha256: "d7511909646e200c4e37ca518755d9c111d890eb41db7314e88c92c5f8005a77",
        format: ArchiveFormat::ZipBinary,
        binary_name: "sing-box.exe",
    },
    PinnedCoreArtifact {
        engine: EngineKind::Qd,
        version: "v0.4.5-alpha",
        repo: "jaywehosl/qd",
        license: "MIT",
        os_arch: "windows-x86_64",
        asset_name: "qd-client-windows-amd64.exe",
        url: "https://github.com/jaywehosl/qd/releases/download/v0.4.5-alpha/qd-client-windows-amd64.exe",
        archive_sha256: "45b5ffa947e35b0d15063faac9c65742431d6dfe06262880718d8a58c92e02ee",
        format: ArchiveFormat::RawBinary,
        binary_name: "qd-client.exe",
    },
];

pub fn pinned_core_for_current_platform(engine: EngineKind) -> Option<&'static PinnedCoreArtifact> {
    pinned_cores_for_current_platform()
        .iter()
        .find(|a| a.engine == engine)
}

pub fn pinned_cores_for_current_platform() -> &'static [PinnedCoreArtifact] {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        PINNED_LINUX_X64_CORES
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        PINNED_WINDOWS_X64_CORES
    }
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "x86_64")
    )))]
    {
        &[]
    }
}

/// Каталог кэша скачанных ядер клиента (`$XDG_CACHE_HOME/umiray-reload/cores`, `%LOCALAPPDATA%\umiray-reload\cores` или `~/.cache/umiray-reload/cores`).
pub fn default_cores_cache_dir() -> PathBuf {
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local).join("umiray-reload").join("cores");
    }
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME") {
        return PathBuf::from(xdg).join("umiray-reload").join("cores");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home)
            .join(".cache")
            .join("umiray-reload")
            .join("cores");
    }
    std::env::temp_dir().join("umiray-reload-cores")
}

/// Запись об установленном и проверенном бинарнике ядра на диске.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledCoreRecord {
    pub engine: EngineKind,
    pub version: String,
    pub license: String,
    pub binary_path: PathBuf,
    pub archive_sha256: String,
    pub binary_sha256: String,
}

#[derive(Debug, Error)]
pub enum DepsError {
    #[error(
        "контрольная сумма архива {asset} не совпала (ожидалось {expected}, получено {actual})"
    )]
    ArchiveHashMismatch {
        asset: String,
        expected: String,
        actual: String,
    },
    #[error("внутри архива {asset} не найден исполняемый файл «{binary}»")]
    BinaryNotFoundInArchive { asset: String, binary: String },
    #[error("архив слишком велик ({actual} > {limit} байт)")]
    ArchiveTooLarge { actual: usize, limit: usize },
    #[error("ошибка файловой системы: {0}")]
    Io(#[from] std::io::Error),
    #[error("ошибка JSON манифеста: {0}")]
    Json(#[from] serde_json::Error),
}

/// Проверяет SHA-256 архива, безопасно распаковывает бинарник и сохраняет `installed.json`.
pub fn install_verified_archive(
    spec: &PinnedCoreArtifact,
    archive_bytes: &[u8],
    cores_root: &Path,
) -> Result<InstalledCoreRecord, DepsError> {
    if archive_bytes.len() > MAX_CORE_ARCHIVE_BYTES {
        return Err(DepsError::ArchiveTooLarge {
            actual: archive_bytes.len(),
            limit: MAX_CORE_ARCHIVE_BYTES,
        });
    }

    if !verify_sha256_hex(archive_bytes, spec.archive_sha256) {
        return Err(DepsError::ArchiveHashMismatch {
            asset: spec.asset_name.to_string(),
            expected: spec.archive_sha256.to_string(),
            actual: sha256_hex(archive_bytes),
        });
    }

    let binary_bytes = match spec.format {
        ArchiveFormat::GzipSingleBinary => {
            let mut decoder = GzDecoder::new(Cursor::new(archive_bytes));
            let mut out = Vec::new();
            decoder.read_to_end(&mut out)?;
            out
        }
        ArchiveFormat::TarGzBinary => extract_tar_gz_binary(archive_bytes, spec)?,
        ArchiveFormat::ZipBinary => extract_zip_binary(archive_bytes, spec)?,
        ArchiveFormat::RawBinary => archive_bytes.to_vec(),
    };

    let engine_dir = cores_root.join(spec.binary_name).join(spec.version);
    fs::create_dir_all(&engine_dir)?;

    let final_path = engine_dir.join(spec.binary_name);
    let tmp_path = engine_dir.join(format!(".{}.tmp.{}", spec.binary_name, std::process::id()));
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&binary_bytes)?;
        f.sync_all()?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))?;
    }

    fs::rename(&tmp_path, &final_path)?;

    let record = InstalledCoreRecord {
        engine: spec.engine,
        version: spec.version.to_string(),
        license: spec.license.to_string(),
        binary_path: final_path,
        archive_sha256: spec.archive_sha256.to_string(),
        binary_sha256: sha256_hex(&binary_bytes),
    };

    let manifest_path = engine_dir.join("installed.json");
    fs::write(&manifest_path, serde_json::to_string_pretty(&record)?)?;

    Ok(record)
}

/// Читает и перепроверяет SHA-256 уже установленного ядра.
pub fn load_verified_installed_core(
    spec: &PinnedCoreArtifact,
    cores_root: &Path,
) -> Option<InstalledCoreRecord> {
    let manifest_path = cores_root
        .join(spec.binary_name)
        .join(spec.version)
        .join("installed.json");
    let raw = fs::read_to_string(manifest_path).ok()?;
    let record: InstalledCoreRecord = serde_json::from_str(&raw).ok()?;
    let bytes = fs::read(&record.binary_path).ok()?;
    if verify_sha256_hex(&bytes, &record.binary_sha256)
        && record
            .archive_sha256
            .eq_ignore_ascii_case(spec.archive_sha256)
    {
        Some(record)
    } else {
        None
    }
}

fn extract_tar_gz_binary(
    archive_bytes: &[u8],
    spec: &PinnedCoreArtifact,
) -> Result<Vec<u8>, DepsError> {
    let gz = GzDecoder::new(Cursor::new(archive_bytes));
    let mut archive = Archive::new(gz);
    for entry in archive.entries()? {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path()?;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if file_name == spec.binary_name {
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf)?;
            return Ok(buf);
        }
    }
    Err(DepsError::BinaryNotFoundInArchive {
        asset: spec.asset_name.to_string(),
        binary: spec.binary_name.to_string(),
    })
}

/// Минимальный zero-dependency распаковщик ZIP (Store=0 и Deflate=8) по Central Directory.
fn extract_zip_binary(
    archive_bytes: &[u8],
    spec: &PinnedCoreArtifact,
) -> Result<Vec<u8>, DepsError> {
    let read_u16 = |off: usize| -> Option<u16> {
        let s = archive_bytes.get(off..off + 2)?;
        Some(u16::from_le_bytes([s[0], s[1]]))
    };
    let read_u32 = |off: usize| -> Option<u32> {
        let s = archive_bytes.get(off..off + 4)?;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };

    // Ищем End of Central Directory (PK\x05\x06) с конца файла
    let min_eocd = archive_bytes.len().saturating_sub(65_557);
    let mut eocd_off = None;
    if archive_bytes.len() >= 22 {
        for i in (min_eocd..=archive_bytes.len() - 22).rev() {
            if &archive_bytes[i..i + 4] == b"PK\x05\x06" {
                eocd_off = Some(i);
                break;
            }
        }
    }
    let Some(eocd) = eocd_off else {
        return Err(DepsError::BinaryNotFoundInArchive {
            asset: spec.asset_name.to_string(),
            binary: spec.binary_name.to_string(),
        });
    };

    let entries_count = read_u16(eocd + 10).unwrap_or(0) as usize;
    let cd_offset = read_u32(eocd + 16).unwrap_or(0) as usize;

    let mut pos = cd_offset;
    let mut fallback_exe: Option<(u16, usize, usize)> = None;
    let mut exact_match: Option<(u16, usize, usize)> = None;

    for _ in 0..entries_count {
        if archive_bytes.get(pos..pos + 4) != Some(b"PK\x01\x02") {
            break;
        }
        let method = read_u16(pos + 10).unwrap_or(u16::MAX);
        let comp_size = read_u32(pos + 20).unwrap_or(0) as usize;
        let name_len = read_u16(pos + 28).unwrap_or(0) as usize;
        let extra_len = read_u16(pos + 30).unwrap_or(0) as usize;
        let comment_len = read_u16(pos + 32).unwrap_or(0) as usize;
        let local_off = read_u32(pos + 42).unwrap_or(0) as usize;

        let name_bytes = archive_bytes
            .get(pos + 46..pos + 46 + name_len)
            .unwrap_or(&[]);
        let name = std::str::from_utf8(name_bytes).unwrap_or("");
        let basename = name.rsplit(['/', '\\']).next().unwrap_or(name);

        if basename.eq_ignore_ascii_case(spec.binary_name) {
            exact_match = Some((method, local_off, comp_size));
            break;
        }
        if fallback_exe.is_none() && basename.to_ascii_lowercase().ends_with(".exe") {
            fallback_exe = Some((method, local_off, comp_size));
        }

        pos = pos.saturating_add(46 + name_len + extra_len + comment_len);
    }

    let Some((method, local_off, comp_size)) = exact_match.or(fallback_exe) else {
        return Err(DepsError::BinaryNotFoundInArchive {
            asset: spec.asset_name.to_string(),
            binary: spec.binary_name.to_string(),
        });
    };

    if archive_bytes.get(local_off..local_off + 4) != Some(b"PK\x03\x04") {
        return Err(DepsError::BinaryNotFoundInArchive {
            asset: spec.asset_name.to_string(),
            binary: spec.binary_name.to_string(),
        });
    }
    let l_name_len = read_u16(local_off + 26).unwrap_or(0) as usize;
    let l_extra_len = read_u16(local_off + 28).unwrap_or(0) as usize;
    let data_start = local_off + 30 + l_name_len + l_extra_len;
    let Some(comp_data) = archive_bytes.get(data_start..data_start + comp_size) else {
        return Err(DepsError::BinaryNotFoundInArchive {
            asset: spec.asset_name.to_string(),
            binary: spec.binary_name.to_string(),
        });
    };

    match method {
        0 => Ok(comp_data.to_vec()),
        8 => {
            let mut dec = DeflateDecoder::new(Cursor::new(comp_data));
            let mut out = Vec::new();
            dec.read_to_end(&mut out)?;
            Ok(out)
        }
        _ => Err(DepsError::BinaryNotFoundInArchive {
            asset: spec.asset_name.to_string(),
            binary: spec.binary_name.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;

    #[test]
    fn install_verified_archive_checks_sha256_and_extracts_atomically() {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"#!/bin/sh\necho fake-mihomo\n").unwrap();
        let compressed = gz.finish().unwrap();
        let digest = sha256_hex(&compressed);
        let static_digest: &'static str = Box::leak(digest.into_boxed_str());

        let spec = PinnedCoreArtifact {
            engine: EngineKind::Mihomo,
            version: "v0.0.0-test",
            repo: "test/mihomo",
            license: "GPL-3.0-or-later",
            os_arch: "linux-x86_64",
            asset_name: "fake.gz",
            url: "https://example.invalid/fake.gz",
            archive_sha256: static_digest,
            format: ArchiveFormat::GzipSingleBinary,
            binary_name: "mihomo",
        };

        let dir = std::env::temp_dir().join(format!("umiray-deps-{}", uuid::Uuid::new_v4()));

        // Подмена хотя бы 1 байта -> отказ до записи на диск
        let mut tampered = compressed.clone();
        tampered[0] ^= 0xff;
        assert!(matches!(
            install_verified_archive(&spec, &tampered, &dir),
            Err(DepsError::ArchiveHashMismatch { .. })
        ));

        // Валидный архив распаковывается и перепроверяется
        let installed = install_verified_archive(&spec, &compressed, &dir).expect("install ok");
        assert!(installed.binary_path.exists());
        let reloaded = load_verified_installed_core(&spec, &dir).expect("reload verified");
        assert_eq!(reloaded.binary_sha256, installed.binary_sha256);

        let _ = fs::remove_dir_all(&dir);
    }
}
