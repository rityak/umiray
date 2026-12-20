//! Локальная материализация унифицированных бинарных наборов правил `.mrs` и `.srs` (T-007, S-003, D-016).
//!
//! Использует установленные и проверенные по SHA-256 официальные бинарники самих ядер:
//! - `mihomo` / `miray`: `convert-ruleset <domain|ipcidr> yaml <src.yaml> <out.mrs>`
//! - `sing-box`: `rule-set compile <src.json> -o <out.srs>`
//! Тем самым формат `.mrs`/`.srs` всегда точно совпадает с версией установленного ядра без сторонних конвертеров.

use crate::supervisor::{CoreSupervisor, SupervisorError};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use thiserror::Error;
use umiray_core::compiler::ruleset::{MihomoRuleBehavior, RuleSetCatalog, RuleSetSpec};
use umiray_core::domain::EngineKind;

#[derive(Debug, Error)]
pub enum RuleSetMaterializeError {
    #[error("ошибка проверки SHA-256 бинарника для компиляции rule-set: {0}")]
    Supervisor(#[from] SupervisorError),
    #[error("компиляция rule-set «{id}» ({engine:?}) завершилась ошибкой: {stderr}")]
    CompileFailed {
        id: String,
        engine: EngineKind,
        stderr: String,
    },
    #[error("правило «{id}» не поддерживает бинарный формат .mrs (behavior={behavior:?})")]
    UnsupportedMrsBehavior {
        id: String,
        behavior: MihomoRuleBehavior,
    },
    #[error("ошибка файловой системы: {0}")]
    Io(#[from] std::io::Error),
    #[error("ошибка сериализации JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// Компилирует один канонический `RuleSetSpec` в бинарный `.mrs` через `mihomo`/`miray convert-ruleset`.
pub fn compile_spec_to_mrs(
    mihomo_binary: &Path,
    expected_sha256: &str,
    spec: &RuleSetSpec,
    out_dir: &Path,
) -> Result<PathBuf, RuleSetMaterializeError> {
    CoreSupervisor::verify_binary_hash(mihomo_binary, expected_sha256)?;
    if matches!(spec.mihomo_behavior, MihomoRuleBehavior::Classical) {
        return Err(RuleSetMaterializeError::UnsupportedMrsBehavior {
            id: spec.id.clone(),
            behavior: spec.mihomo_behavior,
        });
    }

    fs::create_dir_all(out_dir)?;
    let tag = RuleSetCatalog::safe_tag(&spec.id);
    let tmp_yaml = out_dir.join(format!(".{tag}.src.{}.yaml", std::process::id()));
    let out_mrs = out_dir.join(format!("{tag}.mrs"));

    let yaml_payload = RuleSetCatalog::export_mihomo_yaml_payload(spec);
    fs::write(&tmp_yaml, yaml_payload)?;

    let output = Command::new(mihomo_binary)
        .arg("convert-ruleset")
        .arg(spec.mihomo_behavior.as_str())
        .arg("yaml")
        .arg(&tmp_yaml)
        .arg(&out_mrs)
        .output();

    let _ = fs::remove_file(&tmp_yaml);
    let output = output?;
    if !output.status.success() {
        return Err(RuleSetMaterializeError::CompileFailed {
            id: spec.id.clone(),
            engine: EngineKind::Mihomo,
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(out_mrs)
}

/// Компилирует один канонический `RuleSetSpec` в бинарный `.srs` через `sing-box rule-set compile`.
pub fn compile_spec_to_srs(
    singbox_binary: &Path,
    expected_sha256: &str,
    spec: &RuleSetSpec,
    out_dir: &Path,
) -> Result<PathBuf, RuleSetMaterializeError> {
    CoreSupervisor::verify_binary_hash(singbox_binary, expected_sha256)?;
    fs::create_dir_all(out_dir)?;

    let tag = RuleSetCatalog::safe_tag(&spec.id);
    let tmp_json = out_dir.join(format!(".{tag}.src.{}.json", std::process::id()));
    let out_srs = out_dir.join(format!("{tag}.srs"));

    let source_json = RuleSetCatalog::export_singbox_source_json(spec);
    fs::write(&tmp_json, serde_json::to_vec_pretty(&source_json)?)?;

    let output = Command::new(singbox_binary)
        .arg("rule-set")
        .arg("compile")
        .arg(&tmp_json)
        .arg("-o")
        .arg(&out_srs)
        .output();

    let _ = fs::remove_file(&tmp_json);
    let output = output?;
    if !output.status.success() {
        return Err(RuleSetMaterializeError::CompileFailed {
            id: spec.id.clone(),
            engine: EngineKind::SingBox,
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(out_srs)
}

/// Материализует весь каталог в `.mrs` и/или `.srs` в `out_dir` и возвращает каталог с абсолютными путями.
pub fn materialize_catalog(
    catalog: &RuleSetCatalog,
    out_dir: &Path,
    mihomo_bin: Option<(&Path, &str)>,
    singbox_bin: Option<(&Path, &str)>,
) -> Result<RuleSetCatalog, RuleSetMaterializeError> {
    fs::create_dir_all(out_dir)?;
    for spec in catalog.iter() {
        if let Some((bin, sha)) = mihomo_bin {
            if !matches!(spec.mihomo_behavior, MihomoRuleBehavior::Classical) {
                compile_spec_to_mrs(bin, sha, spec, out_dir)?;
            }
        }
        if let Some((bin, sha)) = singbox_bin {
            compile_spec_to_srs(bin, sha, spec, out_dir)?;
        }
    }
    Ok(catalog.with_base_dir(out_dir))
}
