//! Миграция данных из Umiray 1.15.1 (SQLite `sources`/`presets`/`state`) в Umiray 2.0 (T-013).
//!
//! Гарантии:
//! - исходная база `umiray.db` открывается строго в режиме `READ_ONLY` (WAL-safe, без записи);
//! - парсинг узлов выполняется через `crate::parser::parse_untrusted_payload`;
//! - импорт полностью идемпотентен при повторных запусках на одном и том же `ProfileDocument`;
//! - отчёты (`LegacyInspection`, `LegacyImportReport`) не содержат секретов, паролей, UUID или URL;
//! - очистка (`execute_legacy_cleanup`) удаляет только legacy-ярлыки автозапуска и `run/sources/*.yaml`,
//!   всегда сохраняя `umiray.db`.

use crate::domain::{
    DnsAuthority, DnsPolicy, Node, ProfileDocument, RouteProfile, Rule, RuleAction, RuleMatcher,
    Source, SourceKind,
};
use crate::parser::parse_untrusted_payload;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

const LEGACY_DB_FILENAME: &str = "umiray.db";
const LEGACY_AUTOSTART_FILES: [&str; 2] = ["umiray.desktop", "umiray-restore.desktop"];

/// Ошибки чтения legacy-базы или очистки старых файлов (без раскрытия секретов).
#[derive(Debug, Error)]
pub enum MigrationError {
    #[error("база данных Umiray 1.x не найдена: {path}")]
    DbNotFound { path: String },
    #[error("ошибка чтения SQLite ({context}): {message}")]
    Sqlite { context: String, message: String },
    #[error("ошибка файловой системы ({path}): {message}")]
    Io { path: String, message: String },
}

/// Параметры частичного или полного импорта из Umiray 1.x.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyImportOptions {
    pub import_sources: bool,
    pub import_presets: bool,
    pub import_state: bool,
    /// Ограничить импорт источников указанными ID v1 (`None` — все).
    #[serde(default)]
    pub source_ids: Option<Vec<String>>,
    /// Ограничить импорт пресетов указанными ID v1 (`None` — все).
    #[serde(default)]
    pub preset_ids: Option<Vec<String>>,
    /// Переключить `route_profile_id` активного подключения на импортированный `state.preset`.
    #[serde(default = "default_true")]
    pub set_active_preset: bool,
}

fn default_true() -> bool {
    true
}

impl Default for LegacyImportOptions {
    fn default() -> Self {
        Self {
            import_sources: true,
            import_presets: true,
            import_state: true,
            source_ids: None,
            preset_ids: None,
            set_active_preset: true,
        }
    }
}

/// Предпросмотр источника из v1 (без раскрытия URL или секретов узлов).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacySourcePreview {
    pub id: String,
    pub name: String,
    pub has_url: bool,
    pub has_raw: bool,
    pub has_provider: bool,
    pub expected_nodes: Option<usize>,
    pub updated_at: Option<u64>,
    pub payload_bytes: usize,
}

/// Предпросмотр пресета маршрутизации из v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyPresetPreview {
    pub id: String,
    pub name: String,
    pub has_rules: bool,
    pub rule_lines_estimate: usize,
}

/// Предпросмотр таблицы `state` (`id='settings', part=''`) без содержимого резервных копий.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LegacyStatePreview {
    pub found: bool,
    pub kill_switch: Option<bool>,
    pub system_proxy: Option<bool>,
    pub has_kill_switch_backup: bool,
    pub has_proxy_backup: bool,
    pub active_preset: Option<String>,
}

/// Предпросмотр файлов, которые будут удалены при очистке legacy-артефактов.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LegacyCleanupPreview {
    pub autostart_entries: Vec<PathBuf>,
    pub runtime_source_yamls: Vec<PathBuf>,
    pub db_preserved_path: Option<PathBuf>,
}

/// Результат безопасного read-only осмотра legacy-установки Umiray 1.15.1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyInspection {
    pub db_path: String,
    pub db_exists: bool,
    pub wal_present: bool,
    pub sources: Vec<LegacySourcePreview>,
    pub presets: Vec<LegacyPresetPreview>,
    pub state: LegacyStatePreview,
    pub cleanup_preview: LegacyCleanupPreview,
    pub warnings: Vec<String>,
}

/// Статус импорта отдельной сущности.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ImportItemStatus {
    Imported,
    Updated,
    Skipped,
    Partial,
    Failed,
}

/// Отчёт по одному элементу миграции (не содержит секретов).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportItemReport {
    pub kind: String,
    pub id: String,
    pub name: Option<String>,
    pub status: ImportItemStatus,
    pub imported_count: usize,
    pub skipped_count: usize,
    pub warnings: Vec<String>,
    pub error: Option<String>,
}

/// Сводный отчёт идемпотентного импорта v1 -> 2.0 (без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LegacyImportReport {
    pub sources_imported: usize,
    pub sources_updated: usize,
    pub nodes_added: usize,
    pub nodes_skipped: usize,
    pub presets_imported: usize,
    pub presets_updated: usize,
    pub rules_added: usize,
    pub rules_skipped: usize,
    pub state_applied: bool,
    pub items: Vec<ImportItemReport>,
    pub warnings: Vec<String>,
}

/// Отчёт очистки legacy-артефактов.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LegacyCleanupReport {
    pub removed_paths: Vec<PathBuf>,
    pub missing_paths: Vec<PathBuf>,
    pub preserved_db_path: Option<PathBuf>,
}

#[derive(Debug)]
struct LegacyKvRow {
    id: String,
    part: String,
    body: String,
}

#[derive(Debug, Default, Deserialize)]
struct LegacySourceMeta {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    updated: Option<serde_json::Value>,
    #[serde(default)]
    nodes: Option<serde_json::Value>,
}

#[derive(Debug, Default)]
struct LegacySourceRecord {
    id: String,
    meta: Option<LegacySourceMeta>,
    meta_parse_error: bool,
    raw: Option<String>,
    provider: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct LegacyPresetMeta {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Default)]
struct LegacyPresetRecord {
    id: String,
    meta: Option<LegacyPresetMeta>,
    meta_parse_error: bool,
    rules_body: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyStateSettings {
    #[serde(default)]
    kill_switch: Option<bool>,
    #[serde(default)]
    kill_switch_backup: Option<serde_json::Value>,
    #[serde(default)]
    proxy_backup: Option<serde_json::Value>,
    #[serde(default)]
    system_proxy: Option<bool>,
    #[serde(default)]
    preset: Option<String>,
}

/// Читает базу Umiray 1.15.1 в режиме `READ_ONLY` (WAL-safe) и осматривает каталог данных/автозапуска.
pub fn inspect_legacy_v1_db(
    db_path: &Path,
    data_dir: &Path,
    autostart_dir: &Path,
) -> Result<LegacyInspection, MigrationError> {
    let cleanup_preview = collect_cleanup_preview(data_dir, autostart_dir);
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    let wal_present = wal_path.is_file();

    if !db_path.is_file() {
        return Ok(LegacyInspection {
            db_path: db_path.display().to_string(),
            db_exists: false,
            wal_present,
            sources: Vec::new(),
            presets: Vec::new(),
            state: LegacyStatePreview::default(),
            cleanup_preview,
            warnings: Vec::new(),
        });
    }

    let conn = open_legacy_readonly(db_path)?;
    let mut warnings = Vec::new();

    let source_records = load_sources(&conn, &mut warnings)?;
    let sources = source_records
        .into_iter()
        .map(|rec| {
            let meta = rec.meta.as_ref();
            let name = meta
                .and_then(|m| m.name.as_deref())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&rec.id)
                .to_string();
            let has_url = meta
                .and_then(|m| m.url.as_deref())
                .is_some_and(|u| !u.trim().is_empty());
            let expected_nodes = meta.and_then(|m| parse_optional_usize(m.nodes.as_ref()));
            let updated_at = meta.and_then(|m| parse_optional_u64(m.updated.as_ref()));
            let payload_bytes = rec.raw.as_ref().map_or(0, String::len)
                + rec.provider.as_ref().map_or(0, String::len);
            LegacySourcePreview {
                id: rec.id,
                name,
                has_url,
                has_raw: rec.raw.as_ref().is_some_and(|s| !s.trim().is_empty()),
                has_provider: rec.provider.as_ref().is_some_and(|s| !s.trim().is_empty()),
                expected_nodes,
                updated_at,
                payload_bytes,
            }
        })
        .collect();

    let preset_records = load_presets(&conn, &mut warnings)?;
    let presets = preset_records
        .into_iter()
        .map(|rec| {
            let name = rec
                .meta
                .as_ref()
                .and_then(|m| m.name.as_deref())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&rec.id)
                .to_string();
            let has_rules = rec
                .rules_body
                .as_ref()
                .is_some_and(|s| !s.trim().is_empty());
            let rule_lines_estimate = rec
                .rules_body
                .as_deref()
                .map(estimate_rule_lines)
                .unwrap_or(0);
            LegacyPresetPreview {
                id: rec.id,
                name,
                has_rules,
                rule_lines_estimate,
            }
        })
        .collect();

    let state = match load_state_settings(&conn, &mut warnings)? {
        Some(s) => LegacyStatePreview {
            found: true,
            kill_switch: s.kill_switch,
            system_proxy: s.system_proxy,
            has_kill_switch_backup: is_non_empty_json(s.kill_switch_backup.as_ref()),
            has_proxy_backup: is_non_empty_json(s.proxy_backup.as_ref()),
            active_preset: s.preset.filter(|p| !p.trim().is_empty()),
        },
        None => LegacyStatePreview::default(),
    };

    Ok(LegacyInspection {
        db_path: db_path.display().to_string(),
        db_exists: true,
        wal_present,
        sources,
        presets,
        state,
        cleanup_preview,
        warnings,
    })
}

/// Идемпотентно импортирует данные из read-only базы Umiray 1.15.1 в `ProfileDocument`.
pub fn import_legacy_v1_into_profile(
    db_path: &Path,
    profile: &mut ProfileDocument,
    options: LegacyImportOptions,
) -> Result<LegacyImportReport, MigrationError> {
    let conn = open_legacy_readonly(db_path)?;
    let mut report = LegacyImportReport::default();
    let mut changed = false;

    let source_filter: Option<BTreeSet<String>> = options
        .source_ids
        .as_ref()
        .map(|ids| ids.iter().cloned().collect());
    let preset_filter: Option<BTreeSet<String>> = options
        .preset_ids
        .as_ref()
        .map(|ids| ids.iter().cloned().collect());

    if options.import_sources {
        let records = load_sources(&conn, &mut report.warnings)?;
        for rec in records {
            if let Some(filter) = &source_filter {
                if !filter.contains(&rec.id) {
                    continue;
                }
            }
            let item = import_single_source(rec, profile, &mut report, &mut changed);
            report.items.push(item);
        }
    }

    let mut imported_preset_map: BTreeMap<String, String> = BTreeMap::new();
    if options.import_presets {
        let records = load_presets(&conn, &mut report.warnings)?;
        for rec in records {
            if let Some(filter) = &preset_filter {
                if !filter.contains(&rec.id) {
                    continue;
                }
            }
            let v1_id = rec.id.clone();
            let v2_id = legacy_preset_id(&v1_id);
            let item = import_single_preset(rec, profile, &mut report, &mut changed);
            if !matches!(item.status, ImportItemStatus::Failed) {
                imported_preset_map.insert(v1_id, v2_id);
            }
            report.items.push(item);
        }
    }

    if options.import_state {
        if let Some(state) = load_state_settings(&conn, &mut report.warnings)? {
            let mut item_warnings = Vec::new();
            let mut state_changed = false;

            if let Some(ks) = state.kill_switch {
                if profile.protection.kill_switch_enabled != ks {
                    profile.protection.kill_switch_enabled = ks;
                    state_changed = true;
                }
            }

            if is_non_empty_json(state.kill_switch_backup.as_ref()) {
                item_warnings.push(
                    "Обнаружена резервная копия killSwitchBackup из v1 (не импортируется автоматически)"
                        .to_string(),
                );
            }
            if is_non_empty_json(state.proxy_backup.as_ref()) {
                item_warnings.push(
                    "Обнаружена резервная копия proxyBackup из v1 (не импортируется автоматически)"
                        .to_string(),
                );
            }

            if options.set_active_preset {
                if let Some(preset_ref) = state.preset.as_deref().filter(|s| !s.trim().is_empty()) {
                    let target_route_id = imported_preset_map
                        .get(preset_ref)
                        .cloned()
                        .or_else(|| {
                            let candidate = legacy_preset_id(preset_ref);
                            profile
                                .route_profiles
                                .iter()
                                .find(|rp| rp.id == candidate || rp.name == preset_ref)
                                .map(|rp| rp.id.clone())
                        });
                    match target_route_id {
                        Some(route_id) => {
                            if let Some(conn_profile) = profile.active_connection_mut() {
                                if conn_profile.route_profile_id != route_id {
                                    conn_profile.route_profile_id = route_id;
                                    state_changed = true;
                                }
                            }
                        }
                        None => item_warnings.push(format!(
                            "Активный пресет v1 «{preset_ref}» не найден среди импортированных профилей маршрутов"
                        )),
                    }
                }
            }

            if state_changed {
                changed = true;
                report.state_applied = true;
            }

            report.items.push(ImportItemReport {
                kind: "state".to_string(),
                id: "settings".to_string(),
                name: Some("settings".to_string()),
                status: if state_changed {
                    ImportItemStatus::Imported
                } else {
                    ImportItemStatus::Skipped
                },
                imported_count: usize::from(state_changed),
                skipped_count: usize::from(!state_changed),
                warnings: item_warnings,
                error: None,
            });
        }
    }

    if changed {
        profile.revision = profile.revision.next();
    }

    Ok(report)
}

/// Удаляет устаревшие ярлыки автозапуска (`umiray.desktop`, `umiray-restore.desktop`) и
/// `run/sources/*.yaml`, никогда не трогая `umiray.db`.
pub fn execute_legacy_cleanup(
    data_dir: &Path,
    autostart_dir: &Path,
) -> Result<LegacyCleanupReport, MigrationError> {
    let mut report = LegacyCleanupReport::default();

    let db_path = data_dir.join(LEGACY_DB_FILENAME);
    if db_path.is_file() {
        report.preserved_db_path = Some(db_path);
    }

    for filename in LEGACY_AUTOSTART_FILES {
        let path = autostart_dir.join(filename);
        remove_if_exists(&path, &mut report)?;
    }

    let run_sources_dir = data_dir.join("run").join("sources");
    if run_sources_dir.is_dir() {
        let entries = fs::read_dir(&run_sources_dir).map_err(|e| MigrationError::Io {
            path: run_sources_dir.display().to_string(),
            message: e.to_string(),
        })?;
        let mut yaml_paths = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| MigrationError::Io {
                path: run_sources_dir.display().to_string(),
                message: e.to_string(),
            })?;
            let path = entry.path();
            if path.is_file() && is_yaml_file(&path) {
                yaml_paths.push(path);
            }
        }
        yaml_paths.sort();
        for path in yaml_paths {
            remove_if_exists(&path, &mut report)?;
        }
    }

    Ok(report)
}

fn collect_cleanup_preview(data_dir: &Path, autostart_dir: &Path) -> LegacyCleanupPreview {
    let mut preview = LegacyCleanupPreview::default();

    let db_path = data_dir.join(LEGACY_DB_FILENAME);
    if db_path.is_file() {
        preview.db_preserved_path = Some(db_path);
    }

    for filename in LEGACY_AUTOSTART_FILES {
        let path = autostart_dir.join(filename);
        if path.is_file() {
            preview.autostart_entries.push(path);
        }
    }

    let run_sources_dir = data_dir.join("run").join("sources");
    if let Ok(entries) = fs::read_dir(&run_sources_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() && is_yaml_file(&path) {
                preview.runtime_source_yamls.push(path);
            }
        }
        preview.runtime_source_yamls.sort();
    }

    preview
}

fn remove_if_exists(path: &Path, report: &mut LegacyCleanupReport) -> Result<(), MigrationError> {
    if path.file_name().and_then(|n| n.to_str()) == Some(LEGACY_DB_FILENAME) {
        return Ok(());
    }
    if path.exists() {
        fs::remove_file(path).map_err(|e| MigrationError::Io {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
        report.removed_paths.push(path.to_path_buf());
    } else {
        report.missing_paths.push(path.to_path_buf());
    }
    Ok(())
}

fn is_yaml_file(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml"))
}

fn import_single_source(
    rec: LegacySourceRecord,
    profile: &mut ProfileDocument,
    report: &mut LegacyImportReport,
    changed: &mut bool,
) -> ImportItemReport {
    let meta = rec.meta.as_ref();
    let v2_source_id = legacy_source_id(&rec.id);
    let source_name = meta
        .and_then(|m| m.name.as_deref())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&rec.id)
        .to_string();
    let url = meta
        .and_then(|m| m.url.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let updated_at = meta.and_then(|m| parse_optional_u64(m.updated.as_ref()));
    let kind = if url.is_some() {
        SourceKind::SubscriptionUrl
    } else {
        SourceKind::ImportedFile
    };

    let mut warnings = Vec::new();
    if rec.meta_parse_error {
        warnings.push("Повреждённый JSON meta у источника v1; использован fallback по ID".to_string());
    }

    let source_obj = Source {
        id: v2_source_id.clone(),
        name: source_name.clone(),
        kind,
        url,
        etag: None,
        updated_at,
        enabled: true,
    };

    let mut source_changed = false;
    let source_existed = if let Some(existing) = profile
        .sources
        .iter_mut()
        .find(|s| s.id == v2_source_id)
    {
        if existing != &source_obj {
            *existing = source_obj;
            source_changed = true;
            report.sources_updated += 1;
            *changed = true;
        }
        true
    } else {
        profile.sources.push(source_obj);
        source_changed = true;
        report.sources_imported += 1;
        *changed = true;
        false
    };

    let payload = rec
        .raw
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| rec.provider.as_deref().filter(|s| !s.trim().is_empty()));

    let mut nodes_added = 0usize;
    let mut nodes_skipped = 0usize;
    let mut parse_failed = None;

    if let Some(raw_text) = payload {
        match parse_untrusted_payload(raw_text) {
            Ok(outcome) => {
                for w in outcome.warnings {
                    warnings.push(format!("строка {}: {}", w.index, w.reason));
                    nodes_skipped += 1;
                }
                if !outcome.ignored_untrusted_sections.is_empty() {
                    warnings.push(format!(
                        "Проигнорированы недоверенные секции: {}",
                        outcome.ignored_untrusted_sections.join(", ")
                    ));
                }

                let mut seen_fp: BTreeSet<String> = profile
                    .nodes
                    .iter()
                    .filter(|n| n.source_id == v2_source_id)
                    .filter_map(|n| n.external_key.clone())
                    .collect();

                for parsed in outcome.nodes {
                    if !seen_fp.insert(parsed.fingerprint.clone()) {
                        nodes_skipped += 1;
                        continue;
                    }
                    let node_id = format!("legacy-node-{}-{}", sanitize_id(&rec.id), &parsed.fingerprint[..12]);
                    if profile.nodes.iter().any(|n| n.id == node_id) {
                        nodes_skipped += 1;
                        continue;
                    }
                    profile.nodes.push(Node {
                        id: node_id,
                        source_id: v2_source_id.clone(),
                        external_key: Some(parsed.fingerprint),
                        display_name: parsed.display_name,
                        favorite: false,
                        protocol: parsed.protocol,
                        override_cfg: None,
                        dialer_node_id: None,
                    });
                    nodes_added += 1;
                    *changed = true;
                }
            }
            Err(err) => {
                parse_failed = Some(err.to_string());
                warnings.push(format!("Не удалось разобрать узлы источника: {err}"));
            }
        }
    }

    report.nodes_added += nodes_added;
    report.nodes_skipped += nodes_skipped;

    let status = if parse_failed.is_some() && !source_existed {
        ImportItemStatus::Partial
    } else if parse_failed.is_some() {
        ImportItemStatus::Partial
    } else if !source_existed {
        ImportItemStatus::Imported
    } else if source_changed || nodes_added > 0 {
        ImportItemStatus::Updated
    } else {
        ImportItemStatus::Skipped
    };

    ImportItemReport {
        kind: "source".to_string(),
        id: rec.id,
        name: Some(source_name),
        status,
        imported_count: nodes_added,
        skipped_count: nodes_skipped,
        warnings,
        error: parse_failed,
    }
}

fn import_single_preset(
    rec: LegacyPresetRecord,
    profile: &mut ProfileDocument,
    report: &mut LegacyImportReport,
    changed: &mut bool,
) -> ImportItemReport {
    let v2_preset_id = legacy_preset_id(&rec.id);
    let preset_name = rec
        .meta
        .as_ref()
        .and_then(|m| m.name.as_deref())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&rec.id)
        .to_string();

    let mut warnings = Vec::new();
    if rec.meta_parse_error {
        warnings.push("Повреждённый JSON meta у пресета v1; использован fallback по ID".to_string());
    }

    let (rules, default_action, skipped_rules) = match rec.rules_body.as_deref() {
        Some(body) if !body.trim().is_empty() => {
            parse_legacy_rules(&rec.id, body, profile, &mut warnings)
        }
        _ => (Vec::new(), RuleAction::Direct, 0),
    };

    let route_obj = RouteProfile {
        id: v2_preset_id.clone(),
        name: preset_name.clone(),
        default_action,
        rules,
        dns_policy: DnsPolicy::default(),
        dns_authority: DnsAuthority::EngineManaged,
    };

    let rules_count = route_obj.rules.len();
    let mut preset_changed = false;
    let status = if let Some(existing) = profile
        .route_profiles
        .iter_mut()
        .find(|rp| rp.id == v2_preset_id)
    {
        if existing != &route_obj {
            *existing = route_obj;
            preset_changed = true;
            report.presets_updated += 1;
            report.rules_added += rules_count;
            *changed = true;
            if skipped_rules > 0 {
                ImportItemStatus::Partial
            } else {
                ImportItemStatus::Updated
            }
        } else {
            ImportItemStatus::Skipped
        }
    } else {
        profile.route_profiles.push(route_obj);
        preset_changed = true;
        report.presets_imported += 1;
        report.rules_added += rules_count;
        *changed = true;
        if skipped_rules > 0 {
            ImportItemStatus::Partial
        } else {
            ImportItemStatus::Imported
        }
    };

    report.rules_skipped += skipped_rules;

    ImportItemReport {
        kind: "preset".to_string(),
        id: rec.id,
        name: Some(preset_name),
        status,
        imported_count: if preset_changed { rules_count } else { 0 },
        skipped_count: skipped_rules,
        warnings,
        error: None,
    }
}

fn parse_legacy_rules(
    preset_id: &str,
    body: &str,
    profile: &ProfileDocument,
    warnings: &mut Vec<String>,
) -> (Vec<Rule>, RuleAction, usize) {
    let lines = extract_rule_lines(body, warnings);
    let mut rules = Vec::new();
    let mut default_action = RuleAction::Direct;
    let mut skipped = 0usize;
    let safe_preset = sanitize_id(preset_id);

    for (idx, raw_line) in lines.into_iter().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split(',').map(str::trim).collect();
        let kind = parts[0].to_ascii_uppercase();

        if kind == "MATCH" {
            if parts.len() < 2 || parts[1].is_empty() {
                warnings.push(format!("правило #{}: отсутствует действие в MATCH", idx + 1));
                skipped += 1;
                continue;
            }
            match resolve_rule_action(parts[1], profile) {
                Some(action) => default_action = action,
                None => {
                    warnings.push(format!(
                        "правило #{}: неизвестная цель «{}» в MATCH",
                        idx + 1,
                        parts[1]
                    ));
                    skipped += 1;
                }
            }
            continue;
        }

        if parts.len() < 3 || parts[1].is_empty() || parts[2].is_empty() {
            warnings.push(format!(
                "правило #{}: недостаточно полей для «{kind}»",
                idx + 1
            ));
            skipped += 1;
            continue;
        }

        let value = parts[1];
        let target = parts[2];
        let no_resolve = parts[3..]
            .iter()
            .any(|opt| opt.eq_ignore_ascii_case("no-resolve"));

        let matcher = match kind.as_str() {
            "DOMAIN" => RuleMatcher::Domain {
                value: value.to_string(),
            },
            "DOMAIN-SUFFIX" => RuleMatcher::DomainSuffix {
                value: value.to_string(),
            },
            "IP-CIDR" => {
                if !is_valid_ipv4_cidr(value) {
                    warnings.push(format!("правило #{}: некорректный IP-CIDR «{value}»", idx + 1));
                    skipped += 1;
                    continue;
                }
                RuleMatcher::Cidr {
                    value: value.to_string(),
                    no_resolve,
                }
            }
            "IP-CIDR6" => {
                if !is_valid_ipv6_cidr(value) {
                    warnings.push(format!("правило #{}: некорректный IP-CIDR6 «{value}»", idx + 1));
                    skipped += 1;
                    continue;
                }
                RuleMatcher::Cidr {
                    value: value.to_string(),
                    no_resolve,
                }
            }
            "RULE-SET" => RuleMatcher::RuleSet {
                id: value.to_string(),
            },
            "PROCESS-NAME" => RuleMatcher::Process {
                name: value.to_string(),
            },
            other => {
                warnings.push(format!(
                    "правило #{}: неподдерживаемый тип «{other}»",
                    idx + 1
                ));
                skipped += 1;
                continue;
            }
        };

        let Some(action) = resolve_rule_action(target, profile) else {
            warnings.push(format!(
                "правило #{}: неизвестная цель «{target}»",
                idx + 1
            ));
            skipped += 1;
            continue;
        };

        let rule_id = format!("legacy-rule-{safe_preset}-{:04}", rules.len() + 1);
        rules.push(Rule {
            id: rule_id,
            matcher,
            action,
            only_engines: None,
        });
    }

    (rules, default_action, skipped)
}

fn extract_rule_lines(body: &str, warnings: &mut Vec<String>) -> Vec<String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    if trimmed.starts_with("rules:")
        || trimmed.lines().any(|l| l.trim_start().starts_with("rules:"))
        || trimmed.starts_with('-')
    {
        match serde_yaml::from_str::<serde_yaml::Value>(trimmed) {
            Ok(serde_yaml::Value::Mapping(map)) => {
                if let Some(serde_yaml::Value::Sequence(seq)) =
                    map.get(serde_yaml::Value::String("rules".to_string()))
                {
                    return seq
                        .iter()
                        .filter_map(|v| v.as_str().map(ToString::to_string))
                        .collect();
                }
            }
            Ok(serde_yaml::Value::Sequence(seq)) => {
                return seq
                    .iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect();
            }
            Ok(_) => {}
            Err(_) => {
                warnings.push("Не удалось разобрать rules как YAML; применён построчный разбор".to_string());
            }
        }
    }

    trimmed.lines().map(ToString::to_string).collect()
}

fn estimate_rule_lines(body: &str) -> usize {
    let mut ignored = Vec::new();
    extract_rule_lines(body, &mut ignored)
        .into_iter()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .count()
}

fn resolve_rule_action(target: &str, profile: &ProfileDocument) -> Option<RuleAction> {
    let upper = target.trim().to_ascii_uppercase();
    match upper.as_str() {
        "DIRECT" => return Some(RuleAction::Direct),
        "REJECT" | "REJECT-DROP" | "BLOCK" => return Some(RuleAction::Block),
        _ => {}
    }

    let trimmed = target.trim();
    if let Some(group) = profile
        .groups
        .iter()
        .find(|g| g.id == trimmed || g.name.eq_ignore_ascii_case(trimmed))
    {
        return Some(RuleAction::Group {
            group_id: group.id.clone(),
        });
    }
    if let Some(node) = profile
        .nodes
        .iter()
        .find(|n| n.id == trimmed || n.display_name.eq_ignore_ascii_case(trimmed))
    {
        return Some(RuleAction::Node {
            node_id: node.id.clone(),
        });
    }
    None
}

fn is_valid_ipv4_cidr(cidr: &str) -> bool {
    let Some((addr_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u8>() else {
        return false;
    };
    prefix <= 32 && addr_str.parse::<Ipv4Addr>().is_ok()
}

fn is_valid_ipv6_cidr(cidr: &str) -> bool {
    let Some((addr_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u8>() else {
        return false;
    };
    prefix <= 128 && addr_str.parse::<Ipv6Addr>().is_ok()
}

fn open_legacy_readonly(db_path: &Path) -> Result<Connection, MigrationError> {
    if !db_path.is_file() {
        return Err(MigrationError::DbNotFound {
            path: db_path.display().to_string(),
        });
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(db_path, flags).map_err(|e| MigrationError::Sqlite {
        context: "open read-only".to_string(),
        message: e.to_string(),
    })?;
    let _ = conn.busy_timeout(Duration::from_secs(5));
    let _ = conn.pragma_update(None, "query_only", "ON");
    Ok(conn)
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool, MigrationError> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [name],
        |row| row.get::<_, i64>(0),
    )
    .map(|v| v != 0)
    .map_err(|e| MigrationError::Sqlite {
        context: format!("check table {name}"),
        message: e.to_string(),
    })
}

fn load_kv_table(conn: &Connection, table: &str) -> Result<Vec<LegacyKvRow>, MigrationError> {
    if !table_exists(conn, table)? {
        return Ok(Vec::new());
    }
    let sql = format!("SELECT id, part, body FROM \"{table}\" ORDER BY id, part");
    let mut stmt = conn.prepare(&sql).map_err(|e| MigrationError::Sqlite {
        context: format!("prepare {table}"),
        message: e.to_string(),
    })?;
    let rows = stmt
        .query_map([], |row| {
            Ok(LegacyKvRow {
                id: row.get(0)?,
                part: row.get(1)?,
                body: row.get(2)?,
            })
        })
        .map_err(|e| MigrationError::Sqlite {
            context: format!("query {table}"),
            message: e.to_string(),
        })?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| MigrationError::Sqlite {
            context: format!("row {table}"),
            message: e.to_string(),
        })?);
    }
    Ok(out)
}

fn load_sources(
    conn: &Connection,
    warnings: &mut Vec<String>,
) -> Result<Vec<LegacySourceRecord>, MigrationError> {
    let rows = load_kv_table(conn, "sources")?;
    let mut grouped: BTreeMap<String, LegacySourceRecord> = BTreeMap::new();
    for row in rows {
        let entry = grouped
            .entry(row.id.clone())
            .or_insert_with(|| LegacySourceRecord {
                id: row.id.clone(),
                ..LegacySourceRecord::default()
            });
        match row.part.as_str() {
            "meta" => match serde_json::from_str::<LegacySourceMeta>(&row.body) {
                Ok(meta) => {
                    if let Some(id) = &meta.id {
                        if !id.trim().is_empty() && id != &entry.id {
                            entry.id = entry.id.clone();
                        }
                    }
                    entry.meta = Some(meta);
                }
                Err(_) => {
                    entry.meta_parse_error = true;
                    warnings.push(format!("source «{}»: некорректный JSON в part=meta", row.id));
                }
            },
            "raw" => entry.raw = Some(row.body),
            "provider" => entry.provider = Some(row.body),
            _ => {}
        }
    }
    Ok(grouped.into_values().collect())
}

fn load_presets(
    conn: &Connection,
    warnings: &mut Vec<String>,
) -> Result<Vec<LegacyPresetRecord>, MigrationError> {
    let rows = load_kv_table(conn, "presets")?;
    let mut grouped: BTreeMap<String, LegacyPresetRecord> = BTreeMap::new();
    for row in rows {
        let entry = grouped
            .entry(row.id.clone())
            .or_insert_with(|| LegacyPresetRecord {
                id: row.id.clone(),
                ..LegacyPresetRecord::default()
            });
        match row.part.as_str() {
            "meta" => match serde_json::from_str::<LegacyPresetMeta>(&row.body) {
                Ok(meta) => {
                    if let Some(id) = &meta.id {
                        if !id.trim().is_empty() && id != &entry.id {
                            entry.id = entry.id.clone();
                        }
                    }
                    entry.meta = Some(meta);
                }
                Err(_) => {
                    entry.meta_parse_error = true;
                    warnings.push(format!("preset «{}»: некорректный JSON в part=meta", row.id));
                }
            },
            "rules" => entry.rules_body = Some(row.body),
            _ => {}
        }
    }
    Ok(grouped.into_values().collect())
}

fn load_state_settings(
    conn: &Connection,
    warnings: &mut Vec<String>,
) -> Result<Option<LegacyStateSettings>, MigrationError> {
    if !table_exists(conn, "state")? {
        return Ok(None);
    }
    let body: Option<String> = match conn.query_row(
        "SELECT body FROM \"state\" WHERE id = 'settings' AND part = ''",
        [],
        |row| row.get(0),
    ) {
        Ok(b) => Some(b),
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        Err(e) => {
            return Err(MigrationError::Sqlite {
                context: "query state settings".to_string(),
                message: e.to_string(),
            })
        }
    };
    let Some(json_text) = body else {
        return Ok(None);
    };
    match serde_json::from_str::<LegacyStateSettings>(&json_text) {
        Ok(settings) => Ok(Some(settings)),
        Err(_) => {
            warnings.push("state/settings: некорректный JSON".to_string());
            Ok(None)
        }
    }
}

fn is_non_empty_json(val: Option<&serde_json::Value>) -> bool {
    match val {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::String(s)) => !s.trim().is_empty(),
        Some(serde_json::Value::Array(a)) => !a.is_empty(),
        Some(serde_json::Value::Object(m)) => !m.is_empty(),
        Some(serde_json::Value::Number(_)) => true,
    }
}

fn parse_optional_u64(val: Option<&serde_json::Value>) -> Option<u64> {
    match val {
        Some(serde_json::Value::Number(n)) => n.as_u64(),
        Some(serde_json::Value::String(s)) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn parse_optional_usize(val: Option<&serde_json::Value>) -> Option<usize> {
    match val {
        Some(serde_json::Value::Number(n)) => n.as_u64().and_then(|v| usize::try_from(v).ok()),
        Some(serde_json::Value::Array(a)) => Some(a.len()),
        Some(serde_json::Value::String(s)) => s.trim().parse::<usize>().ok(),
        _ => None,
    }
}

fn sanitize_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        let digest = Sha256::digest(raw.as_bytes());
        format!("{:02x}{:02x}{:02x}{:02x}", digest[0], digest[1], digest[2], digest[3])
    } else {
        trimmed
    }
}

fn legacy_source_id(v1_id: &str) -> String {
    format!("legacy-src-{}", sanitize_id(v1_id))
}

fn legacy_preset_id(v1_id: &str) -> String {
    format!("legacy-preset-{}", sanitize_id(v1_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::validate_profile;
    use uuid::Uuid;

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("umiray-mig-{label}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn init_legacy_db(path: &Path) -> Connection {
        let conn = Connection::open(path).expect("open writable legacy db");
        conn.pragma_update(None, "journal_mode", "WAL")
            .expect("enable WAL");
        conn.execute_batch(
            "CREATE TABLE sources (id TEXT, part TEXT, body TEXT, PRIMARY KEY (id, part));
             CREATE TABLE presets (id TEXT, part TEXT, body TEXT, PRIMARY KEY (id, part));
             CREATE TABLE state (id TEXT, part TEXT, body TEXT, PRIMARY KEY (id, part));",
        )
        .expect("create legacy schema");
        conn
    }

    #[test]
    fn wal_readonly_inspect_and_no_secret_leak() {
        let dir = make_temp_dir("wal");
        let db_path = dir.join("umiray.db");
        let autostart = dir.join("autostart");
        fs::create_dir_all(&autostart).expect("autostart dir");
        fs::write(autostart.join("umiray.desktop"), "[Desktop Entry]").expect("desktop file");
        let run_sources = dir.join("run").join("sources");
        fs::create_dir_all(&run_sources).expect("run/sources dir");
        fs::write(run_sources.join("sub1.yaml"), "proxies: []\n").expect("yaml file");

        // Writer stays open in WAL mode with committed rows that may live in -wal.
        let writer = init_legacy_db(&db_path);
        let secret_uuid = "11111111-2222-3333-4444-555555555555";
        let secret_url = "https://sub.example.com/api?token=SUPERSECRETTOKEN";
        writer
            .execute(
                "INSERT INTO sources (id, part, body) VALUES (?1, 'meta', ?2)",
                (
                    "s1",
                    serde_json::json!({
                        "id": "s1",
                        "name": "Main Sub",
                        "url": secret_url,
                        "updated": 1700000000u64,
                        "nodes": 1
                    })
                    .to_string(),
                ),
            )
            .expect("insert source meta");
        writer
            .execute(
                "INSERT INTO sources (id, part, body) VALUES (?1, 'raw', ?2)",
                (
                    "s1",
                    format!("vless://{secret_uuid}@edge.example.com:443?sni=edge.example.com#FI-1"),
                ),
            )
            .expect("insert source raw");
        writer
            .execute(
                "INSERT INTO presets (id, part, body) VALUES ('p1', 'meta', ?1)",
                [serde_json::json!({"id": "p1", "name": "Work"}).to_string()],
            )
            .expect("insert preset meta");
        writer
            .execute(
                "INSERT INTO presets (id, part, body) VALUES ('p1', 'rules', ?1)",
                ["rules:\n  - DOMAIN,example.com,DIRECT\n  - MATCH,REJECT\n"],
            )
            .expect("insert preset rules");
        writer
            .execute(
                "INSERT INTO state (id, part, body) VALUES ('settings', '', ?1)",
                [serde_json::json!({
                    "killSwitch": true,
                    "killSwitchBackup": {"rules": "secret-backup"},
                    "proxyBackup": {"host": "127.0.0.1"},
                    "systemProxy": true,
                    "preset": "p1"
                })
                .to_string()],
            )
            .expect("insert state");

        let inspection = inspect_legacy_v1_db(&db_path, &dir, &autostart).expect("inspect");
        assert!(inspection.db_exists);
        assert_eq!(inspection.sources.len(), 1);
        assert!(inspection.sources[0].has_url);
        assert_eq!(inspection.sources[0].expected_nodes, Some(1));
        assert_eq!(inspection.presets.len(), 1);
        assert_eq!(inspection.presets[0].rule_lines_estimate, 2);
        assert!(inspection.state.found);
        assert_eq!(inspection.state.kill_switch, Some(true));
        assert!(inspection.state.has_kill_switch_backup);
        assert!(inspection.state.has_proxy_backup);
        assert_eq!(inspection.cleanup_preview.autostart_entries.len(), 1);
        assert_eq!(inspection.cleanup_preview.runtime_source_yamls.len(), 1);

        let inspect_json = serde_json::to_string(&inspection).expect("serialize inspection");
        assert!(!inspect_json.contains(secret_url));
        assert!(!inspect_json.contains(secret_uuid));
        assert!(!inspect_json.contains("secret-backup"));

        let mut profile = ProfileDocument::default();
        let report =
            import_legacy_v1_into_profile(&db_path, &mut profile, LegacyImportOptions::default())
                .expect("import");
        let report_json = serde_json::to_string(&report).expect("serialize report");
        assert!(!report_json.contains(secret_url));
        assert!(!report_json.contains(secret_uuid));
        assert!(!report_json.contains("secret-backup"));

        assert_eq!(report.sources_imported, 1);
        assert_eq!(report.nodes_added, 1);
        assert_eq!(report.presets_imported, 1);
        assert_eq!(report.rules_added, 1);
        assert!(report.state_applied);
        assert!(profile.protection.kill_switch_enabled);
        assert_eq!(
            profile.active_connection().unwrap().route_profile_id,
            "legacy-preset-p1"
        );
        assert!(validate_profile(&profile).is_ok());

        drop(writer);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn partial_import_bad_rules_and_idempotency() {
        let dir = make_temp_dir("partial");
        let db_path = dir.join("umiray.db");
        let writer = init_legacy_db(&db_path);

        writer
            .execute(
                "INSERT INTO sources (id, part, body) VALUES ('s1', 'meta', ?1)",
                [serde_json::json!({"id": "s1", "name": "Keep"}).to_string()],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO sources (id, part, body) VALUES ('s1', 'provider', ?1)",
                ["proxies:\n  - name: NodeA\n    type: trojan\n    server: a.example.com\n    port: 443\n    password: pw1\n"],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO sources (id, part, body) VALUES ('s2', 'meta', ?1)",
                [serde_json::json!({"id": "s2", "name": "Skip"}).to_string()],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO sources (id, part, body) VALUES ('s2', 'raw', 'not-a-valid-source')",
                [],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO presets (id, part, body) VALUES ('p1', 'meta', ?1)",
                [serde_json::json!({"id": "p1", "name": "Mixed"}).to_string()],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO presets (id, part, body) VALUES ('p1', 'rules', ?1)",
                [
                    "DOMAIN,one.example.com,DIRECT\n\
                     DOMAIN-SUFFIX,two.example.com,REJECT\n\
                     IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n\
                     IP-CIDR6,fd00::/8,DIRECT,no-resolve\n\
                     RULE-SET,ads,REJECT\n\
                     PROCESS-NAME,curl,DIRECT\n\
                     IP-CIDR,not-a-cidr,DIRECT\n\
                     UNKNOWN,foo,DIRECT\n\
                     MATCH,DIRECT\n",
                ],
            )
            .unwrap();

        let opts = LegacyImportOptions {
            import_sources: true,
            import_presets: true,
            import_state: false,
            source_ids: Some(vec!["s1".to_string()]),
            preset_ids: Some(vec!["p1".to_string()]),
            set_active_preset: false,
        };

        let mut profile = ProfileDocument::default();
        let first = import_legacy_v1_into_profile(&db_path, &mut profile, opts.clone())
            .expect("first import");
        assert_eq!(first.sources_imported, 1);
        assert_eq!(first.nodes_added, 1);
        assert_eq!(first.presets_imported, 1);
        assert_eq!(first.rules_added, 6);
        assert_eq!(first.rules_skipped, 2);
        assert_eq!(profile.sources.len(), 1);
        assert_eq!(profile.nodes.len(), 1);
        assert!(validate_profile(&profile).is_ok());

        let rev_after_first = profile.revision;
        let snapshot_after_first = profile.clone();

        let second = import_legacy_v1_into_profile(&db_path, &mut profile, opts)
            .expect("second import");
        assert_eq!(second.sources_imported, 0);
        assert_eq!(second.sources_updated, 0);
        assert_eq!(second.nodes_added, 0);
        assert_eq!(second.presets_imported, 0);
        assert_eq!(second.presets_updated, 0);
        assert_eq!(profile.revision, rev_after_first);
        assert_eq!(profile, snapshot_after_first);
        assert!(validate_profile(&profile).is_ok());

        drop(writer);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_removes_legacy_files_and_keeps_db() {
        let dir = make_temp_dir("cleanup");
        let autostart = dir.join("autostart");
        let run_sources = dir.join("run").join("sources");
        fs::create_dir_all(&autostart).unwrap();
        fs::create_dir_all(&run_sources).unwrap();

        let db_path = dir.join("umiray.db");
        fs::write(&db_path, b"sqlite-keep").unwrap();
        let desktop1 = autostart.join("umiray.desktop");
        let desktop2 = autostart.join("umiray-restore.desktop");
        let other_desktop = autostart.join("other.desktop");
        fs::write(&desktop1, b"1").unwrap();
        fs::write(&desktop2, b"2").unwrap();
        fs::write(&other_desktop, b"keep").unwrap();
        let yaml1 = run_sources.join("a.yaml");
        let txt_keep = run_sources.join("note.txt");
        fs::write(&yaml1, b"proxies: []").unwrap();
        fs::write(&txt_keep, b"keep").unwrap();

        let report = execute_legacy_cleanup(&dir, &autostart).expect("cleanup");
        assert_eq!(report.preserved_db_path, Some(db_path.clone()));
        assert!(db_path.is_file());
        assert!(!desktop1.exists());
        assert!(!desktop2.exists());
        assert!(other_desktop.is_file());
        assert!(!yaml1.exists());
        assert!(txt_keep.is_file());
        assert_eq!(report.removed_paths.len(), 3);

        let _ = fs::remove_dir_all(&dir);
    }
}
