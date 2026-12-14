//! Предварительная проверка файлов правил `.qdr` и сравнение снимков маршрутизации qd (P1 #2, P2 #4).
//!
//! Ядро qd v0.4.5-alpha применяет секции `.qdr` последовательно без транзакции БД:
//! отказ на середине оставляет часть новых правил записанной. Поэтому клиент проверяет
//! ограничения размера до чтения файла, формат, совместимость ОС, нормализованные домены
//! и роли всех секций по правилам `internal/clientstate/rules.go` и
//! `internal/clientapi/rulesfile.go` до отправки ядру, а при отказе или восстановлении
//! сравнивает назначения по целям и ролям (без временных `id`, порядка и счётчиков).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use base64::Engine as _;
use flate2::read::DeflateDecoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{AppError, Result};

pub const MAX_QDR_ENCODED_BYTES: usize = 512 * 1024;
/// Совпадает с `io.LimitReader(flate.NewReader(...), 1<<20)` в qd `internal/clientapi/rulesfile.go`.
pub const MAX_QDR_DECODED_BYTES: usize = 1024 * 1024;

pub fn current_qd_os() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        "other"
    }
}

/// Прочитать файл `.qdr` с проверкой лимита размера до загрузки всего файла в память.
pub fn read_qdr_file(path: &Path) -> Result<String> {
    let meta = fs::metadata(path)
        .map_err(|e| AppError::io(format!("Не удалось прочитать {}: {e}", path.display())))?;
    if meta.len() > MAX_QDR_ENCODED_BYTES as u64 {
        return Err(AppError::invalid(
            "Файл правил .qdr слишком большой (предел 512 КБ)",
        ));
    }
    let file = File::open(path)
        .map_err(|e| AppError::io(format!("Не удалось открыть {}: {e}", path.display())))?;
    let mut buf = Vec::new();
    file.take(MAX_QDR_ENCODED_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| AppError::io(format!("Не удалось прочитать {}: {e}", path.display())))?;
    if buf.len() > MAX_QDR_ENCODED_BYTES {
        return Err(AppError::invalid(
            "Файл правил .qdr слишком большой (предел 512 КБ)",
        ));
    }
    String::from_utf8(buf)
        .map_err(|_| AppError::invalid("Файл правил .qdr содержит некорректную кодировку UTF-8"))
}

fn is_valid_default_role(role: &str) -> bool {
    matches!(role, "direct" | "tunnel")
}

/// Роли `clientstate.ValidRole` в qd: пустая строка недопустима для процессов и доменов.
fn is_valid_strict_role(role: &str) -> bool {
    matches!(
        role,
        "default" | "direct" | "tunnel" | "egress" | "noEgress"
    )
}

/// Роли `ReplaceBundleRoles` в qd: пустая строка трактуется как наследование (`default`).
fn is_valid_bundle_role(role: &str) -> bool {
    role.is_empty() || is_valid_strict_role(role)
}

/// Нормализация домена, совпадающая с `clientstate.CleanDomain` в qd v0.4.5-alpha.
pub fn clean_domain(raw: &str) -> String {
    let mut name = raw.trim().to_ascii_lowercase();
    if let Some(at) = name.find("://") {
        name = name[at + 3..].to_string();
    }
    if let Some(at) = name.find(['/', '?', '#']) {
        name.truncate(at);
    }
    if let Some(rest) = name.strip_prefix("*.") {
        name = rest.to_string();
    }
    name.trim_matches(|c| c == '.' || c == ' ').to_string()
}

/// Проверить формат `.qdr` до передачи ядру: префикс `qdr1.`, размер, raw base64url,
/// deflate (лимит 1 МБ как в qd), совместимость ОС, нормализованные домены и роли секций.
pub fn validate_qdr(code: &str, current_os: &str) -> Result<()> {
    let trimmed = code.trim();
    if trimmed.is_empty() {
        return Err(AppError::invalid("Файл правил .qdr пуст"));
    }
    if trimmed.len() > MAX_QDR_ENCODED_BYTES {
        return Err(AppError::invalid(
            "Файл правил .qdr слишком большой (предел 512 КБ)",
        ));
    }
    let Some(payload) = trimmed.strip_prefix("qdr1.") else {
        return Err(AppError::invalid(
            "Неверный формат файла правил .qdr (ожидается заголовок qdr1.)",
        ));
    };
    if payload.contains('=') {
        return Err(AppError::invalid(
            "Файл правил .qdr повреждён (недопустимое выравнивание base64)",
        ));
    }
    let compressed = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| AppError::invalid("Файл правил .qdr повреждён (ошибка base64)"))?;

    let mut decoder = DeflateDecoder::new(compressed.as_slice());
    let mut raw = Vec::new();
    decoder
        .by_ref()
        .take(MAX_QDR_DECODED_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| AppError::invalid("Файл правил .qdr повреждён (ошибка распаковки)"))?;
    if raw.len() > MAX_QDR_DECODED_BYTES {
        return Err(AppError::invalid(
            "Распакованный файл правил .qdr превышает предел 1 МБ",
        ));
    }

    let parsed: Value = serde_json::from_slice(&raw)
        .map_err(|_| AppError::invalid("Файл правил .qdr содержит некорректный JSON"))?;
    let Some(obj) = parsed.as_object() else {
        return Err(AppError::invalid(
            "Файл правил .qdr должен содержать JSON-объект",
        ));
    };

    // В qd `if f.OS != runtime.GOOS` отклоняет отсутствующее, пустое или чужое поле os.
    let os = obj
        .get("os")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::invalid("В файле .qdr отсутствует корректное поле os"))?;
    if os != current_os {
        return Err(AppError::invalid(format!(
            "Эти правила сохранены для {os} и не совместимы с {current_os}"
        )));
    }

    let default_role = obj.get("d").and_then(Value::as_str).ok_or_else(|| {
        AppError::invalid("В файле .qdr отсутствует корректная роль по умолчанию")
    })?;
    if !is_valid_default_role(default_role) {
        return Err(AppError::invalid(format!(
            "Неизвестная роль по умолчанию в .qdr: {default_role}"
        )));
    }

    if let Some(rules_val) = obj.get("r").filter(|v| !v.is_null()) {
        let rows = rules_val
            .as_array()
            .ok_or_else(|| AppError::invalid("Секция приложений r в .qdr должна быть списком"))?;
        for row in rows {
            let cols = row.as_array().ok_or_else(|| {
                AppError::invalid("Запись приложения в .qdr имеет неверный формат")
            })?;
            if cols.len() != 3 {
                return Err(AppError::invalid(
                    "Запись приложения в .qdr должна содержать ровно 3 поля [процесс, путь, роль]",
                ));
            }
            let proc = cols[0]
                .as_str()
                .ok_or_else(|| AppError::invalid("Имя процесса в .qdr должно быть строкой"))?
                .trim();
            let _path = cols[1]
                .as_str()
                .ok_or_else(|| AppError::invalid("Путь приложения в .qdr должен быть строкой"))?;
            let role = cols[2]
                .as_str()
                .ok_or_else(|| AppError::invalid("Роль приложения в .qdr должна быть строкой"))?;
            if proc.is_empty() {
                return Err(AppError::invalid(
                    "В файле .qdr есть правило приложения без имени процесса",
                ));
            }
            if !is_valid_strict_role(role) {
                return Err(AppError::invalid(format!(
                    "Недопустимая роль «{role}» для приложения «{proc}» в .qdr"
                )));
            }
        }
    }

    if let Some(domains_val) = obj.get("n").filter(|v| !v.is_null()) {
        let rows = domains_val
            .as_array()
            .ok_or_else(|| AppError::invalid("Секция доменов n в .qdr должна быть списком"))?;
        for row in rows {
            let cols = row
                .as_array()
                .ok_or_else(|| AppError::invalid("Запись домена в .qdr имеет неверный формат"))?;
            if cols.len() != 2 {
                return Err(AppError::invalid(
                    "Запись домена в .qdr должна содержать ровно 2 поля [домен, роль]",
                ));
            }
            let raw_domain = cols[0]
                .as_str()
                .ok_or_else(|| AppError::invalid("Домен в .qdr должен быть строкой"))?;
            let role = cols[1]
                .as_str()
                .ok_or_else(|| AppError::invalid("Роль домена в .qdr должна быть строкой"))?;
            let cleaned = clean_domain(raw_domain);
            if cleaned.is_empty()
                || !cleaned.contains('.')
                || cleaned.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(AppError::invalid(format!(
                    "Некорректный домен в .qdr: «{raw_domain}»"
                )));
            }
            if !is_valid_strict_role(role) {
                return Err(AppError::invalid(format!(
                    "Недопустимая роль «{role}» для домена «{raw_domain}» в .qdr"
                )));
            }
        }
    }

    if let Some(bundles_val) = obj.get("b").filter(|v| !v.is_null()) {
        let rows = bundles_val
            .as_array()
            .ok_or_else(|| AppError::invalid("Секция наборов b в .qdr должна быть списком"))?;
        for row in rows {
            let cols = row
                .as_array()
                .ok_or_else(|| AppError::invalid("Запись набора в .qdr имеет неверный формат"))?;
            if cols.len() != 2 {
                return Err(AppError::invalid(
                    "Запись набора в .qdr должна содержать ровно 2 поля [набор, роль]",
                ));
            }
            let id = cols[0]
                .as_str()
                .ok_or_else(|| {
                    AppError::invalid("Идентификатор набора в .qdr должен быть строкой")
                })?
                .trim();
            let role = cols[1]
                .as_str()
                .ok_or_else(|| AppError::invalid("Роль набора в .qdr должна быть строкой"))?;
            if id.is_empty() {
                return Err(AppError::invalid(
                    "В файле .qdr есть правило набора без идентификатора",
                ));
            }
            if !is_valid_bundle_role(role) {
                return Err(AppError::invalid(format!(
                    "Недопустимая роль «{role}» для набора «{id}» в .qdr"
                )));
            }
        }
    }

    Ok(())
}

/// Нормализованный снимок маршрутизации qd: сопоставление по целям и ролям, без
/// временных `id`, порядка строк и счётчиков совпадений (P2 #4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedRouting {
    pub default_role: String,
    /// `target_key` (`p:<path_lower>` или `n:<proc_lower>`) -> `(display_target, role)`.
    pub rules: BTreeMap<String, (String, String)>,
    /// `clean_domain` -> `role`.
    pub domains: BTreeMap<String, String>,
    /// Только наборы с непустой и не-`default` ролью: `bundle_id` -> `role`.
    pub bundles: BTreeMap<String, String>,
}

impl NormalizedRouting {
    pub fn from_view(view: &Value) -> Self {
        let default_role = view
            .get("defaultRole")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let mut rules = BTreeMap::new();
        for item in view
            .get("rules")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let proc = item.get("process").and_then(Value::as_str).unwrap_or("");
            let path = item.get("path").and_then(Value::as_str).unwrap_or("");
            let role = item
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("default")
                .to_string();
            let key = if !path.is_empty() {
                format!("p:{}", path.to_ascii_lowercase())
            } else {
                format!("n:{}", proc.to_ascii_lowercase())
            };
            let display = if !path.is_empty() {
                path.to_string()
            } else {
                proc.to_string()
            };
            rules.insert(key, (display, role));
        }

        let mut domains = BTreeMap::new();
        for item in view
            .get("domains")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let domain = clean_domain(item.get("domain").and_then(Value::as_str).unwrap_or(""));
            let role = item
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("default")
                .to_string();
            if !domain.is_empty() {
                domains.insert(domain, role);
            }
        }

        let mut bundles = BTreeMap::new();
        for item in view
            .get("bundles")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let id = item.get("id").and_then(Value::as_str).unwrap_or("");
            let role = item.get("role").and_then(Value::as_str).unwrap_or("");
            if !id.is_empty() && !role.is_empty() && role != "default" {
                bundles.insert(id.to_string(), role.to_string());
            }
        }

        Self {
            default_role,
            rules,
            domains,
            bundles,
        }
    }

    /// Совпадают ли маршруты по MATCH, целям и ролям (игнорируя регистр отображения,
    /// временные ID, порядок и счётчики).
    pub fn matches(&self, other: &Self) -> bool {
        if self.default_role != other.default_role
            || self.domains != other.domains
            || self.bundles != other.bundles
            || self.rules.len() != other.rules.len()
        {
            return false;
        }
        self.rules
            .iter()
            .all(|(key, (_, role))| other.rules.get(key).is_some_and(|(_, r)| r == role))
    }
}

/// Структурированное описание конкретного расхождения маршрутизации (P2 #4).
/// Позволяет UI локализовать текст, показывать смену роли при равном числе правил
/// и скрывать пути/домены в приватном режиме.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum RulesDiff {
    DefaultRole {
        before: String,
        after: String,
    },
    ProcessAdded {
        target: String,
        role: String,
    },
    ProcessRemoved {
        target: String,
        role: String,
    },
    ProcessRoleChanged {
        target: String,
        before: String,
        after: String,
    },
    DomainAdded {
        domain: String,
        role: String,
    },
    DomainRemoved {
        domain: String,
        role: String,
    },
    DomainRoleChanged {
        domain: String,
        before: String,
        after: String,
    },
    BundleRoleChanged {
        id: String,
        before: String,
        after: String,
    },
    VerifyFailed,
}

/// Сравнение двух нормализованных снимков по MATCH, целям и ролям.
pub fn diff_routing_changes(
    before: &NormalizedRouting,
    after: &NormalizedRouting,
) -> Vec<RulesDiff> {
    let mut out = Vec::new();

    if before.default_role != after.default_role {
        out.push(RulesDiff::DefaultRole {
            before: before.default_role.clone(),
            after: after.default_role.clone(),
        });
    }

    for (key, (display, b_role)) in &before.rules {
        match after.rules.get(key) {
            None => out.push(RulesDiff::ProcessRemoved {
                target: display.clone(),
                role: b_role.clone(),
            }),
            Some((_, a_role)) if a_role != b_role => out.push(RulesDiff::ProcessRoleChanged {
                target: display.clone(),
                before: b_role.clone(),
                after: a_role.clone(),
            }),
            _ => {}
        }
    }
    for (key, (display, a_role)) in &after.rules {
        if !before.rules.contains_key(key) {
            out.push(RulesDiff::ProcessAdded {
                target: display.clone(),
                role: a_role.clone(),
            });
        }
    }

    for (domain, b_role) in &before.domains {
        match after.domains.get(domain) {
            None => out.push(RulesDiff::DomainRemoved {
                domain: domain.clone(),
                role: b_role.clone(),
            }),
            Some(a_role) if a_role != b_role => out.push(RulesDiff::DomainRoleChanged {
                domain: domain.clone(),
                before: b_role.clone(),
                after: a_role.clone(),
            }),
            _ => {}
        }
    }
    for (domain, a_role) in &after.domains {
        if !before.domains.contains_key(domain) {
            out.push(RulesDiff::DomainAdded {
                domain: domain.clone(),
                role: a_role.clone(),
            });
        }
    }

    let mut bundle_ids: Vec<&String> = before.bundles.keys().chain(after.bundles.keys()).collect();
    bundle_ids.sort();
    bundle_ids.dedup();
    for id in bundle_ids {
        let b_role = before
            .bundles
            .get(id)
            .map(String::as_str)
            .unwrap_or("default");
        let a_role = after
            .bundles
            .get(id)
            .map(String::as_str)
            .unwrap_or("default");
        if b_role != a_role {
            out.push(RulesDiff::BundleRoleChanged {
                id: id.clone(),
                before: b_role.to_string(),
                after: a_role.to_string(),
            });
        }
    }

    out
}

/// Удобная обёртка сравнения двух ответов `GET /client/api/routing`.
pub fn diff_routing(before: &Value, after: &Value) -> Vec<RulesDiff> {
    diff_routing_changes(
        &NormalizedRouting::from_view(before),
        &NormalizedRouting::from_view(after),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use serde_json::json;
    use std::io::Write;

    fn encode_qdr(value: &Value) -> String {
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(value.to_string().as_bytes()).unwrap();
        let compressed = enc.finish().unwrap();
        format!(
            "qdr1.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(compressed)
        )
    }

    #[test]
    fn validates_qdr_structure_os_and_roles_across_all_sections() {
        let malformed =
            encode_qdr(&json!({"os":"linux","d":"direct","r":[],"n":[["localhost","direct"]]}));
        assert!(
            validate_qdr(&malformed, "linux").is_err(),
            "accepted single label domain"
        );

        let ok = encode_qdr(&json!({
            "os": "linux",
            "d": "tunnel",
            "r": [["firefox", "/usr/bin/firefox", "default"]],
            "n": [["example.com", "direct"], ["*.sub.example.org", "tunnel"]],
            "b": [["ai", "egress"], ["games", ""]]
        }));
        assert!(validate_qdr(&ok, "linux").is_ok());

        // Пустой валидный экспорт (как у штатного ExportRules без доменов и наборов).
        let minimal = encode_qdr(&json!({"os": "linux", "d": "tunnel", "r": []}));
        assert!(validate_qdr(&minimal, "linux").is_ok());

        // Отсутствие разделов r/n/b допустимо (означает их очистку в QD).
        let cleared = encode_qdr(&json!({"os": "linux", "d": "direct"}));
        assert!(validate_qdr(&cleared, "linux").is_ok());

        // Incompatible OS, missing OS, wrong case OS rejected before touching QD.
        assert!(validate_qdr(&ok, "windows").is_err());
        assert!(validate_qdr(&encode_qdr(&json!({"d": "direct"})), "linux").is_err());
        assert!(validate_qdr(&encode_qdr(&json!({"os": "", "d": "direct"})), "linux").is_err());
        assert!(
            validate_qdr(&encode_qdr(&json!({"os": "Linux", "d": "direct"})), "linux").is_err()
        );

        // Invalid default role.
        let bad_default = encode_qdr(&json!({"os": "linux", "d": "egress"}));
        assert!(validate_qdr(&bad_default, "linux").is_err());
        assert!(validate_qdr(&encode_qdr(&json!({"os": "linux", "d": ""})), "linux").is_err());

        // Empty role rejected for processes and domains (QD ValidRole rejects "").
        let empty_app_role = encode_qdr(&json!({
            "os": "linux", "d": "direct", "r": [["foo", "", ""]]
        }));
        assert!(validate_qdr(&empty_app_role, "linux").is_err());
        let empty_domain_role = encode_qdr(&json!({
            "os": "linux", "d": "direct", "n": [["example.com", ""]]
        }));
        assert!(validate_qdr(&empty_domain_role, "linux").is_err());

        // Domains without dot after CleanDomain rejected.
        for bad_dom in [
            "localhost",
            "*.localhost",
            "https://localhost/path",
            "..foo..",
            "  ",
            "bad domain.com",
        ] {
            let code = encode_qdr(&json!({
                "os": "linux", "d": "direct", "r": [], "n": [[bad_dom, "direct"]]
            }));
            assert!(
                validate_qdr(&code, "linux").is_err(),
                "domain {bad_dom:?} must be rejected"
            );
        }

        // Wrong tuple lengths / types rejected.
        let short_app =
            encode_qdr(&json!({"os": "linux", "d": "direct", "r": [["foo", "direct"]]}));
        assert!(validate_qdr(&short_app, "linux").is_err());
        let long_domain =
            encode_qdr(&json!({"os": "linux", "d": "direct", "n": [["a.com", "direct", "extra"]]}));
        assert!(validate_qdr(&long_domain, "linux").is_err());
        let bad_type =
            encode_qdr(&json!({"os": "linux", "d": "direct", "r": [[123, "", "direct"]]}));
        assert!(validate_qdr(&bad_type, "linux").is_err());

        // Invalid bundle role.
        let bad_bundle = encode_qdr(&json!({
            "os": "linux", "d": "direct", "b": [["ai", "weird"]]
        }));
        assert!(validate_qdr(&bad_bundle, "linux").is_err());

        // Corrupted / padded base64 / wrong prefix / empty.
        assert!(validate_qdr("", "linux").is_err());
        assert!(validate_qdr("not-qdr", "linux").is_err());
        assert!(validate_qdr("qdr1.!!!invalid!!!", "linux").is_err());
        assert!(validate_qdr(&format!("{minimal}="), "linux").is_err());
    }

    #[test]
    fn read_qdr_file_rejects_oversized_file_before_loading() {
        let dir = std::env::temp_dir().join(format!("umiray-qdr-size-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let big = dir.join("big.qdr");
        fs::write(&big, vec![b'a'; MAX_QDR_ENCODED_BYTES + 16]).unwrap();
        let err = read_qdr_file(&big).unwrap_err();
        assert!(err.to_string().contains("512"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_routing_ignores_temp_ids_order_and_counters_and_shows_equal_count_role_changes() {
        let before = json!({
            "defaultRole": "tunnel",
            "rules": [{"id": 1, "process": "demo", "path": "/bin/demo", "role": "direct", "matched": 10}],
            "domains": [{"id": 1, "domain": "example.com", "role": "tunnel", "matched": 3}],
            "bundles": [{"id": "ai", "role": "direct", "matched": 2}, {"id": "games", "role": "default"}]
        });
        let same = json!({
            "defaultRole": "tunnel",
            "rules": [{"id": 99, "process": "demo", "path": "/bin/demo", "role": "direct", "matched": 0}],
            "domains": [{"id": 55, "domain": "EXAMPLE.COM", "role": "tunnel", "matched": 99}],
            "bundles": [{"id": "ai", "role": "direct", "matched": 0}]
        });
        assert!(diff_routing(&before, &same).is_empty());
        assert!(NormalizedRouting::from_view(&before).matches(&NormalizedRouting::from_view(&same)));

        // Equal count (1 -> 1) role change on process, domain and bundle must be reported explicitly.
        let mutated = json!({
            "defaultRole": "direct",
            "rules": [{"id": 2, "process": "demo", "path": "/bin/demo", "role": "tunnel"}],
            "domains": [{"id": 2, "domain": "example.com", "role": "direct"}],
            "bundles": [{"id": "ai", "role": "egress"}]
        });
        let diffs = diff_routing(&before, &mutated);
        assert_eq!(
            diffs,
            vec![
                RulesDiff::DefaultRole {
                    before: "tunnel".into(),
                    after: "direct".into()
                },
                RulesDiff::ProcessRoleChanged {
                    target: "/bin/demo".into(),
                    before: "direct".into(),
                    after: "tunnel".into()
                },
                RulesDiff::DomainRoleChanged {
                    domain: "example.com".into(),
                    before: "tunnel".into(),
                    after: "direct".into()
                },
                RulesDiff::BundleRoleChanged {
                    id: "ai".into(),
                    before: "direct".into(),
                    after: "egress".into()
                },
            ]
        );
    }
}
