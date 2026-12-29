//! Ограниченные ручные параметры с атомарной проверкой.
use crate::{
    compiler::{compile_profile, CompileOptions},
    domain::{EngineKind, ProfileDocument},
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn allowed(engine: EngineKind) -> Result<Value, String> {
    match engine {
        EngineKind::Mihomo | EngineKind::Miray => Ok(
            json!({"/tcp-concurrent":[true,false],"/unified-delay":[true,false],"/disable-keep-alive":[true,false],"/log-level":["silent","error","warning","info","debug"]}),
        ),
        EngineKind::SingBox => Ok(
            json!({"/log/level":["error","warn","info","debug","trace"],"/log/timestamp":[true,false]}),
        ),
        EngineKind::Xray => Err("Параметры Xray задаются профилем Android".into()),
        EngineKind::Qd => Err("QD использует отдельные настройки".into()),
    }
}
pub(crate) fn validate(
    engine: EngineKind,
    changes: &BTreeMap<String, Value>,
    removal: bool,
) -> Result<(), String> {
    let schema = allowed(engine)?;
    for (path, value) in changes {
        let values = schema
            .get(path)
            .and_then(Value::as_array)
            .ok_or_else(|| format!("Недопустимый путь: {path}"))?;
        if !(removal && value.is_null()) && !values.contains(value) {
            return Err(format!("Недопустимое значение: {path}"));
        }
    }
    Ok(())
}
pub fn patch(
    doc: &mut ProfileDocument,
    engine: EngineKind,
    changes: BTreeMap<String, Value>,
) -> Result<(), String> {
    validate(engine, &changes, true)?;
    let base = compiled(&without_manual(doc, engine)?, engine)?;
    let conn = doc
        .active_connection_mut()
        .ok_or("Нет активного подключения")?;
    let overrides = conn.manual.entry(engine).or_default();
    for (path, value) in changes {
        if value.is_null() || base.pointer(&path) == Some(&value) {
            overrides.remove(&path);
        } else {
            overrides.insert(path, value);
        }
    }
    if overrides.is_empty() {
        conn.manual.remove(&engine);
    }
    Ok(())
}
pub(crate) fn apply(
    root: &mut serde_json::Map<String, Value>,
    doc: &ProfileDocument,
    engine: EngineKind,
) -> Result<(), String> {
    if let Some(overrides) = doc.active_connection().and_then(|c| c.manual.get(&engine)) {
        validate(engine, overrides, false)?;
        for (path, value) in overrides {
            let parts: Vec<_> = path.trim_start_matches('/').split('/').collect();
            if parts.len() == 1 {
                root.insert(parts[0].into(), value.clone());
            } else {
                let parent = root
                    .entry(parts[0])
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .ok_or("Родитель ручного поля должен быть объектом")?;
                parent.insert(parts[1].into(), value.clone());
            }
        }
    }
    Ok(())
}
fn compiled(doc: &ProfileDocument, engine: EngineKind) -> Result<Value, String> {
    let result = compile_profile(
        doc,
        &CompileOptions {
            engine_override: Some(engine),
            ..Default::default()
        },
    )
    .map_err(|_| "Не удалось собрать конфигурацию".to_string())?;
    let value: Value = if result.format == "yaml" {
        serde_yaml::from_str(&result.rendered).map_err(|_| "Ошибка YAML")?
    } else {
        serde_json::from_str(&result.rendered).map_err(|_| "Ошибка JSON")?
    };
    Ok(value)
}

fn without_manual(doc: &ProfileDocument, engine: EngineKind) -> Result<ProfileDocument, String> {
    let mut copy = doc.clone();
    copy.active_connection_mut()
        .ok_or("Нет активного подключения")?
        .manual
        .remove(&engine);
    Ok(copy)
}

pub fn inspect(doc: &ProfileDocument, engine: EngineKind) -> Result<Value, String> {
    let schema = allowed(engine)?;
    let conn = doc.active_connection().ok_or("Нет активного подключения")?;
    let overrides = conn.manual.get(&engine).cloned().unwrap_or_default();
    validate(engine, &overrides, false)?;
    let base_doc = without_manual(doc, engine)?;
    let compile = |doc: &ProfileDocument| -> Result<Value, String> {
        let mut value = compiled(doc, engine)?;
        let mut secrets = crate::compiler::collect_all_secrets(doc);
        // Старые произвольные поля скрываем только в их собственном поддереве.
        fn hide_legacy(value: &mut Value) {
            match value {
                Value::Object(o) => o.values_mut().for_each(hide_legacy),
                Value::Array(a) => a.iter_mut().for_each(hide_legacy),
                _ => *value = json!("[REDACTED]"),
            }
        }
        let raw = match engine {
            EngineKind::SingBox => &conn.advanced.singbox.raw_overrides,
            _ => &conn.advanced.mihomo.raw_overrides,
        };
        let mut known = Vec::new();
        for (path, choices) in schema.as_object().unwrap() {
            if let Some(v) = value.pointer(path) {
                if choices.as_array().unwrap().contains(v) {
                    known.push((path, v.clone()));
                }
            }
        }
        for key in conn.engine_settings.keys().chain(raw.keys()) {
            if let Some(v) = value.get_mut(key) {
                hide_legacy(v);
            }
        }
        secrets.sort_unstable_by_key(|s| std::cmp::Reverse(s.len()));
        let refs: Vec<_> = secrets.iter().map(String::as_str).collect();
        fn scrub(value: &mut Value, refs: &[&str]) -> Result<(), String> {
            match value {
                Value::String(s) => *s = crate::redaction::scrub_secrets(s, refs),
                Value::Array(a) => {
                    for v in a {
                        scrub(v, refs)?;
                    }
                }
                Value::Object(o) => {
                    let old = std::mem::take(o);
                    for (k, mut v) in old {
                        scrub(&mut v, refs)?;
                        let key = crate::redaction::scrub_secrets(&k, refs);
                        if o.insert(key, v).is_some() {
                            return Err("Не удалось безопасно скрыть совпадающие имена".into());
                        }
                    }
                }
                _ => {}
            }
            Ok(())
        }
        scrub(&mut value, &refs)?;
        for (path, v) in known {
            if let Some(field) = value.pointer_mut(path) {
                *field = v;
            }
        }
        Ok(value)
    };
    let base = compile(&base_doc)?;
    let effective = if overrides.is_empty() {
        base.clone()
    } else {
        compile(doc)?
    };
    Ok(
        json!({"engine":engine,"base":base,"effective":effective,"overrides":overrides,"allowed":schema}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_string_values_are_redacted_structurally() {
        let mut doc = ProfileDocument::default();
        doc.active_connection_mut()
            .unwrap()
            .engine_settings
            .insert("custom".into(), json!({"token":"private-token\nvalue"}));
        let view = inspect(&doc, EngineKind::Mihomo).unwrap();
        assert_eq!(view["effective"]["custom"]["token"], json!("[REDACTED]"));
        assert!(!view.to_string().contains("private-token"));
    }
    #[test]
    fn patch_is_atomic_and_removal_restores_base() {
        let mut doc = ProfileDocument::default();
        let engine = EngineKind::Mihomo;
        let initial = doc.clone();
        assert!(patch(
            &mut doc,
            engine,
            BTreeMap::from([
                ("/tcp-concurrent".into(), json!(true)),
                ("/tun".into(), json!(false))
            ])
        )
        .is_err());
        assert_eq!(doc, initial);
        patch(
            &mut doc,
            engine,
            BTreeMap::from([("/tcp-concurrent".into(), json!(true))]),
        )
        .unwrap();
        let view = inspect(&doc, engine).unwrap();
        assert_eq!(view["effective"]["tcp-concurrent"], json!(true));
        patch(
            &mut doc,
            engine,
            BTreeMap::from([("/tcp-concurrent".into(), Value::Null)]),
        )
        .unwrap();
        let view = inspect(&doc, engine).unwrap();
        assert_eq!(view["base"], view["effective"]);
    }
    #[test]
    fn manual_only_keys_are_isolated_and_removed_on_reset() {
        let mut doc = ProfileDocument::default();
        let change = |path: &str, value| BTreeMap::from([(path.to_owned(), value)]);
        patch(
            &mut doc,
            EngineKind::Mihomo,
            change("/disable-keep-alive", json!(true)),
        )
        .unwrap();
        assert_eq!(
            inspect(&doc, EngineKind::Mihomo).unwrap()["effective"]["disable-keep-alive"],
            true
        );
        assert!(inspect(&doc, EngineKind::Miray).unwrap()["effective"]
            .get("disable-keep-alive")
            .is_none());
        let sb = EngineKind::SingBox;
        patch(&mut doc, sb, change("/log/timestamp", json!(true))).unwrap();
        let view = inspect(&doc, sb).unwrap();
        assert!(view["base"]["log"].get("timestamp").is_none());
        assert_eq!(view["effective"]["log"]["timestamp"], true);
        patch(&mut doc, sb, change("/log/timestamp", Value::Null)).unwrap();
        assert!(doc.active_connection().unwrap().manual.get(&sb).is_none());
    }
    #[test]
    fn short_legacy_strings_do_not_corrupt_other_keys_or_resets() {
        let mut doc = ProfileDocument::default();
        let engine = EngineKind::Mihomo;
        let conn = doc.active_connection_mut().unwrap();
        conn.engine_settings
            .insert("custom".into(), json!({"token":"a","text":"info"}));
        conn.engine_settings
            .insert("log-level".into(), json!("info"));
        let view = inspect(&doc, engine).unwrap();
        assert_eq!(view["base"]["log-level"], "info");
        assert!(view["base"]["unified-delay"].is_boolean());
        assert_eq!(view["base"]["custom"]["token"], "[REDACTED]");
        for level in ["debug", "info"] {
            patch(
                &mut doc,
                engine,
                BTreeMap::from([("/log-level".to_string(), json!(level))]),
            )
            .unwrap();
        }
        assert!(doc.active_connection().unwrap().manual.is_empty());
    }
    #[test]
    fn imported_invalid_value_is_rejected() {
        let mut doc = ProfileDocument::default();
        doc.active_connection_mut().unwrap().manual.insert(
            EngineKind::Mihomo,
            BTreeMap::from([("/tcp-concurrent".into(), json!("secret"))]),
        );
        assert!(crate::domain::validate_profile(&doc).is_err());
        assert!(inspect(&doc, EngineKind::Mihomo).is_err());
        assert!(compile_profile(&doc, &CompileOptions::default()).is_err());
    }
}
