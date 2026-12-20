//! Унифицированный каталог наборов правил и геоданных `.mrs`/`.dat` ↔ `.srs` (T-007, D-016).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MihomoRuleBehavior {
    Domain,
    Ipcidr,
    Classical,
}

impl MihomoRuleBehavior {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Ipcidr => "ipcidr",
            Self::Classical => "classical",
        }
    }
}

/// Описание логического набора правил с сопоставлением форматов Mihomo (`.mrs`/`.yaml`) и sing-box (`.srs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSetSpec {
    pub id: String,
    pub description: String,
    pub mihomo_behavior: MihomoRuleBehavior,
    pub mihomo_path: String,
    pub singbox_path: String,
    #[serde(default)]
    pub inline_domains: Vec<String>,
    #[serde(default)]
    pub inline_cidrs: Vec<String>,
}

/// Каталог доступных логических rule-set (используется генераторами Mihomo и sing-box).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSetCatalog {
    entries: BTreeMap<String, RuleSetSpec>,
}

impl Default for RuleSetCatalog {
    fn default() -> Self {
        let mut catalog = Self {
            entries: BTreeMap::new(),
        };
        for spec in [
            RuleSetSpec {
                id: "geosite:ru".to_string(),
                description: "Домены РФ (.ru, .рф и локальные сервисы)".to_string(),
                mihomo_behavior: MihomoRuleBehavior::Domain,
                mihomo_path: "./rulesets/geosite-ru.mrs".to_string(),
                singbox_path: "./rulesets/geosite-ru.srs".to_string(),
                inline_domains: vec!["ru".to_string(), "xn--p1ai".to_string()],
                inline_cidrs: Vec::new(),
            },
            RuleSetSpec {
                id: "geoip:ru".to_string(),
                description: "IP-диапазоны РФ".to_string(),
                mihomo_behavior: MihomoRuleBehavior::Ipcidr,
                mihomo_path: "./rulesets/geoip-ru.mrs".to_string(),
                singbox_path: "./rulesets/geoip-ru.srs".to_string(),
                inline_domains: Vec::new(),
                inline_cidrs: vec!["77.88.0.0/18".to_string()],
            },
            RuleSetSpec {
                id: "geosite:openai".to_string(),
                description: "Нейросети OpenAI / ChatGPT".to_string(),
                mihomo_behavior: MihomoRuleBehavior::Domain,
                mihomo_path: "./rulesets/geosite-openai.mrs".to_string(),
                singbox_path: "./rulesets/geosite-openai.srs".to_string(),
                inline_domains: vec!["openai.com".to_string(), "chatgpt.com".to_string()],
                inline_cidrs: Vec::new(),
            },
            RuleSetSpec {
                id: "geosite:category-ads-all".to_string(),
                description: "Рекламные и трекинговые домены".to_string(),
                mihomo_behavior: MihomoRuleBehavior::Domain,
                mihomo_path: "./rulesets/geosite-ads.mrs".to_string(),
                singbox_path: "./rulesets/geosite-ads.srs".to_string(),
                inline_domains: vec!["doubleclick.net".to_string()],
                inline_cidrs: Vec::new(),
            },
            RuleSetSpec {
                id: "geosite:youtube".to_string(),
                description: "YouTube и медиа-CDN".to_string(),
                mihomo_behavior: MihomoRuleBehavior::Domain,
                mihomo_path: "./rulesets/geosite-youtube.mrs".to_string(),
                singbox_path: "./rulesets/geosite-youtube.srs".to_string(),
                inline_domains: vec!["youtube.com".to_string(), "googlevideo.com".to_string()],
                inline_cidrs: Vec::new(),
            },
        ] {
            catalog.insert(spec);
        }
        catalog
    }
}

impl RuleSetCatalog {
    pub fn insert(&mut self, spec: RuleSetSpec) {
        self.entries.insert(spec.id.clone(), spec);
    }

    pub fn get(&self, id: &str) -> Option<&RuleSetSpec> {
        self.entries.get(id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &RuleSetSpec> {
        self.entries.values()
    }

    /// Возвращает копию каталога, в которой пути `.mrs` и `.srs` привязаны к заданному каталогу на диске.
    pub fn with_base_dir(&self, dir: &Path) -> Self {
        let mut entries = BTreeMap::new();
        for (k, spec) in &self.entries {
            let tag = Self::safe_tag(&spec.id);
            let mut next = spec.clone();
            next.mihomo_path = dir.join(format!("{tag}.mrs")).display().to_string();
            next.singbox_path = dir.join(format!("{tag}.srs")).display().to_string();
            entries.insert(k.clone(), next);
        }
        Self { entries }
    }

    /// Преобразует идентификатор (`geosite:ru`) в безопасный тег (`rs_geosite_ru`).
    pub fn safe_tag(id: &str) -> String {
        let mut out = String::from("rs_");
        for ch in id.chars() {
            if ch.is_ascii_alphanumeric() {
                out.push(ch.to_ascii_lowercase());
            } else {
                out.push('_');
            }
        }
        out
    }

    /// Генерирует исходный JSON-манифест rule-set v2 для компиляции в `.srs` (`sing-box rule-set compile`).
    pub fn export_singbox_source_json(spec: &RuleSetSpec) -> serde_json::Value {
        let mut rule = serde_json::Map::new();
        if !spec.inline_domains.is_empty() {
            rule.insert(
                "domain_suffix".to_string(),
                serde_json::json!(spec.inline_domains),
            );
        }
        if !spec.inline_cidrs.is_empty() {
            rule.insert("ip_cidr".to_string(), serde_json::json!(spec.inline_cidrs));
        }
        serde_json::json!({
            "version": 2,
            "rules": [serde_json::Value::Object(rule)]
        })
    }

    /// Генерирует YAML-провайдер (`payload:`) для `Mihomo`/`Miray`.
    pub fn export_mihomo_yaml_payload(spec: &RuleSetSpec) -> String {
        let mut lines = vec!["payload:".to_string()];
        for d in &spec.inline_domains {
            lines.push(format!("  - '+.{d}'"));
        }
        for cidr in &spec.inline_cidrs {
            lines.push(format!("  - '{cidr}'"));
        }
        lines.join("\n")
    }
}
