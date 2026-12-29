//! T-028. Маршруты полного профиля. Не интерпретирует и не запускает весь JSON.
//! Входы, DNS и разрешённые цели даёт владелец сеанса после проверки графа.
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
use umiray_core::domain::{Rule, RuleAction, RuleMatcher};
use umiray_core::parser::parse_unique_json;

const INVALID: &str = "Некорректные или неподдерживаемые правила Xray";
const DB_ERROR: &str = "Не удалось прочитать или сохранить правила Xray";
const CONFLICT: &str = "Профиль изменён. Обновите список правил";
const LIMIT: usize = 512 * 1024;

pub(crate) fn resolves_route_domains(routing: &Value) -> bool {
    matches!(
        routing["domainStrategy"].as_str(),
        Some("IPOnDemand" | "IPIfNonMatch")
    )
}

fn normalize_domains(rule: &mut Value) -> Result<(), &'static str> {
    let rule = rule.as_object_mut().ok_or(INVALID)?;
    if rule.contains_key("domain") && rule.contains_key("domains") {
        return Err("В правиле Xray одновременно указаны domain и domains");
    }
    if let Some(domains) = rule.remove("domain").or_else(|| rule.remove("domains")) {
        let domains = match domains {
            Value::String(s) => json!(s.split(',').map(str::trim).collect::<Vec<_>>()),
            Value::Array(_) => domains,
            _ => return Err(INVALID),
        };
        rule.insert("domain".into(), domains);
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
pub struct ProviderRouting {
    routing: Value,
    pools: BTreeSet<String>,
    outbounds: BTreeSet<String>,
}

fn tag(v: &Value) -> Result<&str, &'static str> {
    v.as_str()
        .filter(|s| !s.trim().is_empty() && !s.starts_with("umiray."))
        .ok_or(INVALID)
}

fn unique_tags(items: &[Value]) -> Result<BTreeSet<String>, &'static str> {
    let mut tags = BTreeSet::new();
    for item in items {
        if !tags.insert(tag(&item["tag"])?.to_owned()) {
            return Err(INVALID);
        }
    }
    Ok(tags)
}

impl ProviderRouting {
    /// Сохраняет только маршруты и имена целей. Секреты из outbounds в БД не переносятся.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        Self::parse_rules(raw, false)
    }

    pub(crate) fn from_profile(raw: &str) -> Result<Self, &'static str> {
        Self::parse_rules(raw, true)
    }

    pub(crate) fn routing(&self) -> &Value {
        &self.routing
    }

    fn parse_rules(raw: &str, allow_empty: bool) -> Result<Self, &'static str> {
        if raw.len() > LIMIT {
            return Err("Профиль больше 512 КиБ");
        }
        let mut doc = parse_unique_json(raw).map_err(|_| INVALID)?;
        let outs = doc["outbounds"]
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or(INVALID)?;
        let targets = unique_tags(outs)?;
        let mut routing = doc.get_mut("routing").ok_or(INVALID)?.take();
        let fields = routing.as_object().ok_or(INVALID)?;
        if fields.keys().any(|k| {
            !matches!(
                k.as_str(),
                "rules" | "domainStrategy" | "domainMatcher" | "balancers"
            )
        }) {
            return Err(INVALID);
        }
        if let Some(strategy) = fields.get("domainStrategy") {
            if !matches!(
                strategy.as_str(),
                Some("AsIs" | "IPOnDemand" | "IPIfNonMatch")
            ) {
                return Err(INVALID);
            }
        }
        if let Some(matcher) = fields.get("domainMatcher") {
            if !matches!(matcher.as_str(), Some("hybrid" | "linear")) {
                return Err(INVALID);
            }
        }
        let pools = match fields.get("balancers") {
            None => BTreeSet::new(),
            Some(b) => {
                let entries = b.as_array().ok_or(INVALID)?;
                for item in entries {
                    let selectors = item["selector"]
                        .as_array()
                        .filter(|a| !a.is_empty())
                        .ok_or(INVALID)?;
                    for s in selectors {
                        let prefix = tag(s)?;
                        if "umiray.".starts_with(prefix)
                            || !targets
                                .range(prefix.to_owned()..)
                                .next()
                                .is_some_and(|t| t.starts_with(prefix))
                        {
                            return Err(INVALID);
                        }
                    }
                    if let Some(fallback) = item.get("fallbackTag") {
                        if !targets.contains(tag(fallback)?) {
                            return Err(INVALID);
                        }
                    }
                }
                unique_tags(entries)?
            }
        };
        let rules = routing["rules"]
            .as_array_mut()
            .filter(|r| (allow_empty || !r.is_empty()) && r.len() <= 4096)
            .ok_or(INVALID)?;
        for rule in rules {
            normalize_domains(rule)?;
            let keys = rule.as_object().ok_or(INVALID)?;
            let mut matcher = false;
            for k in keys.keys() {
                match k.as_str() {
                    "type" if rule["type"] == "field" => (),
                    "ruleTag" | "outboundTag" | "balancerTag" => (),
                    "domain" | "ip" | "port" | "network" | "sourceIP" | "source"
                    | "sourcePort" | "user" | "vlessRoute" | "inboundTag" | "protocol"
                    | "attrs" | "localIP" | "localPort" | "process" | "localOS" => {
                        let valid = match &rule[k] {
                            Value::String(s) => !s.trim().is_empty(),
                            Value::Array(a) => {
                                !a.is_empty()
                                    && a.iter()
                                        .all(|v| v.as_str().is_some_and(|s| !s.trim().is_empty()))
                            }
                            Value::Number(n) => {
                                matches!(
                                    k.as_str(),
                                    "port" | "localPort" | "sourcePort" | "vlessRoute"
                                ) && n.as_u64().is_some_and(|n| n <= 65535)
                            }
                            Value::Object(attrs) => {
                                k == "attrs"
                                    && !attrs.is_empty()
                                    && attrs.values().all(Value::is_string)
                            }
                            _ => false,
                        };
                        if !valid {
                            return Err(INVALID);
                        }
                        matcher = true
                    }
                    _ => return Err(INVALID),
                }
            }
            let (options, dest) = match (rule.get("outboundTag"), rule.get("balancerTag")) {
                (Some(t), None) => (&targets, tag(t)?),
                (None, Some(t)) => (&pools, tag(t)?),
                _ => return Err(INVALID),
            };
            if !matcher || !options.contains(dest) {
                return Err(INVALID);
            }
        }
        Ok(Self {
            routing,
            pools,
            outbounds: targets,
        })
    }

    /// Получает уже скомпилированные локальные правила без MATCH. Служебные
    /// потоки и DNS обрабатываются до пользовательских правил. Владелец сеанса
    /// проверяет ссылки на входы и параметры ресурсов до передачи в Xray.
    pub fn compose(
        &self,
        enabled: bool,
        local: &[LocalRule],
        default: DefaultRoute<'_>,
    ) -> Result<Value, &'static str> {
        let mut routing = self.routing.clone();
        let mut rules: Vec<_> = local.iter().map(|r| r.field.clone()).collect();
        if enabled
            && local.iter().any(|r| r.no_resolve)
            && resolves_route_domains(&routing)
        {
            return Err("Политика DNS профиля несовместима с локальным no-resolve");
        }
        if enabled {
            let provider = routing["rules"].as_array_mut().ok_or(INVALID)?;
            for rule in &mut *provider {
                normalize_domains(rule)?;
            }
            rules.append(provider);
        } else {
            routing
                .as_object_mut()
                .ok_or(INVALID)?
                .remove("domainMatcher");
            routing["domainStrategy"] = json!("AsIs");
        }
        match default {
            // Для IPIfNonMatch любое безусловное правило остановит второй проход.
            // Разрешается только заранее проверенный первый выход сборки.
            DefaultRoute::VerifiedFirst => (),
            _ if routing["domainStrategy"] == "IPIfNonMatch" => {
                return Err("IPIfNonMatch требует проверенного первого выхода")
            }
            DefaultRoute::Outbound(t) if t.starts_with("umiray.") || self.outbounds.contains(t) => {
                rules.push(json!({"network":"tcp,udp","outboundTag":t}))
            }
            DefaultRoute::Balancer(t) if self.pools.contains(t) => {
                rules.push(json!({"network":"tcp,udp","balancerTag":t}))
            }
            _ => return Err(INVALID),
        }
        routing["rules"] = Value::Array(rules);
        Ok(routing)
    }
}

#[derive(Clone, Copy)]
pub enum DefaultRoute<'a> {
    VerifiedFirst,
    Outbound(&'a str),
    Balancer(&'a str),
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Edit {
    List,
    Add {
        raw: String,
    },
    Refresh {
        id: i64,
        version: i64,
        raw: String,
    },
    Toggle {
        id: i64,
        version: i64,
        enabled: bool,
    },
    Remove {
        id: i64,
        version: i64,
    },
}

pub(crate) struct Drafts(Connection);
impl Drafts {
    pub fn open(dir: Option<&Path>) -> Result<Self, String> {
        let conn = match dir {
            Some(p) => Connection::open(p.join("umiray.db")),
            None => Connection::open_in_memory(),
        }
        .map_err(|_| DB_ERROR)?;
        conn.execute_batch("CREATE TABLE IF NOT EXISTS android_xray_routes (
          id INTEGER PRIMARY KEY AUTOINCREMENT, version INTEGER NOT NULL DEFAULT 1,
          enabled INTEGER NOT NULL DEFAULT 1, data TEXT NOT NULL, total INTEGER NOT NULL, balancers INTEGER NOT NULL
        )").map_err(|_|DB_ERROR)?;
        Ok(Self(conn))
    }

    pub fn plan(
        &self,
        id: i64,
        version: i64,
        local: &[LocalRule],
        default: DefaultRoute<'_>,
    ) -> Result<Value, String> {
        let (data, enabled): (String, bool) = self
            .0
            .query_row(
                "SELECT data,enabled FROM android_xray_routes WHERE id=?1 AND version=?2",
                params![id, version],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|_| CONFLICT)?;
        let provider: ProviderRouting = serde_json::from_str(&data).map_err(|_| INVALID)?;
        Ok(provider.compose(enabled, local, default)?)
    }

    pub fn edit(&mut self, edit: Edit) -> Result<Value, String> {
        let pack = |raw: &str| -> Result<(String, usize, usize), String> {
            let provider = ProviderRouting::parse(raw)?;
            let count = provider.routing["rules"].as_array().ok_or(INVALID)?.len();
            Ok((
                serde_json::to_string(&provider).map_err(|_| INVALID)?,
                count,
                provider.pools.len(),
            ))
        };
        let tx = self.0.transaction().map_err(|_| DB_ERROR)?;
        let affected = match edit {
            Edit::List => Ok(1),
            Edit::Add { raw } => {
                let (data, n, b) = pack(&raw)?;
                tx.execute(
                    "INSERT INTO android_xray_routes(data,total,balancers) VALUES (?1,?2,?3)",
                    params![data, n, b],
                )
            }
            Edit::Refresh { id, version, raw } => {
                let (data, n, b) = pack(&raw)?;
                tx.execute(
                    "UPDATE android_xray_routes SET data=?1,total=?2,balancers=?3,version=version+1
                     WHERE id=?4 AND version=?5",
                    params![data, n, b, id, version],
                )
            }
            Edit::Toggle { id, version, enabled } => tx.execute(
                "UPDATE android_xray_routes SET enabled=?1,version=version+1 WHERE id=?2 AND version=?3",
                params![enabled, id, version],
            ),
            Edit::Remove { id, version } => tx.execute(
                "DELETE FROM android_xray_routes WHERE id=?1 AND version=?2",
                params![id, version],
            ),
        }.map_err(|_| DB_ERROR)?;
        if affected != 1 {
            return Err(CONFLICT.into());
        }
        let mut summary = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT id,version,enabled,total,balancers FROM android_xray_routes ORDER BY id"
            ).map_err(|_| DB_ERROR)?;
            let rows = stmt
                .query_map([], |r| {
                    let enabled: bool = r.get(2)?;
                    let total: usize = r.get(3)?;
                    Ok(json!({
                        "id": r.get::<_,i64>(0)?, "version": r.get::<_,i64>(1)?,
                        "enabled": enabled, "total": total, "included": if enabled {total} else {0},
                        "balancers": r.get::<_,usize>(4)?
                    }))
                })
                .map_err(|_| DB_ERROR)?;
            for row in rows {
                summary.push(row.map_err(|_| DB_ERROR)?)
            }
        }
        tx.commit().map_err(|_| DB_ERROR)?;
        Ok(Value::Array(summary))
    }
}

/// Привязки конкретного сеанса. В отсутствие UID, набора или тега нельзя
/// пропустить явное правило и отдать тот же трафик маршруту из подписки.
#[derive(Default)]
pub struct SessionRoutes {
    pub explicit: Vec<LocalRule>,
    pub uids: BTreeMap<String, u32>,
    pub sets: BTreeMap<String, String>,
    pub nodes: BTreeMap<String, String>,
    pub groups: BTreeMap<String, String>,
}

impl SessionRoutes {
    pub(crate) fn merge(&self, active: &[Rule]) -> Result<Vec<LocalRule>, &'static str> {
        let compile = |rule: &Rule| {
            let uid = match &rule.matcher {
                RuleMatcher::Process { name } => self.uids.get(name).copied(),
                _ => None,
            };
            let set = match &rule.matcher {
                RuleMatcher::RuleSet { id } => self.sets.get(id).map(String::as_str),
                _ => None,
            };
            let target = match &rule.action {
                RuleAction::Block => "umiray.block",
                RuleAction::Direct => "umiray.direct",
                RuleAction::Node { .. } if rule.id.starts_with("mob-cat-smart-") => "umiray.smart",
                RuleAction::Node { node_id } => {
                    self.nodes.get(node_id).ok_or("Недоступен узел Umiray")?
                }
                RuleAction::Group { group_id } => self
                    .groups
                    .get(group_id)
                    .ok_or("Недоступна группа Umiray")?,
            };
            local_rule(rule, target, uid, set)
        };
        let mut rules = Vec::with_capacity(active.len() + self.explicit.len());
        let is_adblock =
            |rule: &&Rule| rule.id == "mob-adblock" && rule.action == RuleAction::Block;
        for rule in active.iter().filter(is_adblock) {
            rules.push(compile(rule)?)
        }
        rules.extend_from_slice(&self.explicit);
        for rule in active.iter().filter(|r| !is_adblock(r)) {
            rules.push(compile(rule)?)
        }
        Ok(rules)
    }
}

#[derive(Clone)]
pub struct LocalRule {
    field: Value,
    no_resolve: bool,
}

/// Преобразование условий из общей модели. UID, наборы и разрешённые цели
/// назначает адаптер Android для текущего устройства и поколения сеанса.
pub fn local_rule(
    rule: &Rule,
    target: &str,
    uid: Option<u32>,
    resolved_set: Option<&str>,
) -> Result<LocalRule, &'static str> {
    if !target.starts_with("umiray.") || rule.only_engines.is_some() {
        return Err(INVALID);
    }
    let mut result = json!({"outboundTag":target});
    let (key, value) = match &rule.matcher {
        RuleMatcher::Domain { value } if !value.is_empty() => ("domain", format!("full:{value}")),
        RuleMatcher::DomainSuffix { value } if !value.is_empty() => {
            ("domain", format!("domain:{value}"))
        }
        RuleMatcher::Cidr { value, .. } => {
            let (ip, prefix) = value.split_once('/').ok_or(INVALID)?;
            let ip = ip.parse::<std::net::IpAddr>().map_err(|_| INVALID)?;
            let prefix = prefix.parse::<u8>().map_err(|_| INVALID)?;
            if prefix > if ip.is_ipv4() { 32 } else { 128 } {
                return Err(INVALID);
            }
            ("ip", value.clone())
        }
        RuleMatcher::Process { .. } => (
            "process",
            uid.ok_or("Не определён UID приложения")?.to_string(),
        ),
        RuleMatcher::RuleSet { .. } => match resolved_set {
            Some(s) if s.starts_with("geoip:") => ("ip", s.to_owned()),
            Some(s) if s.starts_with("geosite:") => ("domain", s.to_owned()),
            _ => return Err("Нет набора правил Xray"),
        },
        _ => return Err(INVALID),
    };
    result[key] = json!([value]);
    Ok(LocalRule {
        field: result,
        no_resolve: matches!(
            rule.matcher,
            RuleMatcher::Cidr {
                no_resolve: true,
                ..
            }
        ),
    })
}
