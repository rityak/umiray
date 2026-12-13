//! Переименование группы (D-172): проверка имени и перенос ссылок на неё в документах.
//!
//! Имя группы — адрес: на него смотрят другие группы (`proxies:`), правила наборов и выбор
//! в «Соединении». Переименовать только саму группу значило бы молча увести её правила
//! в `umiray` (D-156). Здесь — чистые функции над текстом; кто какие документы правит,
//! решает сервис.

use crate::config::direction::{AUTO, DIRECT, PROBE, SELECTOR};
use crate::config::groups::GroupsCodec;
use crate::config::rules::RulesCodec;
use crate::error::{AppError, Result};

/// Выходы ядра: группа с таким именем спорила бы с ними за правило.
const CORE: [&str; 6] = [
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "COMPATIBLE",
    "GLOBAL",
];

/// Служебный префикс клиента: `umiray-udp`, `umiray-geo-pl` (D-113, D-172).
const OWN_PREFIX: &str = "umiray-";

/// Годится ли имя для группы. `taken` — имена, которые уже что-то значат: другие группы
/// и узлы (правило с целью-узлом собирается в группу с его именем, D-082).
pub fn check(name: &str, taken: &[String]) -> Result<String> {
    let name = name.trim();
    if name.is_empty() {
        return Err(AppError::invalid("У группы должно быть имя"));
    }
    // Ядро режет строку правила по запятой, и цель стала бы своим началом (B-043).
    if name.contains(',') {
        return Err(AppError::invalid("Запятой в имени группы быть не может"));
    }
    if name.chars().any(char::is_control) {
        return Err(AppError::invalid(
            "В имени группы не может быть переноса строки",
        ));
    }
    let reserved = [AUTO, SELECTOR, PROBE].iter().chain(CORE.iter());
    if reserved.clone().any(|word| word.eq_ignore_ascii_case(name))
        || name.to_lowercase().starts_with(OWN_PREFIX)
    {
        return Err(AppError::invalid(format!(
            "«{name}» — служебное имя клиента или ядра"
        )));
    }
    if taken.iter().any(|other| other == name) {
        return Err(AppError::invalid(format!("Имя «{name}» уже занято")));
    }
    Ok(name.to_string())
}

/// Документ групп с новым именем группы и ссылками на неё из других групп.
pub fn in_groups(text: &str, from: &str, to: &str) -> Result<String> {
    let mut groups = GroupsCodec::parse(text)?;
    if !groups.iter().any(|group| group.name == from) {
        return Err(AppError::invalid(format!("Группы «{from}» нет")));
    }
    for group in &mut groups {
        if group.name == from {
            group.name = to.to_string();
        }
        for name in &mut group.proxies {
            if name == from {
                *name = to.to_string();
            }
        }
    }
    GroupsCodec::render(text, &groups)
}

/// Документ маршрута с новой целью там, где была старая: правила, rule sets, готовые наборы
/// и `MATCH`. `None` — группа в нём не упоминается, переписывать незачем.
pub fn in_route(text: &str, from: &str, to: &str) -> Result<Option<String>> {
    let mut routing = RulesCodec::parse(text)?;
    let mut touched = false;
    let mut swap = |target: &mut String| {
        if target == from {
            *target = to.to_string();
            touched = true;
        }
    };
    for rule in &mut routing.rules {
        swap(&mut rule.target);
    }
    for set in &mut routing.rule_sets {
        swap(&mut set.target);
    }
    for ready in &mut routing.ready {
        if let Some(target) = &mut ready.target {
            swap(target);
        }
    }
    swap(&mut routing.fallback);
    if !touched {
        return Ok(None);
    }
    RulesCodec::render(text, &routing).map(Some)
}

/// Убрать ссылки на удалённые группы из `proxies:` остальных групп.
/// Если после очистки у группы не осталось ни `use`, ни `proxies`, ставим `DIRECT`,
/// чтобы ядро не отклонило пустую группу. `None` — ссылок не было.
pub fn unlink_in_groups(text: &str, removed: &[String]) -> Result<Option<String>> {
    if removed.is_empty() {
        return Ok(None);
    }
    let mut groups = GroupsCodec::parse(text)?;
    let mut touched = false;
    for group in &mut groups {
        let before = group.proxies.len();
        group
            .proxies
            .retain(|name| !removed.iter().any(|gone| gone == name));
        if group.proxies.len() != before {
            touched = true;
            if group.proxies.is_empty() && group.sources.is_empty() {
                group.proxies.push(DIRECT.to_string());
            }
        }
    }
    if !touched {
        return Ok(None);
    }
    GroupsCodec::render(text, &groups).map(Some)
}

/// Убрать ссылки на удалённые группы из документа маршрута: правила и `rule-sets`,
/// ведущие в них, удаляются; у `ready` снимается переопределённый `target`; `MATCH`
/// возвращается на `umiray`. `None` — ссылок не было.
pub fn unlink_in_route(text: &str, removed: &[String]) -> Result<Option<String>> {
    if removed.is_empty() {
        return Ok(None);
    }
    let mut routing = RulesCodec::parse(text)?;
    let mut touched = false;

    let before_rules = routing.rules.len();
    routing
        .rules
        .retain(|rule| !removed.iter().any(|gone| gone == &rule.target));
    if routing.rules.len() != before_rules {
        touched = true;
    }

    let before_sets = routing.rule_sets.len();
    routing
        .rule_sets
        .retain(|set| !removed.iter().any(|gone| gone == &set.target));
    if routing.rule_sets.len() != before_sets {
        touched = true;
    }

    for ready in &mut routing.ready {
        if ready
            .target
            .as_deref()
            .is_some_and(|target| removed.iter().any(|gone| gone == target))
        {
            ready.target = None;
            touched = true;
        }
    }

    if removed.iter().any(|gone| gone == &routing.fallback) {
        routing.fallback = SELECTOR.to_string();
        touched = true;
    }

    if !touched {
        return Ok(None);
    }
    RulesCodec::render(text, &routing).map(Some)
}

/// Упоминается ли группа в документе маршрута (правила, списки, готовые наборы или `MATCH`).
pub fn route_mentions(text: &str, name: &str) -> bool {
    let Ok(routing) = RulesCodec::parse(text) else {
        return false;
    };
    routing.rules.iter().any(|rule| rule.target == name)
        || routing.rule_sets.iter().any(|set| set.target == name)
        || routing
            .ready
            .iter()
            .any(|ready| ready.target.as_deref() == Some(name))
        || routing.fallback == name
}

#[cfg(test)]
mod tests {
    use super::*;

    fn taken(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_string()).collect()
    }

    /// Имя, которое сломало бы конфиг или спорило бы с чужим, отвергается словами.
    #[test]
    fn a_name_that_would_break_the_config_is_refused() {
        let others = taken(&["POLAND", "Poland 1"]);
        assert_eq!(check("  Европа ", &others).unwrap(), "Европа");
        for bad in [
            "",
            "  ",
            "A,B",
            "a\nb",
            "AUTO",
            "direct",
            "umiray",
            "umiray-geo-pl",
            "POLAND",
            "Poland 1",
        ] {
            assert!(check(bad, &others).is_err(), "{bad:?}");
        }
    }

    /// Ссылки из других групп едут за именем; незнакомое поле группы остаётся на месте.
    #[test]
    fn other_groups_follow_the_new_name() {
        let text = "proxy-groups:
  - name: POLAND
    type: url-test
    use: [s1]
    icon: x
  - name: ALL
    type: select
    proxies: [POLAND, DIRECT]
";
        let out = GroupsCodec::parse(&in_groups(text, "POLAND", "Польша").unwrap()).unwrap();
        assert_eq!(out[0].name, "Польша");
        assert_eq!(out[0].extra, ["icon"]);
        assert_eq!(out[1].proxies, ["Польша", "DIRECT"]);
        assert!(in_groups(text, "нет такой", "x").is_err());
    }

    /// Правила, списки, готовые наборы и `MATCH` — всё, что целилось в группу, целится
    /// в неё и после; документ без неё не трогаем.
    #[test]
    fn route_targets_follow_the_new_name() {
        let text = "rules:
  - DOMAIN-SUFFIX,pl,POLAND
  - DOMAIN-SUFFIX,ru,DIRECT
  - MATCH,POLAND
rule-sets:
  - id: antizapret
    target: POLAND
ready:
  - id: direct-ru
    target: POLAND
";
        let out = in_route(text, "POLAND", "Польша").unwrap().unwrap();
        let routing = RulesCodec::parse(&out).unwrap();
        assert_eq!(routing.rules[0].target, "Польша");
        assert_eq!(routing.rules[1].target, "DIRECT");
        assert_eq!(routing.fallback, "Польша");
        assert_eq!(routing.rule_sets[0].target, "Польша");
        assert_eq!(routing.ready[0].target.as_deref(), Some("Польша"));
        assert!(in_route(text, "ДРУГАЯ", "x").unwrap().is_none());
    }

    #[test]
    fn unlink_removes_deleted_groups_from_other_groups_and_keeps_empty_group_valid() {
        let text = "proxy-groups:
  - name: ALL
    type: select
    proxies: [OLD, DIRECT]
  - name: ONLY_OLD
    type: select
    proxies: [OLD]
  - name: BY_SOURCE
    type: url-test
    use: [s1]
    proxies: [OLD]
";
        let out = unlink_in_groups(text, &["OLD".to_string()])
            .unwrap()
            .unwrap();
        let groups = GroupsCodec::parse(&out).unwrap();
        assert_eq!(groups[0].proxies, ["DIRECT"]);
        assert_eq!(groups[1].proxies, ["DIRECT"]);
        assert!(groups[2].proxies.is_empty());
        assert_eq!(groups[2].sources, ["s1"]);
        assert!(unlink_in_groups(&out, &["OLD".to_string()])
            .unwrap()
            .is_none());
    }

    #[test]
    fn unlink_cleans_rules_rule_sets_ready_and_match_in_route() {
        let text = "rules:
  - DOMAIN-SUFFIX,pl,OLD
  - DOMAIN-SUFFIX,ru,DIRECT
  - MATCH,OLD
rule-sets:
  - id: antizapret
    target: OLD
  - id: ads
    target: REJECT
ready:
  - id: direct-ru
    target: OLD
";
        assert!(route_mentions(text, "OLD"));
        assert!(!route_mentions(text, "OTHER"));

        let out = unlink_in_route(text, &["OLD".to_string()])
            .unwrap()
            .unwrap();
        let routing = RulesCodec::parse(&out).unwrap();
        assert_eq!(routing.rules.len(), 1);
        assert_eq!(routing.rules[0].target, "DIRECT");
        assert_eq!(routing.rule_sets.len(), 1);
        assert_eq!(routing.rule_sets[0].id, "ads");
        assert_eq!(routing.ready.len(), 1);
        assert_eq!(routing.ready[0].target, None);
        assert_eq!(routing.fallback, SELECTOR);
        assert!(!route_mentions(&out, "OLD"));
    }
}
