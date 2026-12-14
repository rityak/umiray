//! Коллекции: то, что клиент поставляет **данными**, а владеет ими пользователь (D-100).
//!
//! Списков такого рода в клиенте три — публичные резолверы, каталог rule sets
//! и встроенные наборы правил, — и все они устроены одинаково: образец вшит в бинарь,
//! при первом запуске ложится в таблицу `collections` базы (D-170), дальше это обычный
//! документ. Перекомпилировать клиент ради строки с адресом или доменом — цена, которой
//! не должно быть.
//!
//! **Две формы.** Документ — одна строка с известной схемой (`dns`, `lists`; часть пустая).
//! Папка — много строк одной схемы под одним именем (`rules`, часть — идентификатор): набор
//! правил заводят и удаляют по одному, а список резолверов правят целиком.
//!
//! Типы здесь нарочно «широкие»: `proto` и `filter` — строки, а не перечисления. Документ
//! правит человек, и незнакомое слово не должно ронять всю коллекцию: с ним разбирается
//! тот, кто читает (`diag::dns` не умеет DNSCrypt и говорит об этом строкой в консоли),
//! а не разбор документа.

use serde::{Deserialize, Serialize};

use crate::db::{Db, Table};
use crate::error::{AppError, Result};

/// Имена коллекций-документов.
pub const DNS: &str = "dns";
/// Каталог rule sets, которые клиент умеет скачать (D-157).
pub const LISTS: &str = "lists";

/// Имя коллекции-папки со встроенными наборами правил (D-083).
pub const RULES: &str = "rules";

/// Образцы, вшитые в бинарь. Единственное место, где коллекции живут внутри кода,
/// и только затем, чтобы было чем засеять пустую таблицу.
const DNS_SHIPPED: &str = include_str!("../../collections/dns.yaml");
const LISTS_SHIPPED: &str = include_str!("../../collections/lists.yaml");

/// Наборы правил — та же раздача, только папкой. Пара «идентификатор, содержимое».
/// Адаптированы из каталога QD (v2fly/domain-list-community, ipverse/asn-ip, Telegram CIDR)
/// под возможности mihomo/miray (`DOMAIN-REGEX`, `IP-CIDR`/`IP-CIDR6`, `GEOIP`).
const RULES_SHIPPED: [(&str, &str); 12] = [
    (
        "direct-ru",
        include_str!("../../collections/rules/direct-ru.yaml"),
    ),
    ("ai", include_str!("../../collections/rules/ai.yaml")),
    (
        "streaming",
        include_str!("../../collections/rules/streaming.yaml"),
    ),
    (
        "social",
        include_str!("../../collections/rules/social.yaml"),
    ),
    (
        "messengers",
        include_str!("../../collections/rules/messengers.yaml"),
    ),
    ("games", include_str!("../../collections/rules/games.yaml")),
    ("work", include_str!("../../collections/rules/work.yaml")),
    ("dev", include_str!("../../collections/rules/dev.yaml")),
    (
        "shopping",
        include_str!("../../collections/rules/shopping.yaml"),
    ),
    (
        "travel",
        include_str!("../../collections/rules/travel.yaml"),
    ),
    (
        "finance",
        include_str!("../../collections/rules/finance.yaml"),
    ),
    (
        "geoblock",
        include_str!("../../collections/rules/geoblock.yaml"),
    ),
];

/// Наборы первой поставки: их получила каждая установка, у которой ещё нет отметки
/// выданного. Удалённый человеком из них не должен вернуться.
const RULES_FIRST: [&str; 2] = ["direct-ru", "block-ads"];

/// Какие поставляемые наборы эта база уже получала — строкой в той же таблице: отметка
/// про коллекцию и едет вместе с ней.
const OFFERED: &str = "rules-offered";
/// Одноразовая синхронизация перенесённых наборов QD (убрать старый `block-ads`,
/// обновить нетронутые `ai`/`direct-ru`/`geoblock` до расширенных версий).
const QD_RULES_SYNCED: &str = "rules-qd-v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Resolvers {
    /// Версия формата. Пока одна; появится вторая — по ней и будем переезжать.
    pub version: u32,
    pub providers: Vec<Provider>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Provider {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub site: String,
    pub variants: Vec<Variant>,
}

/// Набор адресов одного провайдера: с фильтрацией, без неё, семейный. Это разные
/// резолверы — и мерить их надо порознь, поэтому вариант, а не поле у провайдера.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Variant {
    pub id: String,
    pub name: String,
    /// Что режет: `none`, `ads`, `family`, `security`, `bypass`. Слово свободное.
    #[serde(default)]
    pub filter: String,
    pub servers: Vec<Server>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Server {
    /// `udp`, `tcp`, `doh`, `dot`, `doq`, `doh3` — и что угодно ещё: незнакомое
    /// не ломает файл, его просто некому померить.
    pub proto: String,
    /// Ровно то, что уйдёт в `nameserver:` ядра. Никаких сборок из частей: адрес,
    /// собранный из трёх полей, рано или поздно соберётся не так.
    pub addr: String,
    #[serde(default)]
    pub ipv6: bool,
}

/// Каталог rule sets (D-157).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListCatalog {
    pub version: u32,
    pub lists: Vec<CatalogList>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogList {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub title_en: Option<String>,
    /// Часть каталога: `blocked`, `services`, `russia`. Слово свободное.
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub note_en: Option<String>,
    pub urls: Vec<String>,
}

pub struct Collections;

impl Collections {
    /// Положить образцы, если коллекций ещё нет вовсе.
    ///
    /// Целиком и только в пустую таблицу: удалённая коллекция не должна возвращаться сама
    /// при следующем запуске — иначе «удалить» означало бы «удалить до перезапуска». Переезд
    /// с файлов идёт **до** этого вызова и оставляет таблицу заполненной (D-100, D-170).
    pub fn seed() -> Result<()> {
        let empty = [DNS, LISTS, RULES]
            .iter()
            .all(|name| Db::parts(Table::Collections, name).is_ok_and(|rows| rows.is_empty()));
        if !empty {
            return Ok(());
        }
        Db::batch(|batch| {
            for (name, shipped) in [(DNS, DNS_SHIPPED), (LISTS, LISTS_SHIPPED)] {
                batch.put(Table::Collections, name, "", shipped)?;
            }
            for (id, shipped) in RULES_SHIPPED {
                batch.put(Table::Collections, RULES, id, shipped)?;
            }
            batch.put(Table::Collections, QD_RULES_SYNCED, "", "1")?;
            Ok(())
        })
    }

    /// Новые наборы поставки — в уже заполненную базу, каждый один раз (D-100). Удалённый
    /// человеком не возвращается: он записан как выданный. На чистой установке `seed` уже
    /// положил всё, и здесь ставится только отметка.
    pub fn offer() -> Result<()> {
        let given = Db::get(Table::Collections, OFFERED, "")?;
        let present: Vec<String> = Self::folder(RULES).into_iter().map(|(id, _)| id).collect();
        let (missing, marker) = offered(given.as_deref(), &present);
        if given.as_deref() != Some(marker.as_str()) {
            Db::batch(|batch| {
                for (id, shipped) in &missing {
                    batch.put(Table::Collections, RULES, id, shipped)?;
                }
                batch.put(Table::Collections, OFFERED, "", &marker)
            })?;
        }
        if Db::get(Table::Collections, QD_RULES_SYNCED, "")?.is_none() {
            sync_shipped_rules_v1()?;
        }
        Ok(())
    }

    /// Доучить коллекции, перенесённые с файлов (D-170), тому, что новые получают образцом:
    /// перевод названий наборов, каталог rule sets, провайдеры DNS под категории (S-033).
    /// Каждое — один раз: `done` отвечает, стояла ли у старой папки метка этого шага.
    /// Правки владельца сохраняются, удалённое им не возвращается (D-100).
    pub fn upgrade(done: impl Fn(&str) -> bool) -> Result<()> {
        if !done(".rule-titles-v1") {
            for (id, shipped) in RULES_SHIPPED {
                let Some(text) = Db::get(Table::Collections, RULES, id)? else {
                    continue;
                };
                if let Some(updated) = translated_title(&text, shipped) {
                    Db::put(Table::Collections, RULES, id, &updated)?;
                }
            }
        }
        if !done(".lists-v1") && Db::get(Table::Collections, LISTS, "")?.is_none() {
            Db::put(Table::Collections, LISTS, "", LISTS_SHIPPED)?;
        }
        if !done(".dns-v2") {
            if let Some(text) = Db::get(Table::Collections, DNS, "")? {
                if let Some(updated) = with_providers(&text, DNS_SHIPPED, &DNS_ADDED_V2) {
                    Db::put(Table::Collections, DNS, "", &updated)?;
                }
            }
        }
        Ok(())
    }

    /// Прочитать коллекцию резолверов. Строки нет — читаем вшитый образец: она нужна окну
    /// всегда, а первый запуск не должен показывать пустой список.
    pub fn dns() -> Result<Resolvers> {
        parse_named(DNS, DNS_SHIPPED)
    }

    /// Прочитать каталог rule sets (D-157).
    pub fn lists() -> Result<ListCatalog> {
        parse_named(LISTS, LISTS_SHIPPED)
    }

    /// Вшитый образец резолверов — тестам, которым нужна поставка, а не копия на машине.
    #[cfg(test)]
    pub fn shipped_dns() -> Resolvers {
        read(DNS_SHIPPED, DNS).expect("образец резолверов читается")
    }

    /// Положить элемент коллекции-папки. Проверять идентификатор — дело того, кто его принёс.
    pub fn put(folder: &str, id: &str, text: &str) -> Result<()> {
        Db::put(Table::Collections, folder, id, text)
    }

    /// Убрать элемент коллекции-папки.
    pub fn remove(folder: &str, id: &str) -> Result<()> {
        Db::remove(Table::Collections, folder, id)
    }

    /// Элементы коллекции-папки: `(идентификатор, содержимое)`, по алфавиту.
    ///
    /// Порядок задаётся здесь: у наборов правил от него зависит порядок строк в собранном
    /// конфиге.
    pub fn folder(name: &str) -> Vec<(String, String)> {
        Db::parts(Table::Collections, name)
            .unwrap_or_default()
            .into_iter()
            .filter(|(id, _)| !id.is_empty())
            .collect()
    }
}

/// Что положить и какой станет отметка. `given` — отметка из базы, `None` — её не было:
/// тогда выданы наборы первой поставки. Набор, который уже лежит, не перекладывается.
fn offered(given: Option<&str>, present: &[String]) -> (Vec<(&'static str, &'static str)>, String) {
    let given: Vec<&str> = match given {
        Some(text) => text
            .lines()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .collect(),
        None => RULES_FIRST.to_vec(),
    };
    let missing = RULES_SHIPPED
        .into_iter()
        .filter(|(id, _)| !given.contains(id) && !present.iter().any(|have| have == id))
        .collect();
    let mut marker = given;
    for (id, _) in RULES_SHIPPED {
        if !marker.contains(&id) {
            marker.push(id);
        }
    }
    (
        missing,
        marker.join(
            "
",
        ),
    )
}

/// Одноразовая миграция старой поставки наборов правил (правки пользователя не затираются, D-100):
/// - убирает нетронутый старый `block-ads` (1 строка `GEOSITE,category-ads-all,REJECT`);
/// - обновляет нетронутые `ai`, `direct-ru`, `geoblock` без поля `description:` до расширенных
///   версий с наборами QD, `GEOIP,RU,DIRECT,no-resolve` и описанием сервисов.
fn sync_shipped_rules_v1() -> Result<()> {
    let old_ads = Db::get(Table::Collections, RULES, "block-ads")?;
    let drop_ads = old_ads.as_deref().is_some_and(is_untouched_legacy_ads);
    let mut updates: Vec<(&'static str, &'static str)> = Vec::new();
    for id in ["direct-ru", "ai", "geoblock"] {
        let Some((_, shipped)) = RULES_SHIPPED.iter().find(|(sid, _)| *sid == id) else {
            continue;
        };
        let Some(existing) = Db::get(Table::Collections, RULES, id)? else {
            continue;
        };
        if is_untouched_legacy_set(&existing, shipped) {
            updates.push((id, *shipped));
        }
    }
    Db::batch(|batch| {
        if drop_ads {
            batch.remove(Table::Collections, RULES, "block-ads")?;
        }
        for (id, shipped) in &updates {
            batch.put(Table::Collections, RULES, id, shipped)?;
        }
        batch.put(Table::Collections, QD_RULES_SYNCED, "", "1")
    })
}

fn is_untouched_legacy_ads(text: &str) -> bool {
    let Ok(map) = crate::yaml::Yaml::top_mapping(text) else {
        return false;
    };
    let Some(rules) = map
        .get(serde_yaml::Value::from("rules"))
        .and_then(serde_yaml::Value::as_sequence)
    else {
        return false;
    };
    rules.len() == 1 && rules[0].as_str() == Some("GEOSITE,category-ads-all,REJECT")
}

fn is_untouched_legacy_set(existing: &str, shipped: &str) -> bool {
    let (Ok(cur), Ok(sample)) = (
        crate::yaml::Yaml::top_mapping(existing),
        crate::yaml::Yaml::top_mapping(shipped),
    ) else {
        return false;
    };
    !cur.contains_key(serde_yaml::Value::from("description"))
        && cur.get(serde_yaml::Value::from("title")) == sample.get(serde_yaml::Value::from("title"))
}

fn translated_title(text: &str, shipped: &str) -> Option<String> {
    let map = crate::yaml::Yaml::top_mapping(text).ok()?;
    let sample = crate::yaml::Yaml::top_mapping(shipped).ok()?;
    let key = serde_yaml::Value::from("title_en");
    if map.contains_key(&key)
        || map.get(serde_yaml::Value::from("title")) != sample.get(serde_yaml::Value::from("title"))
    {
        return None;
    }
    let title = serde_yaml::to_string(sample.get(&key)?).ok()?;
    let updated = format!("{text}\ntitle_en: {title}");
    crate::yaml::Yaml::top_mapping(&updated).ok()?;
    Some(updated)
}

/// Провайдеры, добавленные в образец под выбор категории DNS (S-033).
const DNS_ADDED_V2: [&str; 4] = ["controld", "mullvad", "dnsforge", "libredns"];

/// Документ резолверов с дописанными блоками образца для тех `ids`, которых в нём нет.
/// `None` — дописывать нечего или итог не читается так, как ждём (например, `providers:`
/// у владельца не последний ключ): тогда файл не трогаем.
fn with_providers(text: &str, shipped: &str, ids: &[&str]) -> Option<String> {
    let own: Resolvers = serde_yaml::from_str(text).ok()?;
    let missing: Vec<&str> = ids
        .iter()
        .copied()
        .filter(|id| !own.providers.iter().any(|provider| provider.id == *id))
        .collect();
    if missing.is_empty() {
        return None;
    }
    let mut out = text.trim_end().to_string();
    out.push('\n');
    for id in &missing {
        out.push('\n');
        out.push_str(&provider_block(shipped, id)?);
    }
    let after: Resolvers = serde_yaml::from_str(&out).ok()?;
    let complete = missing
        .iter()
        .all(|id| after.providers.iter().any(|provider| provider.id == *id));
    (complete && after.providers.len() == own.providers.len() + missing.len()).then_some(out)
}

/// Текст одного провайдера образца: от его `  - id:` до следующего провайдера
/// или комментария над ним.
fn provider_block(shipped: &str, id: &str) -> Option<String> {
    let head = format!("  - id: {id}");
    let mut lines = shipped.lines().skip_while(|line| line.trim_end() != head);
    let first = lines.next()?;
    let mut block = vec![first];
    block
        .extend(lines.take_while(|line| !line.starts_with("  - id: ") && !line.starts_with("  #")));
    while block.last().is_some_and(|line| line.trim().is_empty()) {
        block.pop();
    }
    Some(block.join("\n") + "\n")
}

/// Общее чтение документа: строка из базы, а нет её — вшитый образец.
fn parse_named<T: serde::de::DeserializeOwned>(name: &str, shipped: &str) -> Result<T> {
    let text = Db::get(Table::Collections, name, "")
        .ok()
        .flatten()
        .unwrap_or_else(|| shipped.to_string());
    read(&text, name)
}

fn read<T: serde::de::DeserializeOwned>(text: &str, name: &str) -> Result<T> {
    serde_yaml::from_str(text)
        .map_err(|e| AppError::invalid(format!("Коллекция «{name}» не читается: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Образцы обязаны читаться своей же схемой: вшитый в бинарь битый файл означал бы,
    /// что на чистой машине раздел не открывается вовсе.
    #[test]
    fn the_shipped_samples_parse() {
        read::<Resolvers>(DNS_SHIPPED, DNS).expect("резолверы");
        let lists = read::<ListCatalog>(LISTS_SHIPPED, LISTS).expect("rule sets");
        for list in &lists.lists {
            assert_eq!(
                crate::slug::Slug::of(&list.id, ""),
                list.id,
                "{}: имя уходит в правило и в путь",
                list.id
            );
            assert!(!list.urls.is_empty(), "{}: неоткуда качать", list.id);
        }
        for (id, text) in RULES_SHIPPED {
            let value: serde_yaml::Value = serde_yaml::from_str(text).expect(id);
            assert!(value.get("title").is_some(), "{id}: нет заголовка");
            assert!(
                value.get("title_en").is_some(),
                "{id}: нет английского заголовка"
            );
            assert!(
                value.get("description").is_some(),
                "{id}: нет описания сервисов"
            );
            assert!(
                value.get("description_en").is_some(),
                "{id}: нет английского описания сервисов"
            );
            assert!(value.get("rules").is_some(), "{id}: нет правил");
        }
    }

    /// Новый набор поставки доходит до заполненной базы один раз; удалённый человеком —
    /// ни из первой поставки, ни из новой — не возвращается.
    #[test]
    fn a_new_shipped_set_arrives_once_and_a_deleted_one_stays_deleted() {
        let have = |ids: &[&str]| ids.iter().map(|id| id.to_string()).collect::<Vec<_>>();
        let ids = |missing: &[(&'static str, &'static str)]| -> Vec<&'static str> {
            missing.iter().map(|(id, _)| *id).collect()
        };

        // Установка до этой отметки: block-ads человек удалил, новых наборов ещё нет.
        let (missing, marker) = offered(None, &have(&["direct-ru"]));
        assert_eq!(
            ids(&missing),
            [
                "ai",
                "streaming",
                "social",
                "messengers",
                "games",
                "work",
                "dev",
                "shopping",
                "travel",
                "finance",
                "geoblock"
            ]
        );
        assert!(marker.lines().any(|line| line == "direct-ru"));
        assert!(marker.lines().any(|line| line == "block-ads"));
        assert!(marker.lines().any(|line| line == "streaming"));

        // Следующий запуск: ai человек тоже удалил — не возвращается.
        let (missing, again) = offered(Some(&marker), &have(&["direct-ru", "geoblock"]));
        assert!(missing.is_empty());
        assert_eq!(again, marker);

        // Чистая установка: `seed` положил всё — только отметка.
        let all_shipped: Vec<String> = RULES_SHIPPED.iter().map(|(id, _)| id.to_string()).collect();
        let (missing, _) = offered(None, &all_shipped);
        assert!(missing.is_empty());
    }

    /// Дописываются только недостающие из названных, текст владельца остаётся как был,
    /// а второй проход ничего не меняет.
    #[test]
    fn new_providers_are_appended_without_touching_the_rest() {
        let own = "# мой комментарий\nversion: 1\nproviders:\n  - id: mine\n    name: Мой\n    variants: []\n  - id: dnsforge\n    name: свой\n    variants: []\n";
        let updated = with_providers(own, DNS_SHIPPED, &DNS_ADDED_V2).unwrap();
        assert!(updated.starts_with(own.trim_end()), "своё переписано");
        let after: Resolvers = serde_yaml::from_str(&updated).unwrap();
        let ids: Vec<&str> = after.providers.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["mine", "dnsforge", "controld", "mullvad", "libredns"]);
        assert_eq!(after.providers[1].name, "свой", "свой dnsforge не заменён");
        assert!(with_providers(&updated, DNS_SHIPPED, &DNS_ADDED_V2).is_none());
    }

    /// Если `providers:` не последний ключ, дописанное ушло бы не туда — тогда не трогаем.
    #[test]
    fn providers_not_last_means_hands_off() {
        let own = "providers:\n  - id: mine\n    name: Мой\n    variants: []\nversion: 1\n";
        assert!(with_providers(own, DNS_SHIPPED, &DNS_ADDED_V2).is_none());
    }

    #[test]
    fn adding_a_translation_preserves_user_rules_and_names() {
        let shipped = RULES_SHIPPED[1].1;
        let old = "# my comment\ntitle: Нейросети\nrules: [MATCH,DIRECT]\n";
        let updated = translated_title(old, shipped).unwrap();
        assert!(
            updated.starts_with(old),
            "содержимое и комментарии не переписываются"
        );
        assert!(updated.contains("title_en: AI services"));
        assert!(translated_title(&updated, shipped).is_none());
        assert!(translated_title("title: Mine\nrules: [MATCH,DIRECT]", shipped).is_none());
        assert!(translated_title("%%%", shipped).is_none());
    }

    #[test]
    fn untouched_legacy_ads_detection_spares_custom_rules() {
        assert!(is_untouched_legacy_ads(
            "title: Блокировка рекламы\nrules:\n  - GEOSITE,category-ads-all,REJECT\n"
        ));
        assert!(!is_untouched_legacy_ads(
            "title: Блокировка рекламы\nrules:\n  - GEOSITE,category-ads-all,REJECT\n  - DOMAIN-SUFFIX,ads.example,REJECT\n"
        ));
    }
}
