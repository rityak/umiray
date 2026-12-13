//! Группы как вещи со своими именами и составом (D-172): переименование своей группы
//! со всем, что на неё смотрит, и группы, которые клиент собирает сам.
//!
//! Куда идёт трафик — забота `Routing`; здесь — что такое группа и как она называется.
//! До живого ядра каждую правку доводит `Connection::change`.

use serde::Serialize;

use crate::app::state::AppState;
use crate::config::auto::{AutoGroups, Exclude, Grouping};
use crate::config::direction::AUTO;
use crate::config::files::{Documents, GROUPS};
use crate::config::groups::GroupsCodec;
use crate::config::presets::{PresetStore, RULES};
use crate::config::rename;
use crate::config::udp::UdpGroup;
use crate::error::Result;
use crate::render::effective::ConfigRenderer;
use crate::render::mihomo_groups::Built;
use crate::render::plan::Route;

/// Где ссылаются на группу: другие группы (`proxies:`) и наборы маршрутизации.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupRefs {
    pub groups: Vec<String>,
    pub presets: Vec<String>,
}

pub struct Groups;

impl Groups {
    /// Какие сохранённые группы и наборы маршрутизации ссылаются на группу `name`.
    pub fn references(&self, name: &str) -> GroupRefs {
        let groups = Documents::read(GROUPS)
            .ok()
            .and_then(|text| GroupsCodec::parse(&text).ok())
            .map(|list| {
                list.into_iter()
                    .filter(|group| {
                        group.name != name && group.proxies.iter().any(|proxy| proxy == name)
                    })
                    .map(|group| group.name)
                    .collect()
            })
            .unwrap_or_default();
        let presets = PresetStore::list()
            .into_iter()
            .filter(|preset| {
                PresetStore::content(&preset.id)
                    .ok()
                    .is_some_and(|text| rename::route_mentions(&text, name))
            })
            .map(|preset| preset.name)
            .collect();
        GroupRefs { groups, presets }
    }

    /// Записать документ групп. Если какие-то сохранённые группы были удалены,
    /// автоматически снимаем ссылки на них из оставшихся групп, всех наборов
    /// маршрутизации и настроек (выбор выхода и значки).
    pub fn write_document(&self, state: &AppState, text: &str) -> Result<()> {
        let before = user_groups();
        let removed: Vec<String> = match GroupsCodec::parse(text) {
            Ok(after) => {
                let kept: Vec<String> = after.into_iter().map(|group| group.name).collect();
                before
                    .into_iter()
                    .filter(|name| !kept.iter().any(|other| other == name))
                    .collect()
            }
            Err(_) => Vec::new(),
        };
        if removed.is_empty() {
            return Documents::write(GROUPS, text);
        }
        let cleaned = rename::unlink_in_groups(text, &removed)?.unwrap_or_else(|| text.to_string());
        for preset in PresetStore::list() {
            let Ok(content) = PresetStore::content(&preset.id) else {
                continue;
            };
            if let Ok(Some(changed)) = rename::unlink_in_route(&content, &removed) {
                PresetStore::write(&preset.id, RULES, &changed)?;
            }
        }
        Documents::write(GROUPS, &cleaned)?;
        state.settings.update(|settings| {
            if settings
                .selected
                .as_deref()
                .is_some_and(|sel| removed.iter().any(|name| name == sel))
            {
                settings.selected = None;
            }
            for name in &removed {
                settings.group_icons.remove(name);
            }
        })
    }

    /// Переименовать свою группу — вместе со всем, что на неё смотрит: другие группы,
    /// правила всех наборов, выбор в «Соединении» и её значок. Иначе её правила молча ушли бы
    /// в `umiray` (D-156). Имя проверяется до записи: занятое, служебное или с запятой
    /// сломало бы конфиг.
    pub fn rename(&self, state: &AppState, from: &str, to: &str) -> Result<()> {
        let mut taken: Vec<String> = user_groups()
            .into_iter()
            .filter(|name| name != from)
            .collect();
        taken.extend(state.catalog.names());
        let to = rename::check(to, &taken)?;
        if to == from {
            return Ok(());
        }
        let groups = rename::in_groups(&Documents::read(GROUPS)?, from, &to)?;
        // Сначала наборы, потом группы: упади запись посередине, правила целились бы
        // в имя, которого ещё нет, — сборка уведёт их в `umiray` (D-156), а не откажет.
        for preset in PresetStore::list() {
            let text = PresetStore::content(&preset.id)?;
            if let Some(changed) = rename::in_route(&text, from, &to)? {
                PresetStore::write(&preset.id, RULES, &changed)?;
            }
        }
        Documents::write(GROUPS, &groups)?;
        state.settings.update(|settings| {
            if settings.selected.as_deref() == Some(from) {
                settings.selected = Some(to.clone());
            }
            if let Some(icon) = settings.group_icons.remove(from) {
                settings.group_icons.insert(to.clone(), icon);
            }
        })
    }

    /// Кого нет в `AUTO`.
    pub fn set_exclude(&self, exclude: &Exclude) -> Result<()> {
        AutoGroups::set_exclude(exclude)
    }

    /// Какие группы клиент собирает сам: по стране и по протоколу.
    pub fn grouping(&self) -> Grouping {
        AutoGroups::grouping()
    }

    /// Снятая UDP-группа снимает и правило: вести UDP ему больше некуда (D-113).
    pub fn set_grouping(&self, grouping: Grouping) -> Result<()> {
        AutoGroups::set_grouping(grouping)?;
        if !grouping.udp && UdpGroup::on() {
            UdpGroup::write(false)?;
        }
        Ok(())
    }

    /// Правило «весь UDP — в `umiray-udp`» (D-113). Включённое, оно включает и группу: она
    /// остаётся и тогда, когда правило снимут.
    pub fn set_udp_rule(&self, on: bool) -> Result<()> {
        let grouping = AutoGroups::grouping();
        if on && !grouping.udp {
            AutoGroups::set_grouping(Grouping {
                udp: true,
                ..grouping
            })?;
        }
        UdpGroup::write(on)
    }
}

impl Groups {
    /// Группы клиента такими, какими их соберёт сборка этого маршрута. Своя группа с именем
    /// автогруппы главнее, поэтому имена своих групп идут в сборку занятыми.
    pub fn built(&self, route: &Route) -> Result<Vec<Built>> {
        ConfigRenderer::built(route, &user_groups())
    }

    /// Чем ещё бывает выход, кроме узла: свои группы и группы клиента. `AUTO` здесь лишний —
    /// он своё направление, а не `manual`.
    pub fn exits(&self, built: &[Built]) -> Vec<String> {
        user_groups()
            .into_iter()
            .chain(built.iter().map(|group| group.name.clone()))
            .filter(|name| name != AUTO)
            .collect()
    }
}

/// Имена своих групп из общего документа (D-075). Документ, который не разбирается, —
/// ни одной: его ошибку честно назовёт сборка.
fn user_groups() -> Vec<String> {
    Documents::read(GROUPS)
        .ok()
        .and_then(|text| GroupsCodec::parse(&text).ok())
        .map(|groups| groups.into_iter().map(|group| group.name).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::direction::SELECTOR;
    use crate::config::rules::RulesCodec;

    #[test]
    fn deleting_a_group_unlinks_other_groups_presets_and_settings() {
        let _sandbox = crate::paths::Sandbox::new("groups-delete-unlink");
        let state = AppState::new();
        let preset = PresetStore::create(
            "Тест",
            "rules:\n  - DOMAIN-SUFFIX,example.com,OLD\n  - DOMAIN-SUFFIX,ru,DIRECT\n  - MATCH,OLD\nrule-sets:\n  - id: antifilter\n    target: OLD\nready:\n  - id: direct-ru\n    target: OLD\n",
        )
        .unwrap();
        Documents::write(
            GROUPS,
            "proxy-groups:\n  - name: OLD\n    type: select\n    proxies: [DIRECT]\n  - name: CHAIN\n    type: select\n    proxies: [OLD, DIRECT]\n",
        )
        .unwrap();
        state
            .settings
            .update(|s| {
                s.selected = Some("OLD".into());
                s.group_icons.insert("OLD".into(), "lucide:globe".into());
            })
            .unwrap();

        let refs = state.groups.references("OLD");
        assert_eq!(refs.groups, vec!["CHAIN"]);
        assert_eq!(refs.presets, vec!["Тест"]);

        // Сохраняем документ без группы OLD — ссылка в CHAIN осталась в переданном тексте,
        // как при удалении в коде.
        state
            .groups
            .write_document(
                &state,
                "proxy-groups:\n  - name: CHAIN\n    type: select\n    proxies: [OLD, DIRECT]\n",
            )
            .unwrap();

        let saved_groups = GroupsCodec::parse(&Documents::read(GROUPS).unwrap()).unwrap();
        assert_eq!(saved_groups.len(), 1);
        assert_eq!(saved_groups[0].name, "CHAIN");
        assert_eq!(saved_groups[0].proxies, vec!["DIRECT"]);

        let saved_route = RulesCodec::parse(&PresetStore::content(&preset.id).unwrap()).unwrap();
        assert_eq!(saved_route.rules.len(), 1);
        assert_eq!(saved_route.rules[0].target, "DIRECT");
        assert!(saved_route.rule_sets.is_empty());
        assert_eq!(saved_route.ready[0].target, None);
        assert_eq!(saved_route.fallback, SELECTOR);

        let settings = state.settings.get();
        assert_eq!(settings.selected, None);
        assert!(!settings.group_icons.contains_key("OLD"));
    }
}
