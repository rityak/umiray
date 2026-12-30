//! Классификация LTE по каталогу узлов. Политика допуска применяется отдельно.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

use crate::domain::{LteNodeOverride, Node, Source, SourceKind};

const MAX_KEYWORDS: usize = 64;
const MAX_KEYWORD_CHARS: usize = 64;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LteNodePolicy {
    #[default]
    Off,
    CellularOnly,
    AlwaysExclude,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LteNodeFilter {
    pub policy: LteNodePolicy,
    pub keywords: Vec<String>,
    pub match_source_name: bool,
}

impl Default for LteNodeFilter {
    fn default() -> Self {
        Self {
            policy: LteNodePolicy::Off,
            keywords: [
                "lte",
                "4g",
                "wl",
                "бс",
                "белые списки",
                "белый список",
                "белых списков",
                "белого списка",
                "белый интернет",
                "white list",
                "whitelist",
                "мост",
                "обход",
                "антиглушилка",
                "глушилка",
            ]
            .map(str::to_owned)
            .to_vec(),
            match_source_name: false,
        }
    }
}

impl LteNodeFilter {
    pub fn normalized(mut self) -> Self {
        let mut seen = BTreeSet::new();
        self.keywords = self
            .keywords
            .iter()
            .map(|keyword| normalize(keyword))
            .filter(|keyword| {
                !keyword.is_empty()
                    && keyword.chars().count() <= MAX_KEYWORD_CHARS
                    && seen.insert(keyword.clone())
            })
            .take(MAX_KEYWORDS)
            .collect();
        self
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LteClassificationSource {
    ManualLte,
    ManualRegular,
    Keyword,
    SourceKeyword,
    Dialer,
    #[default]
    None,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LteClassification {
    pub is_lte: bool,
    pub source: LteClassificationSource,
    pub matched_keyword: Option<String>,
    pub via_node_name: Option<String>,
}

fn normalize(value: &str) -> String {
    let separated: String = value
        .nfkc()
        .flat_map(char::to_lowercase)
        .map(|ch| if ch.is_alphanumeric() { ch } else { ' ' })
        .collect();
    separated.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn matches_phrase(tokens: &[&str], phrase: &[&str]) -> bool {
    let short_mark = phrase.len() == 1
        && (2..=4).contains(&phrase[0].chars().count())
        && phrase[0].chars().all(char::is_alphabetic);
    tokens.windows(phrase.len()).any(|window| {
        window == phrase
            || (short_mark
                && window[0].strip_prefix(phrase[0]).is_some_and(|suffix| {
                    !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
                }))
    })
}

/// Классифицирует все узлы, включая промежуточные dialer-узлы, одним проходом по каталогу.
/// Ручная отметка управляет классификацией самого узла. LTE на любом участке
/// цепочки делает весь маршрут LTE, в том числе для узла с отметкой «Обычный».
pub fn classify_lte_nodes(
    nodes: &[Node],
    sources: &[Source],
    filter: &LteNodeFilter,
) -> BTreeMap<String, LteClassification> {
    let filter = filter.clone().normalized();
    let phrases: Vec<_> = filter
        .keywords
        .iter()
        .map(|keyword| (keyword, keyword.split_whitespace().collect::<Vec<_>>()))
        .collect();
    let keyword = |name: &str| {
        let name = normalize(name);
        let tokens: Vec<_> = name.split_whitespace().collect();
        phrases
            .iter()
            .find(|(_, phrase)| matches_phrase(&tokens, phrase))
            .map(|(keyword, _)| (*keyword).clone())
    };
    let sources: BTreeMap<_, _> = sources
        .iter()
        .filter(|source| source.kind == SourceKind::SubscriptionUrl)
        .map(|source| (source.id.as_str(), source.name.as_str()))
        .collect();
    let by_id: BTreeMap<_, _> = nodes.iter().map(|node| (node.id.as_str(), node)).collect();
    let direct: BTreeMap<_, _> = nodes
        .iter()
        .map(|node| {
            let manual = node
                .override_cfg
                .as_ref()
                .and_then(|cfg| cfg.lte_classification);
            let name_match = || {
                keyword(&node.display_name).or_else(|| {
                    node.override_cfg
                        .as_ref()
                        .and_then(|cfg| cfg.display_name.as_deref())
                        .and_then(keyword)
                })
            };
            let source_match = || {
                if filter.match_source_name {
                    sources
                        .get(node.source_id.as_str())
                        .and_then(|name| keyword(name))
                } else {
                    None
                }
            };
            let (source, matched_keyword) = match manual {
                Some(LteNodeOverride::Regular) => (LteClassificationSource::ManualRegular, None),
                Some(LteNodeOverride::Lte) => (LteClassificationSource::ManualLte, None),
                None => name_match()
                    .map(|word| (LteClassificationSource::Keyword, Some(word)))
                    .or_else(|| {
                        source_match()
                            .map(|word| (LteClassificationSource::SourceKeyword, Some(word)))
                    })
                    .unwrap_or_default(),
            };
            (
                node.id.as_str(),
                LteClassification {
                    is_lte: matches!(
                        source,
                        LteClassificationSource::ManualLte
                            | LteClassificationSource::Keyword
                            | LteClassificationSource::SourceKeyword
                    ),
                    source,
                    matched_keyword,
                    via_node_name: None,
                },
            )
        })
        .collect();
    let mut resolved: BTreeMap<&str, Option<&str>> = BTreeMap::new();
    for &id in by_id.keys() {
        let mut seen = BTreeSet::new();
        let mut current = Some(id);
        let via = loop {
            let Some(hop) = current else { break None };
            if let Some(&via) = resolved.get(hop) {
                break via;
            }
            if direct
                .get(hop)
                .is_some_and(|classification| classification.is_lte)
            {
                resolved.insert(hop, Some(hop));
                break Some(hop);
            }
            if !seen.insert(hop) {
                break None;
            }
            current = by_id
                .get(hop)
                .and_then(|node| node.dialer_node_id.as_deref());
        };
        resolved.extend(seen.into_iter().map(|hop| (hop, via)));
    }
    direct
        .iter()
        .map(|(&id, classification)| {
            let effective = match resolved.get(id).copied().flatten() {
                Some(via) if via != id => LteClassification {
                    is_lte: true,
                    source: LteClassificationSource::Dialer,
                    matched_keyword: direct[via].matched_keyword.clone(),
                    via_node_name: Some(by_id[via].effective_display_name().to_owned()),
                },
                _ => classification.clone(),
            };
            (id.to_owned(), effective)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_untrusted_payload;

    fn node(name: &str) -> Node {
        let parsed = parse_untrusted_payload("trojan://pw@edge.invalid:443#Edge").unwrap();
        Node {
            id: name.into(),
            source_id: "sub".into(),
            external_key: None,
            display_name: name.into(),
            favorite: false,
            protocol: parsed.nodes[0].protocol.clone(),
            override_cfg: None,
            dialer_node_id: None,
        }
    }

    #[test]
    fn classifies_whole_words_and_short_marks_with_numeric_suffix() {
        let lte = [
            "Germany LTE",
            "RU-LTE-02",
            "LTE01",
            "LTE2",
            "БЕЛЫЕ_СПИСКИ №3",
            "Белый список",
            "White-List",
            "Whitelist",
            "𝐋𝐓𝐄01",
            "𝖶𝗁𝗂𝗍𝖾𝗅𝗂𝗌𝗍",
            "ⓁⓉⒺ",
            "ＬＴＥ",
            "🟣ＬＴＥ０１",
            "Обход белых списков",
            "Обход белого списка",
            "Белый интернет",
            "DE | БС",
            "БС01",
            "NL WL-1",
            "WL02",
            "РФ Мост",
            "DE 4G",
            "Антиглушилка",
            "Глушилка",
            "Обход ограничений",
        ];
        let regular = [
            "Filter Germany",
            "Download NL",
            "VoLTE",
            "Vo𝐋𝐓𝐄",
            "Unlimited",
            "LTE01a",
            "white other list",
            "Абсолют",
            "Обслуживание",
            "Мостовая",
            "DE 40G",
        ];
        let nodes: Vec<_> = lte
            .iter()
            .chain(regular.iter())
            .map(|name| node(name))
            .collect();
        let classified = classify_lte_nodes(&nodes, &[], &LteNodeFilter::default());
        for name in lte {
            assert!(classified[name].is_lte, "{name}");
        }
        for name in regular {
            assert!(!classified[name].is_lte, "{name}");
        }
    }

    #[test]
    fn manual_names_subscription_and_cyclic_chains() {
        let mut a = node("LTE");
        a.override_cfg = Some(crate::domain::NodeOverride {
            lte_classification: Some(LteNodeOverride::Regular),
            ..Default::default()
        });
        let mut b = node("DE");
        b.override_cfg = Some(crate::domain::NodeOverride {
            display_name: Some("WhItE_LiSt".into()),
            ..Default::default()
        });
        let mut c = node("NL");
        let d = node("CH");
        let mut e = node("FI");
        let mut f = node("SE");
        let mut g = node("UK");
        g.override_cfg = Some(crate::domain::NodeOverride {
            lte_classification: Some(LteNodeOverride::Lte),
            ..Default::default()
        });
        b.dialer_node_id = Some(c.id.clone());
        c.dialer_node_id = Some(b.id.clone());
        e.dialer_node_id = Some(f.id.clone());
        f.dialer_node_id = Some(e.id.clone());
        let nodes = [a, b, c, d, e, f, g];
        let sources = [Source {
            id: "sub".into(),
            name: "LTE provider".into(),
            kind: SourceKind::SubscriptionUrl,
            url: None,
            etag: None,
            updated_at: None,
            enabled: true,
        }];
        let defaults = LteNodeFilter::default();
        let classified = classify_lte_nodes(&nodes, &sources, &defaults);
        use LteClassificationSource::{Dialer, Keyword, ManualLte, ManualRegular, SourceKeyword};
        assert_eq!(classified["LTE"].source, ManualRegular);
        assert_eq!(classified["DE"].source, Keyword);
        assert_eq!(classified["NL"].source, Dialer);
        assert_eq!(
            classified["NL"].via_node_name.as_deref(),
            Some("WhItE_LiSt")
        );
        assert_eq!(
            classified["NL"].matched_keyword.as_deref(),
            Some("white list")
        );
        assert!(!classified["FI"].is_lte && !classified["SE"].is_lte);
        assert_eq!(classified["UK"].source, ManualLte);
        assert!(!classified["CH"].is_lte);
        let with_source = LteNodeFilter {
            match_source_name: true,
            ..defaults
        };
        let classified = classify_lte_nodes(&nodes, &sources, &with_source);
        assert_eq!(classified["CH"].source, SourceKeyword);
        assert_eq!(classified["LTE"].source, ManualRegular);
    }

    #[test]
    fn normalization_deduplicates_before_the_limit() {
        let mut keywords = vec![" 🚀 ".into(), "ⓁⓉⒺ".into(), "Lte".into(), "x".repeat(65)];
        keywords.extend((0..100).map(|index| format!("word-{index}")));
        let normalized = LteNodeFilter {
            keywords,
            ..Default::default()
        }
        .normalized();
        assert_eq!(normalized.keywords.len(), 64);
        assert_eq!(normalized.keywords[0], "lte");
        assert_eq!(normalized.keywords[63], "word 62");
    }
}
