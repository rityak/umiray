//! Сколько до сервера: каким способом просили, тем и меряем (D-069).
//!
//! Способов четыре, и живут они в трёх разных местах:
//!
//! - **ICMP и TCP** клиент делает сам (`nodes/ping.rs`) — ядро для них не нужно вовсе;
//! - **через прокси** меряет ядро: узлы провайдера поимённо не адресуются, зато один
//!   вызов проверяет весь источник разом и параллельно;
//! - **через прокси с keep-alive** меряем **своим** соединением через служебный вход
//!   ядра (D-072): только так во втором запросе не остаётся рукопожатия.
//!
//! Модуль отдельный, потому что это разводка, а не состояние: `AppState` о ней не знает
//! ничего, кроме результата, и цикла между ними не возникает.

use crate::app::engine::{Capture, Engine};
use crate::core::mihomo::Mihomo;
use crate::error::{AppError, Result};
use crate::nodes::ping::Pinger;
use crate::nodes::ping::{self, Method, Table};
use crate::nodes::Node;

/// Куда сообщать готовые замеры по ходу дела. Нужен только последовательному способу:
/// у него на тридцати узлах десятки секунд, и держать всё до конца значило бы показывать
/// пустую колонку всё это время (S-016).
pub type Progress<'a> = &'a (dyn Fn(&str, ping::Reply) + Sync);

pub struct Measure;

impl Measure {
    pub async fn run(
        nodes: &[Node],
        mihomo: &Mihomo,
        method: Method,
        progress: Progress<'_>,
    ) -> Result<Table> {
        let tun_active = matches!(mihomo.state().capture, Some(Capture::Tun { .. }));
        match method {
            Method::Icmp | Method::Tcp => own(nodes, mihomo, method, tun_active).await,
            Method::Proxy => {
                through_proxy(&nodes.iter().collect::<Vec<_>>(), mihomo, !tun_active).await
            }
            Method::ProxyKeepalive => through_tunnel(nodes, mihomo, progress, !tun_active).await,
        }
    }
}

/// Свои способы — ICMP и TCP, — но **не для всех** и **не поверх активного TUN**.
///
/// 1. В режиме TUN локальный стек адаптера (`gvisor`/`mixed`/`system`) завершает TCP-рукопожатие
///    мгновенно на самой машине (0–1 мс), а DNS отдаёт fake-ip `198.18.0.0/15`, поэтому прямой
///    TCP/ICMP с хоста показывает ложные `0 мс`. Пока поднят TUN, замеряем реальную задержку
///    силами самого ядра (`through_proxy`).
/// 2. У `hysteria2`, `tuic` и `wireguard` TCP-порта нет вовсе — их также меряет ядро.
async fn own(nodes: &[Node], mihomo: &Mihomo, method: Method, tun_active: bool) -> Result<Table> {
    if tun_active && mihomo.status().running {
        let refs: Vec<&Node> = nodes.iter().collect();
        let mut replies = through_proxy(&refs, mihomo, false).await?;
        for reply in replies.values_mut() {
            reply.fallback = true;
        }
        return Ok(replies);
    }

    let (udp, rest): (Vec<&Node>, Vec<&Node>) =
        nodes.iter().partition(|node| Pinger::udp_only(&node.kind));
    let mut table = Pinger::sweep(unique(&rest), method).await;

    if udp.is_empty() {
        return Ok(table);
    }
    if !mihomo.status().running {
        table.extend(Pinger::sweep(unique(&udp), method).await);
        return Ok(table);
    }

    // Замер через ядро может не выйти по своим причинам (узел не заведён провайдером,
    // ядро отказало) — тогда остаётся прежний путь, а не пустая колонка.
    match through_proxy(&udp, mihomo, true).await {
        Ok(measured) => {
            for (address, mut reply) in measured {
                // Число получено не тем способом, который просили: колонка обязана
                // показывать измеренное и помечать это (D-069).
                reply.fallback = true;
                table.insert(address, reply);
            }
        }
        Err(_) => table.extend(Pinger::sweep(unique(&udp), method).await),
    }
    Ok(table)
}

/// Второй запрос в уже поднятом туннеле — «чистое время ответа» (D-072).
///
/// Служебная группа одна на всех, поэтому замер **последовательный**: навели на узел,
/// померили, навели на следующий. Цена замерена в S-016 — 0.2–0.7 с на живой узел
/// и таймаут на мёртвый, — поэтому каждый результат уходит наружу сразу, а не в конце.
async fn through_tunnel(
    nodes: &[Node],
    mihomo: &Mihomo,
    progress: Progress<'_>,
    allow_icmp_fallback: bool,
) -> Result<Table> {
    let Some(port) = mihomo.probe_port() else {
        return Err(AppError::invalid(
            "Замер через прокси идёт через само ядро — сначала подключитесь.",
        ));
    };

    let mut table = Table::new();
    for node in nodes {
        let Some(address) = node.address.clone() else {
            continue;
        };
        // Один сервер в двух подписках — один замер: наводить группу второй раз незачем.
        if table.contains_key(&address) {
            continue;
        }
        // Узел, которого ядро не завело (D-063), навести нельзя — ему достанется фолбэк.
        if mihomo.probe_select(&node.name).await.is_err() {
            continue;
        }
        let Ok(Some(ms)) = tokio::task::spawn_blocking(move || Pinger::keepalive(port)).await
        else {
            continue;
        };
        let reply = ping::Reply {
            ms,
            method: Method::ProxyKeepalive,
            fallback: false,
        };
        progress(&address, reply);
        table.insert(address, reply);
    }

    if !allow_icmp_fallback {
        return Ok(table);
    }
    // Кто через туннель не отозвался, тот получает ICMP — как и в обычном «через прокси».
    let missing: Vec<String> = addresses(nodes)
        .into_iter()
        .filter(|address| !table.contains_key(address))
        .collect();
    table.extend(Pinger::sweep(missing, Method::ProxyKeepalive).await);
    Ok(table)
}

/// Запрос **через сам узел**, два подхода, лучший из двух.
///
/// Меряет ядро, и только у провайдера целиком: узлы провайдера не адресуются поимённо —
/// `GET /proxies/<узел>/delay` отвечает 404 (S-011, S-012). Зато один вызов меряет весь
/// источник разом и параллельно, поэтому два подхода стоят двух вызовов, а не двух
/// замеров на узел.
///
/// Ручные узлы вне провайдера проверяем через индивидуальный запрос.
async fn through_proxy(
    nodes: &[&Node],
    mihomo: &Mihomo,
    allow_icmp_fallback: bool,
) -> Result<Table> {
    if !mihomo.status().running {
        return Err(AppError::invalid(
            "Замер через прокси идёт через само ядро — сначала подключитесь.",
        ));
    }

    let mut rounds = std::collections::BTreeMap::new();
    for node in nodes {
        rounds.insert(node.source.as_str(), 0usize);
    }
    for _ in 0..2 {
        for (source, count) in &mut rounds {
            if mihomo.healthcheck(source).await.is_ok() {
                *count += 1;
            }
        }
    }

    let history = mihomo.delays().await?;
    let mut table = Table::new();
    for node in nodes {
        let Some(address) = node.address.as_deref() else {
            continue;
        };
        let provider = history.get(&node.source);
        let ms = match provider.and_then(|entries| entries.get(&node.name)) {
            Some(seen) => recent_delay(seen, rounds[node.source.as_str()]),
            None => mihomo.proxy_delay(&node.name).await,
        };
        if let Some(ms) = ms {
            table.insert(
                address.to_string(),
                ping::Reply {
                    ms,
                    method: Method::Proxy,
                    fallback: false,
                },
            );
        }
    }

    // Кто через прокси не отозвался, получает ICMP-фолбэк только вне TUN (в TUN fake-ip даст 0 мс).
    if allow_icmp_fallback {
        let missing: Vec<String> = unique(nodes)
            .into_iter()
            .filter(|address| !table.contains_key(address))
            .collect();
        table.extend(Pinger::sweep(missing, Method::Proxy).await);
    }
    Ok(table)
}

// После сбоя запроса не выдаём старую историю за свежую проверку.
fn recent_delay(history: &[u32], rounds: usize) -> Option<u32> {
    best_of_two(&history[history.len().saturating_sub(rounds)..])
}

/// Лучшее из двух последних измерений. Ноль у ядра означает «не ответил», а не «мгновенно».
fn best_of_two(history: &[u32]) -> Option<u32> {
    history
        .iter()
        .rev()
        .take(2)
        .copied()
        .filter(|ms| *ms > 0)
        .min()
}

/// То же самое для подмножества по ссылкам: `Node` не копируется, а мерить приходится
/// то одну половину списка, то другую.
fn unique(nodes: &[&Node]) -> Vec<String> {
    let mut addresses: Vec<String> = nodes
        .iter()
        .filter_map(|node| node.address.clone())
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

/// Адреса всех узлов, по разу каждый: один сервер может стоять в двух подписках,
/// и мерить его дважды незачем.
fn addresses(nodes: &[Node]) -> Vec<String> {
    let mut addresses: Vec<String> = nodes
        .iter()
        .filter_map(|node| node.address.clone())
        .collect();
    addresses.sort();
    addresses.dedup();
    addresses
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_checks_do_not_reuse_old_delays() {
        assert_eq!(recent_delay(&[12, 81], 0), None);
        assert_eq!(recent_delay(&[12, 81], 1), Some(81));
        assert_eq!(recent_delay(&[12, 0], 1), None);
    }

    /// «Два подхода, лучший из двух» — это правило, а не пожелание: берём именно последние
    /// два замера, потому что перед чтением истории мы прогнали ровно две проверки.
    #[test]
    fn the_best_of_the_last_two_wins() {
        assert_eq!(best_of_two(&[10, 900, 300, 120]), Some(120));
        assert_eq!(best_of_two(&[120]), Some(120));
        assert_eq!(best_of_two(&[]), None);
    }

    /// Ноль у ядра — это «не ответил». Пропустить его значило бы объявить мёртвый узел
    /// самым быстрым в таблице.
    #[test]
    fn a_zero_is_silence_and_not_the_fastest_node() {
        assert_eq!(best_of_two(&[0, 0]), None);
        assert_eq!(best_of_two(&[300, 0]), Some(300));
    }
}
