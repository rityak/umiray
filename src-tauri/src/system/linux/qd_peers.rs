//! qd v0.4.5 оставляет адреса нод вне qd0 (tunnel_linux.go, ruleAside).
//! Обычный SSH к ноде идёт через main без SO_MARK самого ядра.
//!
//! Доверяем правилам priority 5203 только при подтверждённо поднятом `qd0` и
//! активном маршруте через `qd0` в таблице 5200 (D-207).
use super::*;
use std::net::IpAddr;

pub(super) const SETS: &str = "  set qd4 { type ipv4_addr; flags timeout; timeout 25s; }
  set qd6 { type ipv6_addr; flags timeout; timeout 25s; }
";
pub(super) const ALLOW: &str = "    ip daddr @qd4 tcp dport != 53 accept
    ip6 daddr @qd6 tcp dport != 53 accept
";

fn is_disallowed_peer_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_private()
                || v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

fn has_qd_table_route(json: &[u8]) -> bool {
    let Ok(routes) = serde_json::from_slice::<Vec<serde_json::Value>>(json) else {
        return false;
    };
    routes
        .iter()
        .any(|route| route.get("dev").and_then(|v| v.as_str()) == Some("qd0"))
}

fn qd_tunnel_confirmed() -> bool {
    if !Path::new("/sys/class/net/qd0").exists() || !interface_is_up("/sys/class/net/qd0/flags") {
        return false;
    }
    let Some(ip) = tool("ip") else {
        return false;
    };
    for family in ["-4", "-6"] {
        let Ok(out) = Command::new(&ip)
            .args(["-j", family, "route", "show", "table", "5200"])
            .stdin(Stdio::null())
            .output()
        else {
            continue;
        };
        if out.status.success() && has_qd_table_route(&out.stdout) {
            return true;
        }
    }
    false
}

fn peers(json: &[u8]) -> Vec<IpAddr> {
    let rules = serde_json::from_slice::<Vec<serde_json::Value>>(json).unwrap_or_default();
    rules
        .iter()
        .filter_map(|r| {
            // У iproute2 для одиночного адреса dstlen отсутствует. Никогда
            // не разрешаем подсеть, другой приоритет, частные/локальные IP или текст.
            if r["priority"] != 5203
                || r["table"] != "main"
                || r["src"] != "all"
                || r.get("dstlen").is_some()
            {
                return None;
            }
            let addr: IpAddr = r["dst"].as_str()?.parse().ok()?;
            (!is_disallowed_peer_ip(addr)).then_some(addr)
        })
        .collect()
}

pub(super) fn sync(connected: bool) {
    // Пустой набор при потере туннеля. При SIGKILL помощника элементы
    // истекут сами. Смена таблицы на Blocked/Mihomo удаляет оба набора атомарно.
    let mut script = format!("flush set inet {TABLE} qd4\nflush set inet {TABLE} qd6\n");
    if connected && qd_tunnel_confirmed() {
        let Some(ip) = tool("ip") else { return };
        for family in ["-4", "-6"] {
            let Ok(out) = Command::new(&ip)
                .args(["-j", family, "rule", "show", "pref", "5203"])
                .stdin(Stdio::null())
                .output()
            else {
                return;
            };
            if !out.status.success() {
                continue;
            }
            for addr in peers(&out.stdout) {
                let set = if addr.is_ipv4() { "qd4" } else { "qd6" };
                script.push_str(&format!("add element inet {TABLE} {set} {{ {addr} }}\n"));
            }
        }
    }
    // Без Kill Switch наборов нет. Команды не создают таблицу или правила.
    let _ = nft(&script);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_qd_public_host_routes_are_eligible() {
        let entries = peers(
            br#"[
            {"priority":5203,"src":"all","dst":"203.0.113.8","table":"main"},
            {"priority":5203,"src":"all","dst":"2001:db8::8","table":"main"},
            {"priority":5203,"src":"all","dst":"100.64.0.1","table":"main"},
            {"priority":5203,"src":"all","dst":"192.168.1.10","table":"main"},
            {"priority":5203,"src":"all","dst":"10.0.0.5","table":"main"},
            {"priority":5203,"src":"all","dst":"fe80::1","table":"main"},
            {"priority":5203,"src":"all","dst":"fc00::1","table":"main"},
            {"priority":5203,"src":"all","dst":"100.64.0.0","dstlen":10,"table":"main"},
            {"priority":5203,"src":"all","dst":"255.255.255.255","table":"main"},
            {"priority":5203,"src":"all","dst":"::1","table":"main"},
            {"priority":5203,"src":"all","dst":"::/0","table":"main"},
            {"priority":5204,"src":"all","dst":"203.0.113.9","table":"main"},
            {"priority":5203,"src":"all","dst":"203.0.113.9","table":"5200"}
        ]"#,
        );
        assert_eq!(
            entries,
            [
                "203.0.113.8".parse::<IpAddr>().unwrap(),
                "2001:db8::8".parse::<IpAddr>().unwrap(),
                "100.64.0.1".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn table_5200_confirmation_requires_qd0_route() {
        assert!(has_qd_table_route(
            br#"[{"dst":"default","dev":"qd0","scope":"link"}]"#
        ));
        assert!(!has_qd_table_route(
            br#"[{"dst":"default","dev":"wlan0","gateway":"192.168.1.1"}]"#
        ));
        assert!(!has_qd_table_route(b"[]"));
        assert!(!has_qd_table_route(b"not-json"));
    }
}
