use super::{
    compute_node_fingerprint, hex_val, percent_decode_lossy, try_decode_base64_utf8, ParsedNode,
    ProtocolConfig, UniqueJsonValue, STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
};
use base64::Engine as _;
use serde::Deserialize;
use serde_json::Value;
use std::{collections::BTreeMap, net::IpAddr};
use url::Host;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Settings {
    secret_key: String,
    address: Option<Vec<String>>,
    peers: Vec<Peer>,
    mtu: Option<u16>,
    reserved: Option<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Peer {
    endpoint: String,
    public_key: String,
    pre_shared_key: Option<String>,
    #[serde(rename = "allowedIPs")]
    allowed_ips: Option<Vec<String>>,
    keep_alive: Option<u16>,
}

pub(super) fn parse_xray_link(link: &str) -> Result<ParsedNode, String> {
    let (encoded, label) = link.split_once('#').unwrap_or((link, ""));
    let decoded = try_decode_base64_utf8(encoded)
        .ok_or_else(|| "в ссылке wg ожидается outbound Xray в Base64".to_string())?;
    let UniqueJsonValue(doc) =
        serde_json::from_str(&decoded).map_err(|_| "некорректный JSON в ссылке wg".to_string())?;
    let mut node = parse_xray_outbound(&doc)?;
    let label = percent_decode_lossy(label);
    if !label.trim().is_empty() {
        node.display_name = label;
    }
    Ok(node)
}

pub(super) fn parse_xray_outbound(item: &Value) -> Result<ParsedNode, String> {
    if item.get("protocol").and_then(Value::as_str) != Some("wireguard")
        || item.get("type").is_some()
    {
        return Err("в wg требуется outbound Xray с protocol wireguard".to_string());
    }
    let settings = item
        .get("settings")
        .ok_or("в WireGuard Xray отсутствует settings")?;
    let settings = Settings::deserialize(settings)
        .map_err(|_| "некорректные поля settings WireGuard Xray".to_string())?;
    let [peer] = settings.peers.as_slice() else {
        return Err("для импорта WireGuard Xray требуется один peer".to_string());
    };

    let (server, port) = parse_endpoint(&peer.endpoint).ok_or("некорректный endpoint WireGuard")?;
    let secret = |value| {
        normalize_key(value)
            .ok_or_else(|| "некорректная длина или формат ключа WireGuard".to_string())
    };
    let mut secrets = BTreeMap::from([
        (
            "private_key".to_string(),
            secret(settings.secret_key.as_str())?,
        ),
        ("public_key".to_string(), secret(peer.public_key.as_str())?),
    ]);
    if let Some(key) = peer.pre_shared_key.as_deref().filter(|key| !key.is_empty()) {
        secrets.insert("pre_shared_key".to_string(), secret(key)?);
    }

    let mut extra = BTreeMap::new();
    let defaults = ["10.0.0.1".to_string(), "fd59:7153:2388:b5fd::1".to_string()];
    let addresses = settings.address.as_deref().unwrap_or(&defaults);
    if addresses.is_empty() {
        return Err("пустой список адресов WireGuard".to_string());
    }
    for address in addresses {
        let (ip, bits) =
            parse_network(address, true).ok_or("некорректный адрес интерфейса WireGuard")?;
        let key = if ip.is_ipv4() { "address" } else { "ipv6" };
        if extra
            .insert(key.to_string(), format!("{ip}/{bits}"))
            .is_some()
        {
            return Err("для импорта WireGuard допускается один адрес на семейство IP".to_string());
        }
    }

    if let Some(routes) = &peer.allowed_ips {
        let allowed = routes
            .iter()
            .map(|route| parse_network(route, false).map(|(ip, bits)| format!("{ip}/{bits}")))
            .collect::<Option<std::collections::BTreeSet<_>>>()
            .filter(|routes| !routes.is_empty())
            .ok_or("некорректный список allowedIPs WireGuard")?;
        if allowed.iter().map(String::as_str).ne(["0.0.0.0/0", "::/0"]) {
            extra.insert(
                "allowed_ips".to_string(),
                allowed.into_iter().collect::<Vec<_>>().join(","),
            );
        }
    }
    match settings.reserved.as_deref() {
        None | Some([] | [0, 0, 0]) => {}
        Some([a, b, c]) => {
            extra.insert("reserved".to_string(), format!("{a},{b},{c}"));
        }
        Some(_) => return Err("в reserved WireGuard ожидаются три байта".to_string()),
    }
    if let Some(seconds) = peer.keep_alive.filter(|seconds| *seconds != 0) {
        extra.insert("keepalive".to_string(), seconds.to_string());
    }

    let display_name = item
        .get("tag")
        .and_then(Value::as_str)
        .filter(|tag| !tag.trim().is_empty())
        .map_or_else(|| format!("wireguard-{server}:{port}"), str::to_owned);
    let protocol = ProtocolConfig {
        protocol: "wireguard".to_string(),
        transport: Some("udp".to_string()),
        server,
        port,
        sni: None,
        utls_fingerprint: None,
        alpn: Vec::new(),
        flow: None,
        mux_enabled: false,
        mtu: Some(settings.mtu.filter(|&mtu| mtu != 0).unwrap_or(1420)),
        extra,
        secrets,
    };
    Ok(ParsedNode {
        display_name,
        fingerprint: compute_node_fingerprint(&protocol),
        protocol,
    })
}

fn parse_endpoint(endpoint: &str) -> Option<(String, u16)> {
    let (host, port) = endpoint.rsplit_once(':')?;
    let port = port.parse::<u16>().ok().filter(|port| *port != 0)?;
    let server = match Host::parse(host).ok()? {
        Host::Domain(host) => host.to_ascii_lowercase(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    };
    (!server.is_empty()).then_some((server, port))
}

fn parse_network(value: &str, allow_address: bool) -> Option<(IpAddr, u8)> {
    let (addr, prefix) = match value.split_once('/') {
        Some((addr, bits)) => (addr, Some(bits.parse::<u8>().ok()?)),
        None if allow_address => (value, None),
        None => return None,
    };
    let ip = addr.parse::<IpAddr>().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits = prefix.unwrap_or(max);
    (bits <= max).then_some((ip, bits))
}

fn normalize_key(key: &str) -> Option<String> {
    if key.len() == 64 {
        let bytes = key
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| Some((hex_val(pair[0])? << 4) | hex_val(pair[1])?))
            .collect::<Option<Vec<_>>>()?;
        return Some(STANDARD.encode(bytes));
    }
    let bytes = STANDARD
        .decode(key)
        .or_else(|_| STANDARD_NO_PAD.decode(key))
        .or_else(|_| URL_SAFE.decode(key))
        .or_else(|_| URL_SAFE_NO_PAD.decode(key))
        .ok()?;
    (bytes.len() == 32).then(|| STANDARD.encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::{parse_untrusted_payload, DetectedFormat, ParseError};
    use serde_json::json;

    fn outbound() -> Value {
        json!({
            "protocol": "wireguard",
            "tag": "fixture",
            "settings": {
                "secretKey": URL_SAFE_NO_PAD.encode([251; 32]),
                "address": ["10.0.0.5", "fd00::5/64"],
                "peers": [{
                    "endpoint": "[2001:db8::1]:2408",
                    "publicKey": STANDARD.encode([1; 32]),
                    "preSharedKey": "02".repeat(32),
                    "keepAlive": 15,
                    "allowedIPs": ["192.0.2.0/24", "2001:db8::/32"]
                }],
                "mtu": 1280,
                "reserved": [1, 2, 3],
                "remoteDNS": ["192.0.2.53"]
            }
        })
    }

    #[test]
    fn wireguard_xray_json_and_link_have_the_same_identity() {
        let outbound = outbound();
        let doc = json!({"outbounds":[outbound], "routing": {}, "dns": {}});
        let parsed = parse_untrusted_payload(&doc.to_string()).unwrap();
        assert_eq!(parsed.format, DetectedFormat::XrayJson);
        assert_eq!(parsed.ignored_untrusted_sections, ["dns", "routing"]);
        let raw = outbound.to_string();
        let node = &parsed.nodes[0];
        let link = format!("wg://{}#Renamed%20node", URL_SAFE_NO_PAD.encode(&raw));
        let from_link = parse_untrusted_payload(&link).unwrap().nodes.remove(0);
        assert_eq!(node.fingerprint, from_link.fingerprint);
        assert_eq!(from_link.display_name, "Renamed node");
        assert_eq!(node.protocol.server, "2001:db8::1");
        assert_eq!(node.protocol.port, 2408);
        assert_eq!(node.protocol.mtu, Some(1280));
        assert_eq!(
            node.protocol.secrets["private_key"],
            STANDARD.encode([251; 32])
        );
        assert_eq!(
            node.protocol.secrets["pre_shared_key"],
            STANDARD.encode([2; 32])
        );
        assert_eq!(node.protocol.extra["address"], "10.0.0.5/32");
        assert_eq!(node.protocol.extra["ipv6"], "fd00::5/64");
        assert_eq!(
            node.protocol.extra["allowed_ips"],
            "192.0.2.0/24,2001:db8::/32"
        );
        assert_eq!(node.protocol.extra["reserved"], "1,2,3");
        assert_eq!(node.protocol.extra["keepalive"], "15");
        assert!(!node
            .protocol
            .extra
            .values()
            .any(|value| value.contains("192.0.2.53")));
        assert_eq!(
            parse_untrusted_payload(&raw).unwrap().nodes[0].fingerprint,
            node.fingerprint
        );
    }

    #[test]
    fn wireguard_xray_rejects_bad_keys_addresses_and_multiple_peers() {
        for (field, invalid) in [
            ("secretKey", json!("bad-synthetic-key")),
            ("address", json!(["fd00::/129"])),
            ("reserved", json!([1, 2, 256])),
            (
                "peers",
                json!([
                    outbound()["settings"]["peers"][0],
                    outbound()["settings"]["peers"][0]
                ]),
            ),
        ] {
            let mut item = outbound();
            item["settings"][field] = invalid;
            assert_eq!(
                parse_untrusted_payload(&item.to_string()),
                Err(ParseError::NoSupportedNodes)
            );
        }
    }
}
