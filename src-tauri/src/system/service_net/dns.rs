//! Служебный DNS (T-216): RFC 8484 DoH к Quad9 по закреплённым IP с проверкой TLS
//! для `dns.quad9.net`, поддержкой A, AAAA, CNAME, TTL и ограниченными кэшами,
//! раздельными по режимам (`direct` / `vpn`).

use std::collections::HashMap;
#[cfg(any(target_os = "linux", test))]
use std::collections::HashSet;
use std::net::IpAddr;
#[cfg(target_os = "linux")]
use std::net::SocketAddr;
#[cfg(any(target_os = "linux", test))]
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "linux")]
use std::sync::Arc;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde::{Deserialize, Serialize};

#[cfg(any(target_os = "linux", test))]
use crate::error::{AppError, Result};

/// Хост Quad9 DoH (проверяется TLS-сертификатом и SNI).
#[cfg(target_os = "linux")]
pub const QUAD9_HOST: &str = "dns.quad9.net";
#[cfg(target_os = "linux")]
pub const QUAD9_DOH_URL: &str = "https://dns.quad9.net/dns-query";

/// Закреплённые IP-адреса Quad9 для начального соединения без системного DNS.
#[cfg(target_os = "linux")]
pub const QUAD9_IPS: &[IpAddr] = &[
    IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
    IpAddr::V4(Ipv4Addr::new(149, 112, 112, 112)),
    IpAddr::V6(Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x00fe)),
    IpAddr::V6(Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0009)),
];

#[cfg(any(target_os = "linux", test))]
const DNS_TYPE_A: u16 = 1;
#[cfg(any(target_os = "linux", test))]
const DNS_TYPE_CNAME: u16 = 5;
#[cfg(any(target_os = "linux", test))]
const DNS_TYPE_AAAA: u16 = 28;
#[cfg(any(target_os = "linux", test))]
const DNS_CLASS_IN: u16 = 1;

const MIN_TTL_SECS: u32 = 30;
const MAX_TTL_SECS: u32 = 3600;
const MAX_CACHE_ENTRIES: usize = 256;
#[cfg(target_os = "linux")]
const MAX_CNAME_DEPTH: usize = 6;
#[cfg(target_os = "linux")]
const DOH_TIMEOUT: Duration = Duration::from_secs(6);
#[cfg(target_os = "linux")]
const MAX_DNS_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsAnswer {
    pub ips: Vec<IpAddr>,
    pub ttl_secs: u32,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
    inserted_at: Instant,
}

/// Ограниченный по размеру кэш DNS с учётом TTL.
#[derive(Default)]
pub struct DnsCache {
    entries: Mutex<HashMap<String, CacheEntry>>,
}

impl DnsCache {
    pub fn get(&self, host: &str) -> Option<DnsAnswer> {
        let key = normalize_host(host);
        let now = Instant::now();
        let mut map = self.entries.lock().unwrap();
        let entry = map.get(&key)?;
        if entry.expires_at <= now {
            map.remove(&key);
            return None;
        }
        let ttl_secs = entry
            .expires_at
            .saturating_duration_since(now)
            .as_secs()
            .max(1) as u32;
        Some(DnsAnswer {
            ips: entry.ips.clone(),
            ttl_secs,
        })
    }

    pub fn put(&self, host: &str, ips: Vec<IpAddr>, ttl_secs: u32) {
        if ips.is_empty() {
            return;
        }
        let key = normalize_host(host);
        let now = Instant::now();
        let ttl = ttl_secs.clamp(MIN_TTL_SECS, MAX_TTL_SECS);
        let mut map = self.entries.lock().unwrap();
        map.retain(|_, entry| entry.expires_at > now);
        if map.len() >= MAX_CACHE_ENTRIES && !map.contains_key(&key) {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, entry)| entry.inserted_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
        map.insert(
            key,
            CacheEntry {
                ips,
                expires_at: now + Duration::from_secs(u64::from(ttl)),
                inserted_at: now,
            },
        );
    }

    pub fn clear(&self) {
        self.entries.lock().unwrap().clear();
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }
}

pub fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

/// DoH-резолвер для прямого служебного доступа (закреплённые IP Quad9 + проверка TLS).
#[cfg(target_os = "linux")]
pub struct Quad9Doh {
    client: reqwest::Client,
    url: String,
    cache: Arc<DnsCache>,
}

#[cfg(target_os = "linux")]
impl Quad9Doh {
    pub fn new(cache: Arc<DnsCache>) -> Result<Self> {
        let addrs: Vec<SocketAddr> = QUAD9_IPS
            .iter()
            .map(|&ip| SocketAddr::new(ip, 443))
            .collect();
        let client = reqwest::Client::builder()
            .user_agent(crate::http::USER_AGENT)
            .no_proxy()
            .timeout(DOH_TIMEOUT)
            .connect_timeout(Duration::from_secs(4))
            .resolve_to_addrs(QUAD9_HOST, &addrs)
            .build()
            .map_err(|e| AppError::network(format!("Не удалось создать DoH-клиент: {e}")))?;
        Ok(Self {
            client,
            url: QUAD9_DOH_URL.to_string(),
            cache,
        })
    }

    pub async fn resolve(&self, host: &str, allow_ipv6: bool) -> Result<DnsAnswer> {
        let clean = normalize_host(host);
        if let Ok(ip) = clean.parse::<IpAddr>() {
            return Ok(DnsAnswer {
                ips: vec![ip],
                ttl_secs: MAX_TTL_SECS,
            });
        }
        if let Some(cached) = self.cache.get(&clean) {
            let filtered: Vec<IpAddr> = cached
                .ips
                .into_iter()
                .filter(|ip| allow_ipv6 || ip.is_ipv4())
                .collect();
            if !filtered.is_empty() {
                return Ok(DnsAnswer {
                    ips: filtered,
                    ttl_secs: cached.ttl_secs,
                });
            }
        }

        let mut ips = Vec::new();
        let mut min_ttl = MAX_TTL_SECS;
        let mut last_err: Option<AppError> = None;

        match self.resolve_qtype(&clean, DNS_TYPE_A).await {
            Ok((found, ttl)) => {
                if !found.is_empty() {
                    min_ttl = min_ttl.min(ttl);
                    ips.extend(found);
                }
            }
            Err(why) => last_err = Some(why),
        }

        if allow_ipv6 {
            match self.resolve_qtype(&clean, DNS_TYPE_AAAA).await {
                Ok((found, ttl)) => {
                    if !found.is_empty() {
                        min_ttl = min_ttl.min(ttl);
                        ips.extend(found);
                    }
                }
                Err(why) if last_err.is_none() => last_err = Some(why),
                Err(_) => {}
            }
        }

        dedup_ips(&mut ips);
        if ips.is_empty() {
            return Err(last_err.unwrap_or_else(|| {
                AppError::network("Служебный DNS не получил ни одного адреса")
            }));
        }

        let ttl_secs = min_ttl.clamp(MIN_TTL_SECS, MAX_TTL_SECS);
        self.cache.put(&clean, ips.clone(), ttl_secs);
        Ok(DnsAnswer { ips, ttl_secs })
    }

    async fn resolve_qtype(&self, host: &str, qtype: u16) -> Result<(Vec<IpAddr>, u32)> {
        let mut target = host.to_string();
        let mut visited = HashSet::new();
        for _ in 0..MAX_CNAME_DEPTH {
            if !visited.insert(target.clone()) {
                return Err(AppError::network("Обнаружен цикл CNAME в ответе DNS"));
            }
            let query = encode_dns_query(&target, qtype)?;
            let wire = self.exchange(&query).await?;
            let parsed = parse_dns_response(&wire, &target, qtype)?;
            if !parsed.ips.is_empty() {
                return Ok((parsed.ips, parsed.min_ttl.unwrap_or(MIN_TTL_SECS)));
            }
            if let Some(next_cname) = parsed.cname_target {
                target = next_cname;
                continue;
            }
            return Ok((Vec::new(), MIN_TTL_SECS));
        }
        Err(AppError::network("Слишком длинная цепочка CNAME"))
    }

    async fn exchange(&self, query: &[u8]) -> Result<Vec<u8>> {
        let response = self
            .client
            .post(&self.url)
            .header("accept", "application/dns-message")
            .header("content-type", "application/dns-message")
            .body(query.to_vec())
            .send()
            .await
            .map_err(|e| AppError::network(format!("DoH-запрос не удался: {}", e.without_url())))?;
        if !response.status().is_success() {
            return Err(AppError::network(format!(
                "DoH-резолвер ответил {}",
                response.status()
            )));
        }
        let body = response
            .bytes()
            .await
            .map_err(|e| AppError::network(format!("Ошибка чтения ответа DoH: {e}")))?;
        if body.len() > MAX_DNS_RESPONSE_BYTES {
            return Err(AppError::network("Слишком большой ответ DoH"));
        }
        Ok(body.to_vec())
    }
}

/// Адаптер `reqwest::dns::Resolve`, направляющий всё разрешение имён HTTP-клиента
/// воркера через закреплённый Quad9 DoH (без обращения к системному DNS).
#[cfg(target_os = "linux")]
pub struct PinnedDohResolver {
    doh: Arc<Quad9Doh>,
}

#[cfg(target_os = "linux")]
impl PinnedDohResolver {
    pub fn new(doh: Arc<Quad9Doh>) -> Self {
        Self { doh }
    }
}

#[cfg(target_os = "linux")]
impl Resolve for PinnedDohResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let doh = Arc::clone(&self.doh);
        let host = name.as_str().to_string();
        Box::pin(async move {
            let answer = doh
                .resolve(&host, true)
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
            let addrs: Vec<SocketAddr> = answer
                .ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, 0))
                .collect();
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

#[cfg(any(target_os = "linux", test))]
fn dedup_ips(ips: &mut Vec<IpAddr>) {
    let mut seen = HashSet::new();
    ips.retain(|ip| seen.insert(*ip));
}

/// Сборка минимального wire-формата DNS-запроса (RFC 1035 / RFC 8484).
#[cfg(any(target_os = "linux", test))]
pub fn encode_dns_query(host: &str, qtype: u16) -> Result<Vec<u8>> {
    let ascii = idna::domain_to_ascii(host.trim().trim_end_matches('.'))
        .map_err(|_| AppError::invalid("Некорректное доменное имя для DNS"))?;
    if ascii.is_empty() || ascii.len() > 253 {
        return Err(AppError::invalid("Некорректная длина доменного имени"));
    }
    let mut buf = Vec::with_capacity(12 + ascii.len() + 6);
    // ID = 0 (рекомендация RFC 8484 §4.1 для кэшируемости), RD = 1, QDCOUNT = 1.
    buf.extend_from_slice(&[
        0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    for label in ascii.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(AppError::invalid("Некорректная метка домена"));
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Ok(buf)
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, PartialEq, Eq)]
pub struct ParsedDns {
    pub ips: Vec<IpAddr>,
    pub cname_target: Option<String>,
    pub min_ttl: Option<u32>,
}

/// Разбор wire-ответа DNS (RFC 1035): извлекает A, AAAA, цепочки CNAME и минимальный TTL.
#[cfg(any(target_os = "linux", test))]
pub fn parse_dns_response(msg: &[u8], queried_host: &str, want_type: u16) -> Result<ParsedDns> {
    if msg.len() < 12 {
        return Err(AppError::network("Ответ DNS обрезан"));
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let rcode = flags & 0x000F;
    if rcode != 0 && rcode != 3 {
        return Err(AppError::network(format!("DNS вернул код ошибки {rcode}")));
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, next) = read_name(msg, pos, 0)?;
        pos = next + 4;
        if pos > msg.len() {
            return Err(AppError::network("Повреждённая секция вопроса DNS"));
        }
    }

    let mut cnames: HashMap<String, (String, u32)> = HashMap::new();
    let mut records: HashMap<String, Vec<(IpAddr, u32)>> = HashMap::new();

    for _ in 0..ancount {
        let (owner, next) = read_name(msg, pos, 0)?;
        if next + 10 > msg.len() {
            return Err(AppError::network("Повреждённая запись ответа DNS"));
        }
        let rtype = u16::from_be_bytes([msg[next], msg[next + 1]]);
        let rclass = u16::from_be_bytes([msg[next + 2], msg[next + 3]]);
        let ttl = u32::from_be_bytes([msg[next + 4], msg[next + 5], msg[next + 6], msg[next + 7]]);
        let rdlen = u16::from_be_bytes([msg[next + 8], msg[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > msg.len() {
            return Err(AppError::network("Выход за границы rdata в ответе DNS"));
        }
        if rclass == DNS_CLASS_IN {
            let owner_norm = normalize_host(&owner);
            match rtype {
                DNS_TYPE_A if rdlen == 4 => {
                    let ip = IpAddr::V4(Ipv4Addr::new(
                        msg[rdata_start],
                        msg[rdata_start + 1],
                        msg[rdata_start + 2],
                        msg[rdata_start + 3],
                    ));
                    records.entry(owner_norm).or_default().push((ip, ttl));
                }
                DNS_TYPE_AAAA if rdlen == 16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&msg[rdata_start..rdata_end]);
                    let ip = IpAddr::V6(Ipv6Addr::from(octets));
                    records.entry(owner_norm).or_default().push((ip, ttl));
                }
                DNS_TYPE_CNAME => {
                    if let Ok((target, _)) = read_name(msg, rdata_start, 0) {
                        cnames.insert(owner_norm, (normalize_host(&target), ttl));
                    }
                }
                _ => {}
            }
        }
        pos = rdata_end;
    }

    // Следуем по цепочке CNAME внутри ответа.
    let mut current = normalize_host(queried_host);
    let mut visited = HashSet::new();
    let mut min_ttl: Option<u32> = None;
    let mut cname_target = None;

    while visited.insert(current.clone()) {
        if let Some(found) = records.get(&current) {
            let mut ips = Vec::new();
            for &(ip, ttl) in found {
                let matches = (want_type == DNS_TYPE_A && ip.is_ipv4())
                    || (want_type == DNS_TYPE_AAAA && ip.is_ipv6());
                if matches {
                    ips.push(ip);
                    min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
                }
            }
            if !ips.is_empty() {
                dedup_ips(&mut ips);
                return Ok(ParsedDns {
                    ips,
                    cname_target: None,
                    min_ttl,
                });
            }
        }
        if let Some((next_target, ttl)) = cnames.get(&current) {
            min_ttl = Some(min_ttl.map_or(*ttl, |m| m.min(*ttl)));
            cname_target = Some(next_target.clone());
            current = next_target.clone();
        } else {
            break;
        }
    }

    Ok(ParsedDns {
        ips: Vec::new(),
        cname_target,
        min_ttl,
    })
}

#[cfg(any(target_os = "linux", test))]
fn read_name(msg: &[u8], mut pos: usize, depth: usize) -> Result<(String, usize)> {
    if depth > 16 {
        return Err(AppError::network("Слишком глубокое сжатие имён DNS"));
    }
    let mut labels = Vec::new();
    loop {
        if pos >= msg.len() {
            return Err(AppError::network("Обрезанное имя DNS"));
        }
        let len = msg[pos];
        if len == 0 {
            return Ok((labels.join("."), pos + 1));
        }
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= msg.len() {
                return Err(AppError::network("Обрезанный указатель сжатия DNS"));
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (msg[pos + 1] as usize);
            let (rest, _) = read_name(msg, ptr, depth + 1)?;
            if !rest.is_empty() {
                labels.push(rest);
            }
            return Ok((labels.join("."), pos + 2));
        }
        let label_len = len as usize;
        pos += 1;
        if pos + label_len > msg.len() {
            return Err(AppError::network("Выход метки DNS за границы пакета"));
        }
        let label = std::str::from_utf8(&msg[pos..pos + label_len])
            .map_err(|_| AppError::network("Некорректная кодировка метки DNS"))?;
        labels.push(label.to_string());
        pos += label_len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_response(host: &str, qtype: u16, answers: &[(Vec<u8>, u16, u32, Vec<u8>)]) -> Vec<u8> {
        let mut pkt = encode_dns_query(host, qtype).unwrap();
        pkt[2] = 0x81;
        pkt[3] = 0x80; // QR=1, RD=1, RA=1, NOERROR
        let ancount = answers.len() as u16;
        pkt[6..8].copy_from_slice(&ancount.to_be_bytes());
        for (name, rtype, ttl, rdata) in answers {
            pkt.extend_from_slice(name);
            pkt.extend_from_slice(&rtype.to_be_bytes());
            pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
            pkt.extend_from_slice(&ttl.to_be_bytes());
            pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            pkt.extend_from_slice(rdata);
        }
        pkt
    }

    fn wire_name(host: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in host.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    #[test]
    fn parses_a_aaaa_cname_and_min_ttl_with_compression_pointers() {
        // CNAME: alias.example -> target.example (TTL 120) + A: target.example -> 203.0.113.7 (TTL 45)
        let cname_rdata = wire_name("target.example");
        let a_pkt = build_response(
            "alias.example",
            DNS_TYPE_A,
            &[
                (vec![0xC0, 12], DNS_TYPE_CNAME, 120, cname_rdata.clone()),
                (
                    wire_name("target.example"),
                    DNS_TYPE_A,
                    45,
                    vec![203, 0, 113, 7],
                ),
            ],
        );
        let parsed = parse_dns_response(&a_pkt, "alias.example", DNS_TYPE_A).unwrap();
        assert_eq!(parsed.ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]);
        assert_eq!(parsed.min_ttl, Some(45));
        assert_eq!(parsed.cname_target, None);

        // AAAA response
        let v6 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0042);
        let aaaa_pkt = build_response(
            "v6.example",
            DNS_TYPE_AAAA,
            &[(vec![0xC0, 12], DNS_TYPE_AAAA, 300, v6.octets().to_vec())],
        );
        let parsed6 = parse_dns_response(&aaaa_pkt, "v6.example", DNS_TYPE_AAAA).unwrap();
        assert_eq!(parsed6.ips, vec![IpAddr::V6(v6)]);
        assert_eq!(parsed6.min_ttl, Some(300));

        // CNAME-only response returns next target to follow
        let cname_only = build_response(
            "alias.example",
            DNS_TYPE_A,
            &[(vec![0xC0, 12], DNS_TYPE_CNAME, 60, cname_rdata)],
        );
        let parsed_c = parse_dns_response(&cname_only, "alias.example", DNS_TYPE_A).unwrap();
        assert!(parsed_c.ips.is_empty());
        assert_eq!(parsed_c.cname_target.as_deref(), Some("target.example"));
    }

    #[test]
    fn cache_is_bounded_and_isolated_per_instance() {
        let direct = DnsCache::default();
        let vpn = DnsCache::default();
        let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));

        direct.put("node.example", vec![ip1], 60);
        vpn.put("node.example", vec![ip2], 60);

        assert_eq!(direct.get("node.example").unwrap().ips, vec![ip1]);
        assert_eq!(vpn.get("node.example").unwrap().ips, vec![ip2]);

        for idx in 0..(MAX_CACHE_ENTRIES + 20) {
            direct.put(&format!("h{idx}.example"), vec![ip1], 60);
        }
        assert!(direct.len() <= MAX_CACHE_ENTRIES);
    }
}
