//! Постоянный Kill Switch на Linux: таблица nftables `inet umiray` / `umiray_dev`,
//! живая верификация правил ОС и ранняя загрузка базовой блокировки через systemd (D-207).

use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

use super::{checked_device, checked_mark, nft, qd_peers, tool, TABLE};

/// Чистые локальные сети (без `198.18.0.0/15`, который открывается только в `Mihomo`).
pub(super) const LOCAL4: &str =
    "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4";
pub(super) const TUN4: &str = "198.18.0.0/15";
pub(super) const LOCAL6: &str = "fe80::/10, fc00::/7, ff00::/8";

const BOOT_NFT_PATH: &str = "/var/lib/umiray/killswitch-boot.nft";
const BOOT_UNIT_NAME: &str = "umiray-killswitch.service";
const BOOT_UNIT_DIR: &str = "/etc/systemd/system";
const BOOT_WANTS_DIR: &str = "/etc/systemd/system/multi-user.target.wants";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LinuxPolicyKind {
    Blocked,
    Connecting,
    Mihomo,
    Qd,
    Transition,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LinuxSpec {
    pub(super) kind: LinuxPolicyKind,
    pub(super) device: Option<String>,
    pub(super) mark: Option<u32>,
    pub(super) allow_lan: bool,
    pub(super) allow_qd_nodes: bool,
    pub(super) service_cgroup: Option<String>,
}

impl LinuxSpec {
    #[cfg(test)]
    pub(super) fn parse(
        kind_raw: &str,
        device_raw: &str,
        mark_raw: &str,
        lan_raw: &str,
        qd_nodes_raw: &str,
    ) -> std::result::Result<Self, String> {
        Self::parse_with_service(kind_raw, device_raw, mark_raw, lan_raw, qd_nodes_raw, "-")
    }

    pub(super) fn parse_with_service(
        kind_raw: &str,
        device_raw: &str,
        mark_raw: &str,
        lan_raw: &str,
        qd_nodes_raw: &str,
        service_cgroup_raw: &str,
    ) -> std::result::Result<Self, String> {
        let kind = match kind_raw {
            "blocked" => LinuxPolicyKind::Blocked,
            "connecting" => LinuxPolicyKind::Connecting,
            "mihomo" => LinuxPolicyKind::Mihomo,
            "qd" => LinuxPolicyKind::Qd,
            "transition" => LinuxPolicyKind::Transition,
            _ => return Err(format!("неизвестный тип политики kill switch: {kind_raw}")),
        };
        let allow_lan = parse_bool01(lan_raw, "allow_lan")?;
        let allow_qd_nodes = parse_bool01(qd_nodes_raw, "allow_qd_nodes")?;
        let (device, mark) = match kind {
            LinuxPolicyKind::Blocked => {
                if device_raw != "-" || mark_raw != "0" {
                    return Err("политика blocked не допускает адаптер или метку".into());
                }
                (None, None)
            }
            LinuxPolicyKind::Connecting | LinuxPolicyKind::Transition => {
                if device_raw != "-" {
                    return Err(format!("политика {kind_raw} не допускает адаптер"));
                }
                let mark = checked_mark(mark_raw)?;
                (None, Some(mark))
            }
            LinuxPolicyKind::Mihomo => {
                let device = checked_device(device_raw)?.to_string();
                let mark = checked_mark(mark_raw)?;
                if Some(mark) != crate::system::killswitch::CORE_MARK {
                    return Err(format!("для mihomo ожидалась метка CORE_MARK, а не {mark}"));
                }
                (Some(device), Some(mark))
            }
            LinuxPolicyKind::Qd => {
                if device_raw != "qd0" {
                    return Err(format!("для qd ожидался адаптер qd0, а не {device_raw}"));
                }
                let mark = checked_mark(mark_raw)?;
                if Some(mark) != crate::system::killswitch::QD_MARK {
                    return Err(format!("для qd ожидалась метка QD_MARK, а не {mark}"));
                }
                (Some("qd0".to_string()), Some(mark))
            }
        };
        let service_cgroup = if service_cgroup_raw == "-" || service_cgroup_raw.is_empty() {
            None
        } else {
            if !matches!(kind, LinuxPolicyKind::Blocked | LinuxPolicyKind::Connecting) {
                return Err(format!(
                    "исключение служебной cgroup недопустимо в политике {kind_raw}"
                ));
            }
            validate_cgroup_path_syntax(service_cgroup_raw)?;
            Some(service_cgroup_raw.to_string())
        };
        Ok(Self {
            kind,
            device,
            mark,
            allow_lan,
            allow_qd_nodes,
            service_cgroup,
        })
    }
}

fn validate_cgroup_path_syntax(rel: &str) -> std::result::Result<(), String> {
    if rel.is_empty() || rel.starts_with('/') || rel.ends_with('/') {
        return Err(format!("некорректный путь cgroup v2: {rel}"));
    }
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.is_empty() || parts.len() > 8 {
        return Err(format!("некорректная глубина cgroup v2: {rel}"));
    }
    for part in parts {
        if part.is_empty()
            || part == "."
            || part == ".."
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
        {
            return Err(format!("некорректный сегмент cgroup v2: {rel}"));
        }
    }
    Ok(())
}

fn parse_bool01(raw: &str, name: &str) -> std::result::Result<bool, String> {
    match raw {
        "1" => Ok(true),
        "0" => Ok(false),
        _ => Err(format!("некорректный флаг {name}: {raw}")),
    }
}

/// Текст nftables для заданной политики.
///
/// Нет правила `ct state established` — ранее открытые прямые соединения обрываются
/// мгновенно при переходе в `Blocked` / `Connecting` / `Transition`.
pub(super) fn ruleset(spec: &LinuxSpec) -> String {
    let qd_nodes = spec.kind == LinuxPolicyKind::Qd && spec.allow_qd_nodes;
    let (sets, peers) = if qd_nodes {
        (qd_peers::SETS, qd_peers::ALLOW)
    } else {
        ("", "")
    };
    let tun_rule = spec
        .device
        .as_deref()
        .map(|dev| format!("    oifname \"{dev}\" accept\n"))
        .unwrap_or_default();
    let mark_rule = spec
        .mark
        .map(|mark| format!("    meta mark {mark} accept\n"))
        .unwrap_or_default();
    let tun_net_rule = if spec.kind == LinuxPolicyKind::Mihomo {
        format!("    ip daddr {TUN4} accept\n")
    } else {
        String::new()
    };
    let lan_rules = if spec.allow_lan {
        format!("    ip daddr {{ {LOCAL4} }} accept\n    ip6 daddr {{ {LOCAL6} }} accept\n")
    } else {
        String::new()
    };
    let service_rule = spec
        .service_cgroup
        .as_deref()
        .map(|cg| {
            let level = cg.split('/').count();
            format!("    socket cgroupv2 level {level} \"{cg}\" accept\n")
        })
        .unwrap_or_default();
    format!(
        "table inet {TABLE} {{
{sets}  chain output {{
    type filter hook output priority 0; policy drop;
    oif \"lo\" accept
{tun_rule}{mark_rule}{tun_net_rule}    udp sport 68 udp dport 67 accept
    ip6 daddr ff02::1:2 udp sport 546 udp dport 547 accept
    icmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} accept
    tcp dport 53 drop
    udp dport {{ 53, 853 }} drop
{peers}    tcp dport 853 drop
{service_rule}{lan_rules}  }}
}}
"
    )
}

pub(super) fn apply_args(
    kind: &str,
    device: &str,
    mark: &str,
    lan: &str,
    qd_nodes: &str,
    service_cgroup: &str,
) -> std::result::Result<(), String> {
    let spec = LinuxSpec::parse_with_service(kind, device, mark, lan, qd_nodes, service_cgroup)?;
    if let Some(cg) = spec.service_cgroup.as_deref() {
        crate::system::service_net::worker::verify_root_owned_cgroup(cg)?;
    }
    nft(&format!(
        "table inet {TABLE}\ndelete table inet {TABLE}\n{}",
        ruleset(&spec)
    ))?;
    if spec.kind == LinuxPolicyKind::Qd && spec.allow_qd_nodes {
        qd_peers::sync(true);
    }
    if !cfg!(debug_assertions) && Path::new("/run/systemd/system").is_dir() {
        if let Some(nft_bin) = tool("nft") {
            if let Err(why) = install_boot_persistence(
                Path::new(BOOT_NFT_PATH),
                Path::new(BOOT_UNIT_DIR),
                Path::new(BOOT_WANTS_DIR),
                &nft_bin,
                spec.allow_lan,
            ) {
                eprintln!("предупреждение: ранняя загрузка kill switch не обновлена: {why}");
            } else if let Some(systemctl) = tool("systemctl") {
                let _ = Command::new(systemctl)
                    .arg("daemon-reload")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }
    Ok(())
}

pub(super) fn verify_args(
    kind: &str,
    device: &str,
    mark: &str,
    lan: &str,
    qd_nodes: &str,
    service_cgroup: &str,
) -> std::result::Result<(), String> {
    let spec = LinuxSpec::parse_with_service(kind, device, mark, lan, qd_nodes, service_cgroup)?;
    let nft_bin = tool("nft").ok_or("nft не найден — поставьте пакет nftables")?;
    let out = Command::new(nft_bin)
        .args(["list", "table", "inet", TABLE])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("nft list table: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "таблица inet {TABLE} отсутствует: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    verify_ruleset_text(&text, &spec)?;
    let boot = boot_persistence_active(
        Path::new(BOOT_NFT_PATH),
        Path::new(BOOT_UNIT_DIR),
        Path::new(BOOT_WANTS_DIR),
    );
    println!("boot={}", u8::from(boot));
    Ok(())
}

/// Снять таблицу nftables, убрать раннюю загрузку systemd и убедиться, что таблицы нет.
pub(super) fn release() -> std::result::Result<(), String> {
    nft(&format!("table inet {TABLE}\ndelete table inet {TABLE}\n"))?;
    if !cfg!(debug_assertions) {
        remove_boot_persistence(
            Path::new(BOOT_NFT_PATH),
            Path::new(BOOT_UNIT_DIR),
            Path::new(BOOT_WANTS_DIR),
        );
        if Path::new("/run/systemd/system").is_dir() {
            if let Some(systemctl) = tool("systemctl") {
                let _ = Command::new(systemctl)
                    .arg("daemon-reload")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }
    let nft_bin = tool("nft").ok_or("nft не найден — поставьте пакет nftables")?;
    let out = Command::new(nft_bin)
        .args(["list", "table", "inet", TABLE])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("nft list table: {e}"))?;
    if out.status.success() {
        return Err(format!("таблица inet {TABLE} всё ещё присутствует"));
    }
    Ok(())
}

/// Проверка каноничного вывода `nft list table inet <TABLE>` (включая `priority filter;`
/// и шестнадцатеричные метки вида `0x00005d71`).
pub(super) fn verify_ruleset_text(text: &str, spec: &LinuxSpec) -> std::result::Result<(), String> {
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let has_output_chain = lines
        .iter()
        .any(|line| line.starts_with("type filter hook output") && line.contains("policy drop;"));
    if !has_output_chain {
        return Err("отсутствует базовая цепочка output с policy drop".into());
    }
    if !lines.contains(&"oif \"lo\" accept") {
        return Err("отсутствует правило loopback".into());
    }
    if !lines.contains(&"tcp dport 53 drop") || !lines.contains(&"udp dport { 53, 853 } drop") {
        return Err("отсутствуют правила блокировки DNS/DoT".into());
    }

    let found_devices: Vec<String> = lines
        .iter()
        .filter_map(|line| {
            let rest = line.strip_prefix("oifname \"")?;
            let (dev, tail) = rest.split_once("\" ")?;
            (tail == "accept").then(|| dev.to_string())
        })
        .collect();
    let expected_devices: Vec<String> = spec.device.iter().cloned().collect();
    if found_devices != expected_devices {
        return Err(format!(
            "несовпадение разрешённых адаптеров: найдено {found_devices:?}, ожидалось {expected_devices:?}"
        ));
    }

    let found_marks: Vec<u32> = lines
        .iter()
        .filter_map(|line| {
            let rest = line.strip_prefix("meta mark ")?;
            let (num, tail) = rest.split_once(' ')?;
            if tail != "accept" {
                return None;
            }
            if let Some(hex) = num.strip_prefix("0x").or_else(|| num.strip_prefix("0X")) {
                u32::from_str_radix(hex, 16).ok()
            } else {
                num.parse::<u32>().ok()
            }
        })
        .collect();
    let expected_marks: Vec<u32> = spec.mark.into_iter().collect();
    if found_marks != expected_marks {
        return Err(format!(
            "несовпадение разрешённых меток: найдено {found_marks:?}, ожидалось {expected_marks:?}"
        ));
    }

    let has_tun_net = lines
        .iter()
        .any(|line| *line == format!("ip daddr {TUN4} accept"));
    let need_tun_net = spec.kind == LinuxPolicyKind::Mihomo;
    if has_tun_net != need_tun_net {
        return Err(format!(
            "несовпадение правила сети туннеля {TUN4}: найдено {has_tun_net}, ожидалось {need_tun_net}"
        ));
    }

    let has_qd4 = lines.contains(&"ip daddr @qd4 tcp dport != 53 accept");
    let has_qd6 = lines.contains(&"ip6 daddr @qd6 tcp dport != 53 accept");
    let need_qd = spec.kind == LinuxPolicyKind::Qd && spec.allow_qd_nodes;
    if has_qd4 != need_qd || has_qd6 != need_qd {
        return Err(format!(
            "несовпадение исключений нод QD: найдено ({has_qd4}, {has_qd6}), ожидалось {need_qd}"
        ));
    }

    let has_lan4 = lines.iter().any(|line| {
        line.starts_with("ip daddr {")
            && line.contains("192.168.0.0/16")
            && line.ends_with("} accept")
    });
    let has_lan6 = lines.iter().any(|line| {
        line.starts_with("ip6 daddr {") && line.contains("fe80::/10") && line.ends_with("} accept")
    });
    if has_lan4 != spec.allow_lan || has_lan6 != spec.allow_lan {
        return Err(format!(
            "несовпадение правил LAN: найдено ({has_lan4}, {has_lan6}), ожидалось {}",
            spec.allow_lan
        ));
    }

    let found_cgroups: Vec<(usize, String)> = lines
        .iter()
        .filter_map(|line| {
            let rest = line.strip_prefix("socket cgroupv2 level ")?;
            let (lvl_str, tail) = rest.split_once(" \"")?;
            let level = lvl_str.parse::<usize>().ok()?;
            let (path, end) = tail.split_once("\" ")?;
            (end == "accept").then(|| (level, path.to_string()))
        })
        .collect();
    let expected_cgroups: Vec<(usize, String)> = spec
        .service_cgroup
        .iter()
        .map(|cg| (cg.split('/').count(), cg.clone()))
        .collect();
    if found_cgroups != expected_cgroups {
        return Err(format!(
            "несовпадение правил служебной cgroup v2: найдено {found_cgroups:?}, ожидалось {expected_cgroups:?}"
        ));
    }

    Ok(())
}

pub(super) fn boot_unit_contents(nft_bin: &Path, boot_nft_path: &Path) -> String {
    format!(
        "[Unit]
Description=umiray persistent Kill Switch
DefaultDependencies=no
After=local-fs.target
Wants=network-pre.target
Before=network-pre.target
ConditionPathExists={}

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=\"{}\" -f \"{}\"

[Install]
WantedBy=multi-user.target
",
        boot_nft_path.display(),
        nft_bin.display(),
        boot_nft_path.display()
    )
}

pub(super) fn install_boot_persistence(
    boot_nft_path: &Path,
    unit_dir: &Path,
    wants_dir: &Path,
    nft_bin: &Path,
    allow_lan: bool,
) -> std::result::Result<(), String> {
    if let Some(parent) = boot_nft_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::create_dir_all(unit_dir).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(wants_dir).map_err(|e| e.to_string())?;

    let blocked_spec = LinuxSpec {
        kind: LinuxPolicyKind::Blocked,
        device: None,
        mark: None,
        allow_lan,
        allow_qd_nodes: false,
        service_cgroup: None,
    };
    let nft_body = format!(
        "table inet {TABLE}\ndelete table inet {TABLE}\n{}",
        ruleset(&blocked_spec)
    );
    write_atomic(boot_nft_path, nft_body.as_bytes(), 0o600)?;

    let unit_path = unit_dir.join(BOOT_UNIT_NAME);
    let unit_body = boot_unit_contents(nft_bin, boot_nft_path);
    write_atomic(&unit_path, unit_body.as_bytes(), 0o644)?;

    let link_path = wants_dir.join(BOOT_UNIT_NAME);
    let _ = std::fs::remove_file(&link_path);
    symlink(&unit_path, &link_path).map_err(|e| e.to_string())?;
    Ok(())
}

pub(super) fn remove_boot_persistence(boot_nft_path: &Path, unit_dir: &Path, wants_dir: &Path) {
    let _ = std::fs::remove_file(wants_dir.join(BOOT_UNIT_NAME));
    let _ = std::fs::remove_file(unit_dir.join(BOOT_UNIT_NAME));
    let _ = std::fs::remove_file(boot_nft_path);
}

pub(super) fn boot_persistence_active(
    boot_nft_path: &Path,
    unit_dir: &Path,
    wants_dir: &Path,
) -> bool {
    boot_nft_path.is_file()
        && unit_dir.join(BOOT_UNIT_NAME).is_file()
        && wants_dir.join(BOOT_UNIT_NAME).symlink_metadata().is_ok()
}

fn write_atomic(path: &Path, data: &[u8], mode: u32) -> std::result::Result<(), String> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    std::fs::write(&tmp, data).map_err(|e| e.to_string())?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))
        .map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruleset_enforces_exact_allowances_for_every_policy_kind() {
        let blocked = LinuxSpec::parse("blocked", "-", "0", "1", "1").unwrap();
        let text = ruleset(&blocked);
        assert!(text.contains("policy drop;"));
        assert!(!text.contains("oifname"));
        assert!(!text.contains("meta mark"));
        assert!(!text.contains("ct state"));
        assert!(!text.contains("198.18.0.0/15"));
        assert!(!text.contains("@qd4"));
        assert!(text.contains("udp sport 68 udp dport 67 accept"));
        assert!(text.contains("tcp dport 53 drop"));
        assert!(text.contains("udp dport { 53, 853 } drop"));
        assert!(text.contains("192.168.0.0/16"));

        let blocked_no_lan = LinuxSpec::parse("blocked", "-", "0", "0", "0").unwrap();
        assert!(!ruleset(&blocked_no_lan).contains("192.168.0.0/16"));
        assert!(!ruleset(&blocked_no_lan).contains("fe80::/10"));

        let connecting = LinuxSpec::parse("connecting", "-", "6666", "1", "0").unwrap();
        let text = ruleset(&connecting);
        assert!(!text.contains("oifname"));
        assert!(text.contains("meta mark 6666 accept"));
        assert!(!text.contains("198.18.0.0/15"));

        let mihomo = LinuxSpec::parse("mihomo", "Meta", "6666", "1", "1").unwrap();
        let text = ruleset(&mihomo);
        assert!(text.contains("oifname \"Meta\" accept"));
        assert!(text.contains("meta mark 6666 accept"));
        assert!(text.contains("ip daddr 198.18.0.0/15 accept"));
        assert!(!text.contains("@qd4"));

        let qd = LinuxSpec::parse("qd", "qd0", "23921", "1", "1").unwrap();
        let text = ruleset(&qd);
        assert!(text.contains("oifname \"qd0\" accept"));
        assert!(text.contains("meta mark 23921 accept"));
        assert!(text.contains("ip daddr @qd4 tcp dport != 53 accept"));
        assert!(text.contains("ip6 daddr @qd6 tcp dport != 53 accept"));
        assert!(!text.contains("198.18.0.0/15"));

        let qd_no_nodes = LinuxSpec::parse("qd", "qd0", "23921", "1", "0").unwrap();
        assert!(!ruleset(&qd_no_nodes).contains("@qd4"));
    }

    #[test]
    fn verify_ruleset_accepts_canonical_nft_hex_mark_and_rejects_drift() {
        let qd = LinuxSpec::parse("qd", "qd0", "23921", "1", "1").unwrap();
        let canonical = r#"table inet umiray_dev {
	set qd4 {
		type ipv4_addr
		timeout 25s
	}

	set qd6 {
		type ipv6_addr
		timeout 25s
	}

	chain output {
		type filter hook output priority filter; policy drop;
		oif "lo" accept
		oifname "qd0" accept
		meta mark 0x00005d71 accept
		udp sport 68 udp dport 67 accept
		ip6 daddr ff02::1:2 udp sport 546 udp dport 547 accept
		icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept
		tcp dport 53 drop
		udp dport { 53, 853 } drop
		ip daddr @qd4 tcp dport != 53 accept
		ip6 daddr @qd6 tcp dport != 53 accept
		tcp dport 853 drop
		ip daddr { 10.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4 } accept
		ip6 daddr { fc00::/7, fe80::/10, ff00::/8 } accept
	}
}"#;
        assert!(verify_ruleset_text(canonical, &qd).is_ok());

        let blocked = LinuxSpec::parse("blocked", "-", "0", "1", "0").unwrap();
        assert!(verify_ruleset_text(canonical, &blocked).is_err());

        let qd_no_nodes = LinuxSpec::parse("qd", "qd0", "23921", "1", "0").unwrap();
        assert!(verify_ruleset_text(canonical, &qd_no_nodes).is_err());
    }

    #[test]
    fn parse_rejects_mismatched_kind_device_or_mark() {
        assert!(LinuxSpec::parse("blocked", "Meta", "0", "1", "0").is_err());
        assert!(LinuxSpec::parse("blocked", "-", "6666", "1", "0").is_err());
        assert!(LinuxSpec::parse("mihomo", "Meta", "23921", "1", "0").is_err());
        assert!(LinuxSpec::parse("qd", "Meta", "23921", "1", "1").is_err());
        assert!(LinuxSpec::parse("qd", "qd0", "6666", "1", "1").is_err());
        assert!(LinuxSpec::parse("unknown", "-", "0", "1", "0").is_err());
        assert!(LinuxSpec::parse("blocked", "-", "0", "yes", "0").is_err());
    }

    #[test]
    fn boot_persistence_installs_detects_and_removes_cleanly() {
        let dir = std::env::temp_dir().join(format!("umiray-boot-ks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let nft_file = dir.join("var/killswitch-boot.nft");
        let units = dir.join("units");
        let wants = dir.join("wants");

        install_boot_persistence(&nft_file, &units, &wants, Path::new("/usr/bin/nft"), true)
            .unwrap();
        assert!(boot_persistence_active(&nft_file, &units, &wants));
        let unit = std::fs::read_to_string(units.join(BOOT_UNIT_NAME)).unwrap();
        assert!(unit.contains("Before=network-pre.target"));
        assert!(unit.contains("DefaultDependencies=no"));
        let nft_text = std::fs::read_to_string(&nft_file).unwrap();
        assert!(nft_text.contains("policy drop;"));
        assert!(!nft_text.contains("oifname"));
        assert!(!nft_text.contains("meta mark"));
        assert!(!nft_text.contains("cgroupv2"));

        remove_boot_persistence(&nft_file, &units, &wants);
        assert!(!boot_persistence_active(&nft_file, &units, &wants));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn service_cgroup_is_allowed_only_in_blocked_and_connecting_and_verified() {
        let cg = "umiray-service.slice/umiray-svc-1.scope";
        let blocked = LinuxSpec::parse_with_service("blocked", "-", "0", "1", "0", cg).unwrap();
        let text = ruleset(&blocked);
        assert!(text.contains(
            "socket cgroupv2 level 2 \"umiray-service.slice/umiray-svc-1.scope\" accept"
        ));
        assert!(verify_ruleset_text(&text, &blocked).is_ok());

        // Без service_cgroup проверка должна отвергать таблицу с правилом cgroupv2.
        let blocked_plain = LinuxSpec::parse("blocked", "-", "0", "1", "0").unwrap();
        assert!(verify_ruleset_text(&text, &blocked_plain).is_err());

        // В активных политиках VPN и переходах cgroup-исключение запрещено.
        assert!(LinuxSpec::parse_with_service("mihomo", "Meta", "6666", "1", "0", cg).is_err());
        assert!(LinuxSpec::parse_with_service("qd", "qd0", "23921", "1", "1", cg).is_err());
        assert!(LinuxSpec::parse_with_service("transition", "-", "6666", "1", "0", cg).is_err());
        assert!(LinuxSpec::parse_with_service("blocked", "-", "0", "1", "0", "../bad").is_err());
    }
}
