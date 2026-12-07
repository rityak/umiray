//! Системный прокси на Linux: настройки рабочего стола, которые читают браузеры и GLib/KIO
//! (D-047, D-173). Единого места, как реестр Windows, здесь нет: GNOME (и всё на его
//! настройках — Cinnamon, Budgie, MATE, XFCE и т.д.) держит прокси в `gsettings`, KDE —
//! в `kioslaverc`. Другие окружения (Hyprland, Sway, Niri, i3) системный прокси не объявляют —
//! там возможность выключена (D-174), иначе браузеры игнорировали бы dconf и пускали трафик мимо.
//!
//! Правило то же, что на Windows: помним, что стояло до нас, возвращаем именно это
//! и чужое не трогаем.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::error::{AppError, Result};

/// Мимо прокси — локальные адреса: окну нужен `external-controller` на 127.0.0.1.
const BYPASS: &[&str] = &[
    "localhost",
    "127.0.0.0/8",
    "::1",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

/// Ключи GNOME, которые мы меняем, — их же и запоминаем.
const GNOME: &[(&str, &str)] = &[
    ("org.gnome.system.proxy", "mode"),
    ("org.gnome.system.proxy", "ignore-hosts"),
    ("org.gnome.system.proxy.http", "host"),
    ("org.gnome.system.proxy.http", "port"),
    ("org.gnome.system.proxy.https", "host"),
    ("org.gnome.system.proxy.https", "port"),
    ("org.gnome.system.proxy.socks", "host"),
    ("org.gnome.system.proxy.socks", "port"),
];

/// Ключи KDE в `kioslaverc`, группа `Proxy Settings`.
const KDE: &[&str] = &[
    "ProxyType",
    "httpProxy",
    "httpsProxy",
    "socksProxy",
    "NoProxyFor",
    "ReversedException",
];

/// Окружения, где приложения и браузеры действительно читают `org.gnome.system.proxy`.
const GNOME_DESKTOPS: &[&str] = &[
    "gnome",
    "ubuntu",
    "unity",
    "x-cinnamon",
    "cinnamon",
    "budgie",
    "mate",
    "pantheon",
    "xfce",
    "lxde",
];

/// Что стояло до нас и что записали мы (как на Windows).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Backup {
    /// Прокси прописан вручную.
    pub enabled: bool,
    /// Адрес HTTP-прокси `хост:порт`.
    pub server: String,
    /// Адрес, который записали мы.
    #[serde(default)]
    pub ours: String,
    /// Значения ключей до нас, как их отдаёт окружение, — ими же и возвращаем.
    #[serde(default)]
    pub saved: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Desktop {
    Gnome,
    Kde,
}

pub struct ProxySetting;

impl ProxySetting {
    /// Умеет ли это окружение системный прокси вообще (D-174).
    pub fn supported() -> bool {
        desktop().is_some()
    }

    pub fn is_ours(address: &str) -> bool {
        matches!(ProxySetting::current(), Ok(current) if current.enabled && current.server == address)
    }

    pub fn current() -> Result<Backup> {
        ProxySetting::read()
    }

    pub fn read() -> Result<Backup> {
        match need_desktop()? {
            Desktop::Gnome => {
                // Одним вызовом: статус спрашивает это каждые полторы секунды.
                let saved =
                    gnome_values(&gsettings(&["list-recursively", "org.gnome.system.proxy"])?);
                let value = |key: &str| {
                    saved
                        .iter()
                        .find(|(name, _)| name == key)
                        .map(|(_, value)| value.trim_matches('\'').to_string())
                        .unwrap_or_default()
                };
                Ok(Backup {
                    enabled: value("org.gnome.system.proxy mode") == "manual",
                    server: format!(
                        "{}:{}",
                        value("org.gnome.system.proxy.http host"),
                        value("org.gnome.system.proxy.http port")
                    ),
                    ours: String::new(),
                    saved,
                })
            }
            Desktop::Kde => {
                let map = kde_read_kioslaverc();
                let saved = KDE
                    .iter()
                    .map(|key| (key.to_string(), map.get(*key).cloned().unwrap_or_default()))
                    .collect::<Vec<_>>();
                let value = |key: &str| {
                    saved
                        .iter()
                        .find(|(name, _)| name == key)
                        .map(|(_, value)| value.clone())
                        .unwrap_or_default()
                };
                Ok(Backup {
                    enabled: value("ProxyType") == "1",
                    server: kde_address(&value("httpProxy")),
                    ours: String::new(),
                    saved,
                })
            }
        }
    }

    /// Записать наш адрес. Сорвалось на полпути — возвращаем, что было.
    pub fn apply(address: &str) -> Result<()> {
        let current = ProxySetting::read()?;
        let (host, port) = address
            .rsplit_once(':')
            .ok_or_else(|| AppError::invalid(format!("Адрес прокси без порта: {address}")))?;
        let written = match need_desktop()? {
            Desktop::Gnome => write_gnome(host, port),
            Desktop::Kde => write_kde(host, port),
        };
        if let Err(why) = written {
            let _ = put(&current);
            return Err(why);
        }
        Ok(())
    }

    /// Вернуть как было. Чужое не трогаем: адрес уже не наш — значит прокси сменил
    /// кто-то другой, и его свежую настройку нашей несвежей затирать нельзя.
    pub fn restore(previous: &Backup) -> Result<()> {
        if !previous.ours.is_empty() && !ProxySetting::is_ours(&previous.ours) {
            return Ok(());
        }
        put(previous)
    }
}

/// Окружение не меняется за жизнь процесса — узнаём один раз.
fn desktop() -> Option<Desktop> {
    static FOUND: OnceLock<Option<Desktop>> = OnceLock::new();
    *FOUND.get_or_init(detect)
}

fn detect() -> Option<Desktop> {
    let current = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
    detect_with(
        &current,
        || kde_tool("kwriteconfig").is_some(),
        || gsettings(&["get", "org.gnome.system.proxy", "mode"]).is_ok(),
    )
}

fn detect_with(
    xdg_current_desktop: &str,
    has_kde_tool: impl FnOnce() -> bool,
    has_gsettings: impl FnOnce() -> bool,
) -> Option<Desktop> {
    let entries: Vec<String> = xdg_current_desktop
        .split(':')
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect();
    if entries.iter().any(|name| name == "kde") && has_kde_tool() {
        return Some(Desktop::Kde);
    }
    if entries
        .iter()
        .any(|name| GNOME_DESKTOPS.contains(&name.as_str()))
        && has_gsettings()
    {
        return Some(Desktop::Gnome);
    }
    None
}

fn need_desktop() -> Result<Desktop> {
    desktop().ok_or_else(|| {
        AppError::invalid("Это окружение рабочего стола не объявляет системный прокси")
    })
}

fn write_gnome(host: &str, port: &str) -> Result<()> {
    let bypass = BYPASS
        .iter()
        .map(|host| format!("'{host}'"))
        .collect::<Vec<_>>()
        .join(", ");
    for schema in [
        "org.gnome.system.proxy.http",
        "org.gnome.system.proxy.https",
        "org.gnome.system.proxy.socks",
    ] {
        gsettings(&["set", schema, "host", host])?;
        gsettings(&["set", schema, "port", port])?;
    }
    gsettings(&[
        "set",
        "org.gnome.system.proxy",
        "ignore-hosts",
        &format!("[{bypass}]"),
    ])?;
    // Режим — последним: включаем, когда адрес уже на месте.
    gsettings(&["set", "org.gnome.system.proxy", "mode", "manual"])?;
    Ok(())
}

fn write_kde(host: &str, port: &str) -> Result<()> {
    kde_set("httpProxy", &format!("http://{host} {port}"))?;
    kde_set("httpsProxy", &format!("http://{host} {port}"))?;
    kde_set("socksProxy", &format!("socks://{host} {port}"))?;
    kde_set("NoProxyFor", &BYPASS.join(","))?;
    kde_set("ReversedException", "false")?;
    kde_set("ProxyType", "1")?;
    kde_notify();
    Ok(())
}

fn put(previous: &Backup) -> Result<()> {
    match need_desktop()? {
        Desktop::Gnome => {
            // Режим — первым: выключаем раньше, чем меняем адрес под ним.
            let mut saved = previous.saved.clone();
            saved.sort_by_key(|(name, _)| !name.ends_with(" mode"));
            for (name, value) in &saved {
                if let Some((schema, key)) = name.split_once(' ') {
                    gsettings(&["set", schema, key, value])?;
                }
            }
        }
        Desktop::Kde => {
            // Только свои ключи: снимок мог остаться от GNOME на той же машине, и его ключи
            // в `kioslaverc` были бы мусором.
            for (key, value) in previous
                .saved
                .iter()
                .filter(|(key, _)| KDE.contains(&key.as_str()))
            {
                kde_set(key, value)?;
            }
            kde_notify();
        }
    }
    Ok(())
}

fn gsettings(args: &[&str]) -> Result<String> {
    run("gsettings", args)
}

/// Строки `схема ключ значение` — только наши ключи.
fn gnome_values(listing: &str) -> Vec<(String, String)> {
    listing
        .lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, ' ');
            let (schema, key, value) = (parts.next()?, parts.next()?, parts.next()?);
            GNOME
                .contains(&(schema, key))
                .then(|| (format!("{schema} {key}"), value.to_string()))
        })
        .collect()
}

/// `kwriteconfig6` в Plasma 6, `kwriteconfig5` — в пятой. Кэшируем, чтобы не звать `--help`.
fn kde_tool(base: &str) -> Option<&'static str> {
    static WRITE: OnceLock<Option<&'static str>> = OnceLock::new();
    if base == "kwriteconfig" {
        return *WRITE.get_or_init(|| {
            ["kwriteconfig6", "kwriteconfig5"]
                .into_iter()
                .find(|tool| Command::new(tool).arg("--help").output().is_ok())
        });
    }
    ["kreadconfig6", "kreadconfig5"]
        .into_iter()
        .find(|tool| Command::new(tool).arg("--help").output().is_ok())
}

fn kioslaverc_path() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|home| PathBuf::from(home).join(".config"))
        })
        .map(|dir| dir.join("kioslaverc"))
}

fn kde_read_kioslaverc() -> HashMap<String, String> {
    let Some(path) = kioslaverc_path() else {
        return HashMap::new();
    };
    let text = std::fs::read_to_string(path).unwrap_or_default();
    parse_kioslaverc(&text)
}

fn parse_kioslaverc(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut in_section = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_section = &line[1..line.len() - 1] == "Proxy Settings";
            continue;
        }
        if !in_section || line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn kde_set(key: &str, value: &str) -> Result<()> {
    let tool = kde_tool("kwriteconfig")
        .ok_or_else(|| AppError::io("kwriteconfig не найден".to_string()))?;
    run(
        tool,
        &[
            "--file",
            "kioslaverc",
            "--group",
            "Proxy Settings",
            "--key",
            key,
            value,
        ],
    )
    .map(|_| ())
}

/// Сказать KIO перечитать настройки, иначе запущенные программы KDE увидят их не сразу.
fn kde_notify() {
    let _ = Command::new("dbus-send")
        .args([
            "--type=signal",
            "/KIO/Scheduler",
            "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
            "string:",
        ])
        .status();
}

/// `http://127.0.0.1 7890` → `127.0.0.1:7890`.
fn kde_address(value: &str) -> String {
    let value = value.split("://").last().unwrap_or_default();
    value.trim().replacen(' ', ":", 1)
}

fn run(program: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| AppError::io(format!("{program} не запустился: {e}")))?;
    if !out.status.success() {
        return Err(AppError::io(format!(
            "{program}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_gnome_keys_are_remembered() {
        let listing = "org.gnome.system.proxy mode 'manual'\n\
                       org.gnome.system.proxy use-same-proxy true\n\
                       org.gnome.system.proxy.http host '127.0.0.1'\n\
                       org.gnome.system.proxy.http port 7890\n";
        assert_eq!(
            gnome_values(listing),
            [
                (
                    "org.gnome.system.proxy mode".to_string(),
                    "'manual'".to_string()
                ),
                (
                    "org.gnome.system.proxy.http host".into(),
                    "'127.0.0.1'".into()
                ),
                ("org.gnome.system.proxy.http port".into(), "7890".into()),
            ]
        );
    }

    #[test]
    fn wlroots_compositors_do_not_falsely_claim_gnome_system_proxy() {
        for desktop in ["niri", "Hyprland", "sway", "i3", "river", ""] {
            assert_eq!(
                detect_with(desktop, || true, || true),
                None,
                "{desktop} must not expose GNOME gsettings proxy"
            );
        }
        assert_eq!(
            detect_with("ubuntu:GNOME", || false, || true),
            Some(Desktop::Gnome)
        );
        assert_eq!(detect_with("KDE", || true, || true), Some(Desktop::Kde));
    }

    #[test]
    fn parses_kioslaverc_proxy_settings_without_spawning() {
        let ini = "[Other]\nFoo=bar\n\n[Proxy Settings]\nProxyType=1\nhttpProxy=http://127.0.0.1 7890\nReversedException=false\n";
        let map = parse_kioslaverc(ini);
        assert_eq!(map.get("ProxyType").map(String::as_str), Some("1"));
        assert_eq!(
            kde_address(map.get("httpProxy").map(String::as_str).unwrap_or("")),
            "127.0.0.1:7890"
        );
        assert_eq!(
            map.get("ReversedException").map(String::as_str),
            Some("false")
        );
    }

    /// Живьём, в сеансе рабочего стола: поставить свой прокси и вернуть прежний байт в байт.
    /// `cargo test live_desktop_proxy -- --ignored` из сеанса (или с его `DBUS_SESSION_BUS_ADDRESS`).
    #[test]
    #[ignore]
    fn live_desktop_proxy_round_trip() {
        let before = ProxySetting::read().expect("окружение объявляет прокси");
        let ours = "127.0.0.1:7890";
        ProxySetting::apply(ours).unwrap();
        assert!(ProxySetting::is_ours(ours), "адрес не встал");
        ProxySetting::restore(&Backup {
            ours: ours.into(),
            ..before.clone()
        })
        .unwrap();
        assert_eq!(
            ProxySetting::read().unwrap().saved,
            before.saved,
            "вернули не то"
        );
    }

    #[test]
    fn a_kde_proxy_reads_as_host_and_port() {
        assert_eq!(kde_address("http://127.0.0.1 7890"), "127.0.0.1:7890");
        assert_eq!(kde_address(""), "");
    }

    #[test]
    fn bypass_keeps_the_loopback_out_of_the_proxy() {
        assert!(BYPASS.contains(&"127.0.0.0/8"));
        assert!(BYPASS.contains(&"localhost"));
    }
}
