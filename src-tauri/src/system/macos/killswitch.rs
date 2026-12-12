//! Kill switch на macOS через якорь PF `com.umiray` (D-073, D-196).
//!
//! Ядро в TUN-режиме на macOS запускается от `root` (`Elevation::privileged`), поэтому
//! разрешающее правило `user root` выпускает само ядро наружу, `on {device}` выпускает
//! трафик через туннель, а при смерти ядра и исчезновении `utun` весь исходящий трафик
//! обычных пользовательских процессов упирается в финальный `block out quick all`.
//!
//! Включение и выключение PF идёт через refcount-токены (`pfctl -E` / `pfctl -X <token>`),
//! чтобы не выключать чужой PF и обходиться одним запросом прав администратора на
//! `apply` и одним на `release`.

#[cfg(target_os = "macos")]
use std::fs::OpenOptions;
#[cfg(target_os = "macos")]
use std::io::Write;
#[cfg(target_os = "macos")]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(target_os = "macos")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{AppError, Result};
#[cfg(target_os = "macos")]
use crate::system::killswitch::{Allowed, Backup, Profile};

const ANCHOR_NAME: &str = "com.umiray";

#[cfg(target_os = "macos")]
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[cfg(target_os = "macos")]
struct TempFile(PathBuf);

#[cfg(target_os = "macos")]
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(target_os = "macos")]
fn token_path() -> PathBuf {
    std::env::temp_dir().join("umiray-pf-token")
}

#[cfg(target_os = "macos")]
fn write_private_temp(prefix: &str, content: &str) -> Result<TempFile> {
    let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let path = std::env::temp_dir().join(format!("{prefix}-{pid}-{seq}.conf"));
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .map_err(|why| AppError::io(format!("Не удалось создать временный файл PF: {why}")))?;
    file.write_all(content.as_bytes())
        .map_err(|why| AppError::io(format!("Не удалось записать правила PF: {why}")))?;
    Ok(TempFile(path))
}

#[cfg(target_os = "macos")]
fn write_token(token: &str) {
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(token_path())
    {
        let _ = file.write_all(token.as_bytes());
    }
}

#[cfg(target_os = "macos")]
fn read_token() -> Option<String> {
    let raw = std::fs::read_to_string(token_path()).ok()?;
    let trimmed = raw.trim();
    if !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_alphanumeric()) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Проверить имя сетевого интерфейса перед подстановкой в правила PF.
/// Имя приходит из пользовательских настроек `tun.device` и не должно содержать
/// пробелов, переводов строк или спецсимволов PF.
pub(crate) fn checked_device(device: &str) -> Result<&str> {
    let trimmed = device.trim();
    let valid = !trimmed.is_empty()
        && trimmed.len() <= 15
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'));
    if !valid {
        return Err(AppError::io(format!(
            "Недопустимое имя интерфейса TUN для PF: {device}"
        )));
    }
    Ok(trimmed)
}

/// Правила якоря PF `com.umiray`.
///
/// Порядок правил критичен: в PF модификатор `quick` прекращает оценку на первом
/// совпадении, поэтому все `pass ... quick` обязаны стоять ДО финального
/// `block out quick all`.
pub(crate) fn ruleset(device: &str) -> Result<String> {
    let device = checked_device(device)?;
    Ok(format!(
        "# Umiray kill switch anchor ({ANCHOR_NAME})\n\
         pass out quick on lo0 all\n\
         pass in quick on {device} all\n\
         pass out quick on {device} all\n\
         pass out quick from any to 198.18.0.0/15\n\
         pass out quick from any to 10.0.0.0/8\n\
         pass out quick from any to 172.16.0.0/12\n\
         pass out quick from any to 192.168.0.0/16\n\
         pass out quick from any to 169.254.0.0/16\n\
         pass out quick from any to 100.64.0.0/10\n\
         pass out quick from any to 224.0.0.0/4\n\
         pass out quick from any to 255.255.255.255\n\
         pass out quick from any to fe80::/10\n\
         pass out quick from any to fc00::/7\n\
         pass out quick from any to ff00::/8\n\
         pass out quick from any to any user root\n\
         block out quick all\n"
    ))
}

/// Добавить ссылку на якорь `com.umiray` к тексту `/etc/pf.conf`, не дублируя её.
pub(crate) fn main_config(base: &str) -> String {
    let anchor_line = format!("anchor \"{ANCHOR_NAME}\"");
    if base.lines().any(|line| line.trim() == anchor_line) {
        return base.to_string();
    }
    let mut out = base.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&anchor_line);
    out.push('\n');
    out
}

/// Извлечь токен из вывода `pfctl -E` (строка вида `Token : 1234567890`).
pub(crate) fn parse_pf_token(output: &str) -> Option<String> {
    for line in output.lines() {
        if let Some((_, rest)) = line.split_once("Token") {
            let token = rest.trim().trim_start_matches(':').trim();
            if !token.is_empty() && token.chars().all(|c| c.is_ascii_alphanumeric()) {
                return Some(token.to_string());
            }
        }
    }
    None
}

/// Найти активный нумерованный `utunN` с адресом туннеля `198.18.*` в выводе `ifconfig`.
pub(crate) fn find_utun_in_ifconfig(ifconfig: &str) -> Option<String> {
    let mut current: Option<&str> = None;
    for line in ifconfig.lines() {
        if !line.starts_with(char::is_whitespace) {
            current = line
                .split_once(':')
                .map(|(name, _)| name.trim())
                .filter(|name| name.starts_with("utun"));
        } else if let Some(iface) = current {
            let trimmed = line.trim();
            if trimmed.starts_with("inet 198.18.") {
                return Some(iface.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn resolve_device(device: &str) -> String {
    if !device.eq_ignore_ascii_case("utun") {
        return device.to_string();
    }
    if let Ok(routes) = crate::system::net::NetInfo::default_routes() {
        if let Some(route) = routes
            .iter()
            .find(|route| crate::system::net::NetInfo::is_tun_route(device, route))
        {
            return route.adapter.clone();
        }
    }
    if let Ok(out) = Command::new("/sbin/ifconfig").output() {
        if out.status.success() {
            if let Some(iface) = find_utun_in_ifconfig(&String::from_utf8_lossy(&out.stdout)) {
                return iface;
            }
        }
    }
    device.to_string()
}

#[cfg(target_os = "macos")]
fn run_privileged_shell(script: &str, cancelled_message: &str) -> Result<String> {
    let out = Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(
            r#"on run argv
set shellCommand to item 1 of argv
return do shell script shellCommand with administrator privileges
end run"#,
        )
        .arg("--")
        .arg(script)
        .output()
        .map_err(|why| AppError::io(format!("Не удалось вызвать osascript для PF: {why}")))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if stderr.contains("(-128)") {
            return Err(AppError::io(cancelled_message.to_string()));
        }
        return Err(AppError::io(format!(
            "PF не принял команду: {}",
            if stderr.is_empty() {
                format!("код выхода {:?}", out.status.code())
            } else {
                stderr
            }
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Профилей брандмауэра на macOS нет: мы управляем собственным якорем PF и токеном
/// `pfctl -E` / `-X`, поэтому запрос прав на чтение состояния не нужен.
#[cfg(target_os = "macos")]
pub fn profiles() -> Result<Vec<Profile>> {
    Ok(Vec::new())
}

/// Поставить или атомарно обновить якорь PF за один запрос прав администратора.
#[cfg(target_os = "macos")]
pub fn apply(allowed: &Allowed) -> Result<()> {
    let resolved = resolve_device(&allowed.device);
    let anchor_text = ruleset(&resolved)?;
    let base_pf = std::fs::read_to_string(Path::new("/etc/pf.conf")).unwrap_or_default();
    let main_text = main_config(&base_pf);

    let anchor_file = write_private_temp("umiray-pf-anchor", &anchor_text)?;
    let main_file = write_private_temp("umiray-pf-main", &main_text)?;

    let anchor_q = shell_quote(&anchor_file.0.to_string_lossy());
    let main_q = shell_quote(&main_file.0.to_string_lossy());
    let has_token = read_token().is_some();

    // Сначала загружаем основной конфиг с нашим якорем, затем наполняем якорь и включаем PF.
    // Если токен уже есть и PF активен (например, при renew), не плодим лишний refcount.
    let enable_cmd = if has_token {
        "if ! /sbin/pfctl -s info 2>/dev/null | /usr/bin/grep -q 'Status: Enabled'; then /sbin/pfctl -E 2>&1; fi"
    } else {
        "/sbin/pfctl -E 2>&1"
    };

    let script = format!(
        "{{ /sbin/pfctl -f {main_q} && /sbin/pfctl -a {ANCHOR_NAME} -f {anchor_q} && {enable_cmd}; }} || {{ /sbin/pfctl -a {ANCHOR_NAME} -F all 2>/dev/null; /sbin/pfctl -f /etc/pf.conf 2>/dev/null; exit 1; }}"
    );
    let output = run_privileged_shell(&script, "Запрос прав отклонён — kill switch не применён.")?;
    if let Some(token) = parse_pf_token(&output) {
        write_token(&token);
    }
    Ok(())
}

/// Снять якорь PF, вернуть `/etc/pf.conf` и освободить refcount-токен за один запрос прав.
#[cfg(target_os = "macos")]
pub fn release(previous: &Backup) -> Result<()> {
    let token = read_token();
    let legacy_was_disabled = previous
        .profiles
        .iter()
        .any(|p| p.name == "pf" && p.enabled.eq_ignore_ascii_case("false"));

    // Якорь снимаем ВСЕГДА, даже если файл токена в temp_dir был потерян/очищен:
    // иначе macOS останется запертой с `block out quick all` без выхода в сеть.
    let disable_cmd = if let Some(tok) = &token {
        format!(" && (/sbin/pfctl -X {tok} 2>/dev/null || true)")
    } else if legacy_was_disabled {
        " && (/sbin/pfctl -d 2>/dev/null || true)".to_string()
    } else {
        String::new()
    };

    let script = format!(
        "/sbin/pfctl -a {ANCHOR_NAME} -F all 2>/dev/null || true; \
         /sbin/pfctl -f /etc/pf.conf{disable_cmd}"
    );
    run_privileged_shell(&script, "Запрос прав отклонён — kill switch не снят.")?;
    let _ = std::fs::remove_file(token_path());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruleset_places_all_allowances_before_final_block() {
        let rules = ruleset("utun7").expect("валидное имя адаптера");
        let lines: Vec<&str> = rules
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.trim().starts_with('#'))
            .collect();
        assert_eq!(
            lines.last().copied(),
            Some("block out quick all"),
            "в PF с модификатором quick запрет обязан стоять последним:\n{rules}"
        );
        assert!(lines.contains(&"pass out quick on lo0 all"));
        assert!(lines.contains(&"pass in quick on utun7 all"));
        assert!(lines.contains(&"pass out quick on utun7 all"));
        assert!(lines.contains(&"pass out quick from any to 169.254.0.0/16"));
        assert!(lines.contains(&"pass out quick from any to any user root"));
        assert_eq!(
            lines.iter().filter(|l| l.starts_with("block ")).count(),
            1,
            "запрещающее правило должно быть ровно одно — в самом конце"
        );
    }

    #[test]
    fn checked_device_rejects_pf_injection() {
        assert!(checked_device("utun7").is_ok());
        assert!(checked_device("Meta").is_ok());
        assert!(checked_device("").is_err());
        assert!(checked_device("utun7 all\npass out").is_err());
        assert!(checked_device("utun7; rm -rf /").is_err());
        assert!(checked_device("waytoolonginterfacename").is_err());
    }

    #[test]
    fn main_config_appends_anchor_once() {
        let base = "scrub-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\n";
        let once = main_config(base);
        assert!(once.contains("anchor \"com.umiray\"\n"));
        assert_eq!(
            main_config(&once),
            once,
            "повторный вызов не дублирует якорь"
        );
    }

    #[test]
    fn parse_pf_token_extracts_reference_token() {
        let sample = "No ALTQ support in kernel\n\
                      ALTQ related functions disabled\n\
                      pf enabled\n\
                      Token : 14829304812930481\n";
        assert_eq!(parse_pf_token(sample).as_deref(), Some("14829304812930481"));
        assert_eq!(parse_pf_token("pf already enabled\n"), None);
    }

    #[test]
    fn finds_active_utun_in_ifconfig_output() {
        let sample = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\
                      \tinet 127.0.0.1 netmask 0xff000000\n\
                      utun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n\
                      \tinet6 fe80::1%utun0 prefixlen 64 scopeid 0x11\n\
                      utun7: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 9000\n\
                      \tinet 198.18.0.1 --> 198.18.0.2 netmask 0xfffffffc\n";
        assert_eq!(find_utun_in_ifconfig(sample).as_deref(), Some("utun7"));
        assert_eq!(find_utun_in_ifconfig("lo0: flags=8049\n"), None);
    }
}
