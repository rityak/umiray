//! Kill switch на macOS через якорь PF `com.umiray` (D-073, D-196).
//!
//! Ядро в TUN-режиме на macOS запускается от `root` (`Elevation::privileged`), поэтому
//! разрешающее правило `user root` выпускает само ядро наружу, `on {device}` выпускает
//! трафик через туннель, а при смерти ядра и исчезновении `utun` весь исходящий трафик
//! обычных пользовательских процессов упирается в финальный `block drop out quick all`.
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

#[cfg(target_os = "macos")]
use std::sync::{Mutex, OnceLock};

use crate::error::{AppError, Result};
#[cfg(target_os = "macos")]
use crate::system::killswitch::{Backup, Profile};
use crate::system::killswitch::{Policy, PolicyKind, VerifyOutcome};

const ANCHOR_NAME: &str = "com.umiray";

#[cfg(target_os = "macos")]
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
#[cfg(target_os = "macos")]
static LAST_VERIFIED: OnceLock<Mutex<Option<Policy>>> = OnceLock::new();

#[cfg(target_os = "macos")]
fn verified_slot() -> &'static Mutex<Option<Policy>> {
    LAST_VERIFIED.get_or_init(|| Mutex::new(None))
}

#[cfg(target_os = "macos")]
pub fn invalidate_verify_cache() {
    *verified_slot().lock().unwrap() = None;
}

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

/// Нормализовать переводы строк: AppleScript `do shell script` без
/// `without altering line endings` заменяет `\n` на классический `\r`,
/// по которому `str::lines()` не делит.
fn normalize_lines(raw: &str) -> String {
    raw.replace("\r\n", "\n").replace('\r', "\n")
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
    let normalized = normalize_lines(output);
    for line in normalized.lines() {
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
return do shell script shellCommand with administrator privileges without altering line endings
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
    Ok(normalize_lines(&String::from_utf8_lossy(&out.stdout)))
}

/// Профилей брандмауэра на macOS нет: мы управляем собственным якорем PF и токеном
/// `pfctl -E` / `-X`, поэтому запрос прав на чтение состояния не нужен.
#[cfg(target_os = "macos")]
pub fn profiles() -> Result<Vec<Profile>> {
    Ok(Vec::new())
}

/// Поставить или атомарно обновить якорь PF за один запрос прав администратора.
#[cfg(target_os = "macos")]
pub fn apply_policy(policy: &Policy) -> Result<()> {
    let anchor_text = match &policy.kind {
        PolicyKind::Mihomo { device, .. } => {
            let resolved = resolve_device(device);
            ruleset_with_options(Some(&resolved), true, policy.allow_lan)?
        }
        PolicyKind::Connecting { .. } | PolicyKind::Transition { .. } => {
            ruleset_with_options(None, true, policy.allow_lan)?
        }
        PolicyKind::Blocked => ruleset_with_options(None, false, policy.allow_lan)?,
        PolicyKind::Qd { .. } => {
            return Err(AppError::invalid(
                "QD Kill Switch на macOS не поддерживается",
            ));
        }
    };
    let base_pf = std::fs::read_to_string(Path::new("/etc/pf.conf")).unwrap_or_default();
    let main_text = main_config(&base_pf);

    let anchor_file = write_private_temp("umiray-pf-anchor", &anchor_text)?;
    let main_file = write_private_temp("umiray-pf-main", &main_text)?;

    let anchor_q = shell_quote(&anchor_file.0.to_string_lossy());
    let main_q = shell_quote(&main_file.0.to_string_lossy());
    let has_token = read_token().is_some();
    let flush_states = matches!(
        policy.kind,
        PolicyKind::Blocked | PolicyKind::Transition { .. }
    );
    let script = build_apply_script(&main_q, &anchor_q, has_token, flush_states);
    let output = run_privileged_shell(&script, "Запрос прав отклонён — kill switch не применён.")?;
    let (prefix, pf_info, pf_main, anchor_rules) = split_pf_check_output(&output);
    if let Some(token) = parse_pf_token(&prefix) {
        write_token(&token);
    }
    let outcome = verify_pf_output(&pf_info, &pf_main, &anchor_rules, policy);
    if !outcome.verified {
        invalidate_verify_cache();
        return Err(AppError::io(outcome.detail.unwrap_or_else(|| {
            "PF не подтвердил применение правил Kill Switch".into()
        })));
    }
    *verified_slot().lock().unwrap() = Some(policy.clone());
    Ok(())
}

/// Собрать POSIX-команду применения якоря PF: сначала dry-run `pfctl -nf`,
/// затем обновление якоря без лишней перезагрузки основного ruleset (если якорь
/// уже подключён), опциональный сброс PF-состояний при переходе в `Blocked`/`Transition`
/// и откат только когда якорь до этого не стоял.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn build_apply_script(
    main_q: &str,
    anchor_q: &str,
    has_token: bool,
    flush_states: bool,
) -> String {
    let enable_cmd = if has_token {
        "if ! /sbin/pfctl -s info 2>/dev/null | /usr/bin/grep -q 'Status: Enabled'; then /sbin/pfctl -E 2>&1; fi"
    } else {
        "/sbin/pfctl -E 2>&1"
    };
    let flush_cmd = if flush_states {
        " && (/sbin/pfctl -Fs 2>/dev/null || true)"
    } else {
        ""
    };
    format!(
        "/sbin/pfctl -nf {main_q} && /sbin/pfctl -nf {anchor_q} || exit 1; \
         had_anchor=0; \
         if /sbin/pfctl -sr 2>/dev/null | /usr/bin/grep -Fq 'anchor \"{ANCHOR_NAME}\"'; then had_anchor=1; fi; \
         {{ /sbin/pfctl -a {ANCHOR_NAME} -f {anchor_q} && {{ [ \"$had_anchor\" = 1 ] || {{ /sbin/pfctl -f {main_q} && /sbin/pfctl -a {ANCHOR_NAME} -f {anchor_q}; }}; }} && {enable_cmd}{flush_cmd} && echo '---PF-INFO---' && /sbin/pfctl -s info 2>&1 && echo '---PF-MAIN---' && /sbin/pfctl -sr 2>&1 && echo '---PF-RULES---' && /sbin/pfctl -a {ANCHOR_NAME} -sr 2>&1; }} || {{ if [ \"$had_anchor\" = 0 ]; then /sbin/pfctl -a {ANCHOR_NAME} -F all 2>/dev/null; /sbin/pfctl -f /etc/pf.conf 2>/dev/null; fi; exit 1; }}"
    )
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn split_pf_check_output(output: &str) -> (String, String, String, String) {
    let normalized = normalize_lines(output);
    let (prefix, rest) = match normalized.split_once("---PF-INFO---") {
        Some((before, after)) => (before, after),
        None => (normalized.as_str(), ""),
    };
    let (pf_info, rest) = match rest.split_once("---PF-MAIN---") {
        Some((before, after)) => (before, after),
        None => match rest.split_once("---PF-RULES---") {
            Some((before, after)) => {
                return (
                    prefix.to_string(),
                    before.to_string(),
                    String::new(),
                    after.to_string(),
                );
            }
            None => {
                return (
                    prefix.to_string(),
                    rest.to_string(),
                    String::new(),
                    String::new(),
                );
            }
        },
    };
    let (pf_main, anchor_rules) = match rest.split_once("---PF-RULES---") {
        Some((before, after)) => (before, after),
        None => (rest, ""),
    };
    (
        prefix.to_string(),
        pf_info.to_string(),
        pf_main.to_string(),
        anchor_rules.to_string(),
    )
}

#[cfg(target_os = "macos")]
pub fn verify_policy(policy: &Policy) -> Result<VerifyOutcome> {
    if verified_slot().lock().unwrap().as_ref() == Some(policy) {
        return Ok(VerifyOutcome {
            verified: true,
            reboot_persistent: false,
            detail: None,
        });
    }
    let script = format!(
        "echo '---PF-INFO---'; /sbin/pfctl -s info 2>&1; echo '---PF-MAIN---'; /sbin/pfctl -sr 2>&1; echo '---PF-RULES---'; /sbin/pfctl -a {ANCHOR_NAME} -sr 2>&1"
    );
    let output = run_privileged_shell(&script, "Запрос прав отклонён — kill switch не проверен.")?;
    let (_, pf_info, pf_main, anchor_rules) = split_pf_check_output(&output);
    let outcome = verify_pf_output(&pf_info, &pf_main, &anchor_rules, policy);
    *verified_slot().lock().unwrap() = outcome.verified.then(|| policy.clone());
    Ok(outcome)
}

#[cfg(any(target_os = "macos", test))]
fn starts_with_bounded(line: &str, prefix: &str) -> bool {
    line.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
}

#[cfg(any(target_os = "macos", test))]
fn contains_bounded_phrase(haystack: &str, phrase: &str) -> bool {
    haystack.match_indices(phrase).any(|(start, _)| {
        let before_ok = haystack[..start]
            .chars()
            .next_back()
            .is_none_or(char::is_whitespace);
        let after_ok = haystack[start + phrase.len()..]
            .chars()
            .next()
            .is_none_or(char::is_whitespace);
        before_ok && after_ok
    })
}

#[cfg(any(target_os = "macos", test))]
fn has_pf_token(line: &str, token: &str) -> bool {
    line.split(|c: char| c.is_whitespace() || matches!(c, '{' | '}' | ','))
        .any(|part| part == token)
}

#[cfg(any(target_os = "macos", test))]
fn is_pf_loopback_pass(line: &str) -> bool {
    starts_with_bounded(line, "pass quick on lo0 all")
        || starts_with_bounded(line, "pass out quick on lo0 all")
}

#[cfg(any(target_os = "macos", test))]
fn is_pf_block_out_quick(line: &str) -> bool {
    line.starts_with("block drop out quick ") || line.starts_with("block out quick ")
}

#[cfg(any(target_os = "macos", test))]
fn is_pf_root_pass(line: &str) -> bool {
    line.starts_with("pass out quick ")
        && ["user root", "user = root", "user 0", "user = 0"]
            .iter()
            .any(|phrase| contains_bounded_phrase(line, phrase))
}

#[cfg(any(target_os = "macos", test))]
fn has_pf_proto(line: &str, proto: &str) -> bool {
    line.match_indices("proto").any(|(start, _)| {
        let before_ok = line[..start]
            .chars()
            .next_back()
            .is_none_or(char::is_whitespace);
        if !before_ok {
            return false;
        }
        let rest = &line[start + "proto".len()..];
        if !rest.starts_with(char::is_whitespace) {
            return false;
        }
        let rest = rest.trim_start();
        if let Some(inner) = rest.strip_prefix('{') {
            let Some((list, _)) = inner.split_once('}') else {
                return false;
            };
            list.split(|c: char| c.is_whitespace() || c == ',')
                .any(|item| item == proto)
        } else {
            rest.split_whitespace().next() == Some(proto)
        }
    })
}

#[cfg(any(target_os = "macos", test))]
fn has_pf_port(line: &str, num: &str, name: &str) -> bool {
    line.match_indices("port").any(|(start, _)| {
        let before_ok = line[..start]
            .chars()
            .next_back()
            .is_none_or(char::is_whitespace);
        if !before_ok {
            return false;
        }
        let rest = &line[start + "port".len()..];
        if !rest.starts_with(char::is_whitespace) {
            return false;
        }
        let rest = rest.trim_start();
        let rest = rest.strip_prefix('=').map_or(rest, str::trim_start);
        if let Some(inner) = rest.strip_prefix('{') {
            let Some((list, _)) = inner.split_once('}') else {
                return false;
            };
            list.split(|c: char| c.is_whitespace() || c == ',')
                .any(|item| item == num || item == name)
        } else {
            rest.split(|c: char| c.is_whitespace() || matches!(c, ',' | '}'))
                .next()
                .is_some_and(|item| item == num || item == name)
        }
    })
}

#[cfg(any(target_os = "macos", test))]
fn pf_pass_iface<'a>(line: &'a str, dir: &str) -> Option<&'a str> {
    let prefix = match dir {
        "in" => "pass in quick on ",
        "out" => "pass out quick on ",
        _ => return None,
    };
    let rest = line.strip_prefix(prefix)?;
    let (iface, tail) = rest.split_once(char::is_whitespace)?;
    let tail = tail.trim_start();
    if tail == "all" || tail.starts_with("all ") {
        Some(iface)
    } else {
        None
    }
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn verify_pf_output(
    pf_info: &str,
    pf_main: &str,
    anchor_rules: &str,
    policy: &Policy,
) -> VerifyOutcome {
    let pf_info = normalize_lines(pf_info);
    if !pf_info.contains("Status: Enabled") {
        return VerifyOutcome {
            verified: false,
            reboot_persistent: false,
            detail: Some("PF выключен".into()),
        };
    }
    let pf_main = normalize_lines(pf_main);
    let anchor_line = format!("anchor \"{ANCHOR_NAME}\"");
    let anchor_prefix = format!("{anchor_line} ");
    let has_main_anchor = pf_main
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .any(|line| line == anchor_line || line.starts_with(&anchor_prefix));
    if !has_main_anchor {
        return VerifyOutcome {
            verified: false,
            reboot_persistent: false,
            detail: Some(format!(
                "В основном наборе правил PF отсутствует якорь {ANCHOR_NAME}"
            )),
        };
    }
    let anchor_rules = normalize_lines(anchor_rules);
    let lines: Vec<&str> = anchor_rules
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    let has_loopback = lines.iter().any(|line| is_pf_loopback_pass(line));
    let final_block_last = lines
        .last()
        .is_some_and(|line| *line == "block drop out quick all" || *line == "block out quick all");
    if !has_loopback || !final_block_last {
        return VerifyOutcome {
            verified: false,
            reboot_persistent: false,
            detail: Some("Якорь PF не содержит обязательные правила loopback/block".into()),
        };
    }
    const DNS_PAIRS: [(&str, &str, &str); 4] = [
        ("tcp", "53", "domain"),
        ("udp", "53", "domain"),
        ("tcp", "853", "domain-s"),
        ("udp", "853", "domain-s"),
    ];
    let mut dns_covered = [false; 4];
    let mut dns_last_idx = None;
    for (idx, line) in lines.iter().enumerate() {
        if is_pf_block_out_quick(line) {
            let mut matched = false;
            for (slot, (proto, num, name)) in DNS_PAIRS.iter().enumerate() {
                if has_pf_proto(line, proto) && has_pf_port(line, num, name) {
                    dns_covered[slot] = true;
                    matched = true;
                }
            }
            if matched {
                dns_last_idx = Some(idx);
            }
        }
    }
    if !dns_covered.iter().all(|ok| *ok) {
        return VerifyOutcome {
            verified: false,
            reboot_persistent: false,
            detail: Some("В якоре PF отсутствует блокировка DNS/DoT (tcp/udp 53/853)".into()),
        };
    }
    let need_root = !matches!(policy.kind, PolicyKind::Blocked);
    let has_root = lines.iter().any(|line| is_pf_root_pass(line));
    if has_root != need_root {
        return VerifyOutcome {
            verified: false,
            reboot_persistent: false,
            detail: Some("Правило user root в PF не соответствует политике".into()),
        };
    }
    match &policy.kind {
        PolicyKind::Mihomo { device, .. } => {
            if !lines.iter().any(|line| {
                line.starts_with("pass out quick ") && has_pf_token(line, "198.18.0.0/15")
            }) {
                return VerifyOutcome {
                    verified: false,
                    reboot_persistent: false,
                    detail: Some("В якоре PF отсутствует сеть туннеля 198.18.0.0/15".into()),
                };
            }
            let in_ifaces: Vec<&str> = lines
                .iter()
                .filter_map(|line| pf_pass_iface(line, "in"))
                .collect();
            let out_ifaces: Vec<&str> = lines
                .iter()
                .filter_map(|line| pf_pass_iface(line, "out"))
                .filter(|iface| *iface != "lo0")
                .collect();
            let dev_ok = if device.eq_ignore_ascii_case("utun") {
                out_ifaces.iter().any(|iface| {
                    iface.strip_prefix("utun").is_some_and(|num| {
                        !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit())
                    }) && in_ifaces.contains(iface)
                })
            } else {
                in_ifaces.contains(&device.as_str()) && out_ifaces.contains(&device.as_str())
            };
            if !dev_ok {
                return VerifyOutcome {
                    verified: false,
                    reboot_persistent: false,
                    detail: Some(format!(
                        "В якоре PF отсутствует разрешение адаптера {device}"
                    )),
                };
            }
        }
        PolicyKind::Blocked | PolicyKind::Connecting { .. } | PolicyKind::Transition { .. } => {
            if lines.iter().any(|line| has_pf_token(line, "198.18.0.0/15"))
                || lines.iter().any(|line| pf_pass_iface(line, "in").is_some())
                || lines
                    .iter()
                    .any(|line| pf_pass_iface(line, "out").is_some_and(|iface| iface != "lo0"))
            {
                return VerifyOutcome {
                    verified: false,
                    reboot_persistent: false,
                    detail: Some("В якоре PF остались правила адаптера от прошлой сессии".into()),
                };
            }
        }
        PolicyKind::Qd { .. } => {
            return VerifyOutcome {
                verified: false,
                reboot_persistent: false,
                detail: Some("QD Kill Switch на macOS не поддерживается".into()),
            };
        }
    }
    const LAN_NETS: [&str; 5] = [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fe80::/10",
        "fc00::/7",
    ];
    let mut lan_found = [false; 5];
    let mut lan_first_idx = None;
    for (idx, line) in lines.iter().enumerate() {
        if line.starts_with("pass out quick ") {
            let mut matched = false;
            for (slot, net) in LAN_NETS.iter().enumerate() {
                if has_pf_token(line, net) {
                    lan_found[slot] = true;
                    matched = true;
                }
            }
            if matched && lan_first_idx.is_none() {
                lan_first_idx = Some(idx);
            }
        }
    }
    if policy.allow_lan {
        if !lan_found.iter().all(|ok| *ok) {
            return VerifyOutcome {
                verified: false,
                reboot_persistent: false,
                detail: Some("Правила локальной сети в PF не соответствуют настройке".into()),
            };
        }
        if dns_last_idx
            .zip(lan_first_idx)
            .is_none_or(|(dns, lan)| dns >= lan)
        {
            return VerifyOutcome {
                verified: false,
                reboot_persistent: false,
                detail: Some(
                    "В якоре PF правила локальной сети стоят раньше блокировки DNS/DoT".into(),
                ),
            };
        }
    } else if lan_found.iter().any(|ok| *ok) {
        return VerifyOutcome {
            verified: false,
            reboot_persistent: false,
            detail: Some("Правила локальной сети в PF не соответствуют настройке".into()),
        };
    }
    VerifyOutcome {
        verified: true,
        reboot_persistent: false,
        detail: None,
    }
}

#[cfg(any(target_os = "macos", test))]
fn ruleset_with_options(device: Option<&str>, allow_root: bool, allow_lan: bool) -> Result<String> {
    let mut lines = vec![
        format!("# Umiray kill switch anchor ({ANCHOR_NAME})"),
        "pass quick on lo0 all no state".to_string(),
    ];
    if let Some(dev) = device {
        let dev = checked_device(dev)?;
        lines.push(format!("pass in quick on {dev} all"));
        lines.push(format!("pass out quick on {dev} all"));
        lines.push("pass out quick from any to 198.18.0.0/15".to_string());
    }
    if allow_root {
        lines.push("pass out quick from any to any user root".to_string());
    }
    lines.push("pass out quick inet proto udp from any port 68 to any port 67".to_string());
    lines
        .push("pass out quick inet6 proto udp from any port 546 to ff02::1:2 port 547".to_string());
    lines.push(
        "pass out quick inet6 proto icmp6 all icmp6-type { routersol, neighbrsol, neighbradv }"
            .to_string(),
    );
    lines.push(
        "block drop out quick proto { tcp, udp } from any to any port { 53, 853 }".to_string(),
    );
    if allow_lan {
        for net in [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "100.64.0.0/10",
            "224.0.0.0/4",
            "255.255.255.255",
            "fe80::/10",
            "fc00::/7",
            "ff00::/8",
        ] {
            lines.push(format!("pass out quick from any to {net}"));
        }
    }
    lines.push("block drop out quick all".to_string());
    lines.push(String::new());
    Ok(lines.join("\n"))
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
    invalidate_verify_cache();
    let _ = std::fs::remove_file(token_path());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PF_INFO_ON: &str = "Status: Enabled for 0 days\n";
    const PF_MAIN_WITH_ANCHOR: &str = "scrub-anchor \"com.apple/*\" all fragment reassemble\n\
         anchor \"com.apple/*\" all\n\
         anchor \"com.umiray\" all\n";

    fn mihomo_policy() -> Policy {
        Policy {
            kind: PolicyKind::Mihomo {
                core: "/usr/local/bin/mihomo".into(),
                device: "utun".into(),
                mark: None,
            },
            allow_lan: true,
            allow_qd_nodes: false,
            service_cgroup: None,
        }
    }

    fn canonical_mihomo_rules(
        user_clause: &str,
        loopback: &str,
        dns_53: &str,
        dns_853: &str,
    ) -> String {
        format!(
            "{loopback}\n\
             pass in quick on utun7 all flags S/SA keep state\n\
             pass out quick on utun7 all flags S/SA keep state\n\
             pass out quick inet from any to 198.18.0.0/15 flags S/SA keep state\n\
             pass out quick all {user_clause} flags S/SA keep state\n\
             pass out quick inet proto udp from any port = bootpc to any port = bootps keep state\n\
             pass out quick inet6 proto udp from any port = dhcpv6-client to ff02::1:2 port = dhcpv6-server keep state\n\
             pass out quick inet6 proto ipv6-icmp all icmp6-type {{ routersol neighbrsol neighbradv }} keep state\n\
             block drop out quick proto tcp from any to any port = {dns_53}\n\
             block drop out quick proto tcp from any to any port = {dns_853}\n\
             block drop out quick proto udp from any to any port = {dns_53}\n\
             block drop out quick proto udp from any to any port = {dns_853}\n\
             pass out quick inet from any to 10.0.0.0/8 flags S/SA keep state\n\
             pass out quick inet from any to 172.16.0.0/12 flags S/SA keep state\n\
             pass out quick inet from any to 192.168.0.0/16 flags S/SA keep state\n\
             pass out quick inet6 from any to fe80::/10 flags S/SA keep state\n\
             pass out quick inet6 from any to fc00::/7 flags S/SA keep state\n\
             block drop out quick all\n"
        )
    }

    #[test]
    fn ruleset_places_all_allowances_before_final_block() {
        let rules = ruleset_with_options(Some("utun7"), true, true).expect("валидное имя адаптера");
        let lines: Vec<&str> = rules
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.trim().starts_with('#'))
            .collect();
        assert_eq!(
            lines.last().copied(),
            Some("block drop out quick all"),
            "в PF с модификатором quick запрет обязан стоять последним:\n{rules}"
        );
        assert!(lines.contains(&"pass quick on lo0 all no state"));
        assert!(lines.contains(&"pass in quick on utun7 all"));
        assert!(lines.contains(&"pass out quick on utun7 all"));
        assert!(lines.contains(&"pass out quick inet proto udp from any port 68 to any port 67"));
        assert!(lines.contains(&"pass out quick from any to 169.254.0.0/16"));
        assert!(lines.contains(&"pass out quick from any to any user root"));
        let dns_pos = lines
            .iter()
            .position(|l| {
                *l == "block drop out quick proto { tcp, udp } from any to any port { 53, 853 }"
            })
            .unwrap();
        let lan_pos = lines
            .iter()
            .position(|l| l.contains("192.168.0.0/16"))
            .unwrap();
        assert!(dns_pos < lan_pos);
        assert_eq!(
            lines.iter().filter(|l| l.starts_with("block ")).count(),
            2,
            "запрещающих правил должно быть ровно два: DNS/DoT и финальный block drop"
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
    fn parse_pf_token_and_split_handle_cr_line_endings() {
        let sample = "No ALTQ support in kernel\r\
                      ALTQ related functions disabled\r\
                      pf enabled\r\
                      Token : 14829304812930481\r\
                      ---PF-INFO---\r\
                      Status: Enabled for 0 days\r\
                      ---PF-MAIN---\r\
                      anchor \"com.umiray\" all\r\
                      ---PF-RULES---\r\
                      pass quick on lo0 all no state\r\
                      block drop out quick all";
        let (prefix, info, main, rules) = split_pf_check_output(sample);
        assert_eq!(
            parse_pf_token(&prefix).as_deref(),
            Some("14829304812930481")
        );
        assert!(info.contains("Status: Enabled"));
        assert_eq!(main.trim(), "anchor \"com.umiray\" all");
        assert_eq!(rules.lines().filter(|l| !l.trim().is_empty()).count(), 2);
        assert_eq!(parse_pf_token("pf already enabled\r"), None);
    }

    #[test]
    fn build_apply_script_is_valid_posix_sh_and_honors_flags() {
        let fresh = build_apply_script("'/tmp/main.conf'", "'/tmp/anchor.conf'", false, true);
        assert!(fresh.contains("/sbin/pfctl -nf '/tmp/main.conf'"));
        assert!(fresh.contains("/sbin/pfctl -nf '/tmp/anchor.conf'"));
        assert!(fresh.contains("had_anchor=0"));
        assert!(fresh.contains("/sbin/pfctl -Fs"));
        assert!(fresh.contains("---PF-MAIN---"));
        assert!(fresh.contains("/sbin/pfctl -E 2>&1"));

        let renew = build_apply_script("'/tmp/main.conf'", "'/tmp/anchor.conf'", true, false);
        assert!(!renew.contains("/sbin/pfctl -Fs"));
        assert!(renew.contains("Status: Enabled"));

        #[cfg(unix)]
        for script in [&fresh, &renew] {
            let status = std::process::Command::new("/bin/sh")
                .arg("-n")
                .arg("-c")
                .arg(script)
                .status()
                .expect("/bin/sh -n");
            assert!(status.success(), "невалидный POSIX shell:\n{script}");
        }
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

    #[test]
    fn ruleset_with_options_blocks_dns_before_lan_and_scopes_policies() {
        let mihomo = ruleset_with_options(Some("utun7"), true, true).unwrap();
        let dns_pos = mihomo
            .find("block drop out quick proto { tcp, udp } from any to any port { 53, 853 }")
            .unwrap();
        let lan_pos = mihomo.find("192.168.0.0/16").unwrap();
        let final_pos = mihomo.find("block drop out quick all").unwrap();
        assert!(dns_pos < lan_pos && lan_pos < final_pos);
        assert!(mihomo.contains("user root"));
        assert!(mihomo.contains("pass out quick on utun7 all"));

        let blocked = ruleset_with_options(None, false, true).unwrap();
        assert!(!blocked.contains("user root"));
        assert!(!blocked.contains("198.18.0.0/15"));
        assert!(!blocked.contains("pass in quick on"));
        assert!(blocked.contains("192.168.0.0/16"));

        let blocked_no_lan = ruleset_with_options(None, false, false).unwrap();
        assert!(!blocked_no_lan.contains("192.168.0.0/16"));
        assert!(!blocked_no_lan.contains("fe80::/10"));

        let connecting = ruleset_with_options(None, true, true).unwrap();
        assert!(connecting.contains("user root"));
        assert!(!connecting.contains("198.18.0.0/15"));
    }

    #[test]
    fn verify_pf_output_accepts_canonical_macos_pfctl_output() {
        let policy = mihomo_policy();

        let service_names = canonical_mihomo_rules(
            "user = 0",
            "pass quick on lo0 all no state",
            "domain",
            "domain-s",
        );
        assert!(
            verify_pf_output(PF_INFO_ON, PF_MAIN_WITH_ANCHOR, &service_names, &policy).verified
        );

        let numeric_ports = canonical_mihomo_rules(
            "user = root",
            "pass out quick on lo0 all flags S/SA keep state",
            "53",
            "853",
        );
        assert!(
            verify_pf_output(PF_INFO_ON, PF_MAIN_WITH_ANCHOR, &numeric_ports, &policy).verified
        );

        let raw_mihomo = ruleset_with_options(Some("utun7"), true, true).unwrap();
        assert!(verify_pf_output(PF_INFO_ON, PF_MAIN_WITH_ANCHOR, &raw_mihomo, &policy).verified);

        let blocked = Policy::blocked(true, false);
        let blocked_rules = ruleset_with_options(None, false, true).unwrap();
        assert!(
            verify_pf_output(PF_INFO_ON, PF_MAIN_WITH_ANCHOR, &blocked_rules, &blocked).verified
        );
    }

    #[test]
    fn verify_pf_output_rejects_broken_or_mismatched_rules() {
        let policy = mihomo_policy();
        let valid = canonical_mihomo_rules(
            "user = 0",
            "pass quick on lo0 all no state",
            "domain",
            "domain-s",
        );

        assert!(
            !verify_pf_output("Status: Disabled\n", PF_MAIN_WITH_ANCHOR, &valid, &policy).verified
        );
        assert!(
            !verify_pf_output(PF_INFO_ON, "anchor \"com.apple/*\" all\n", &valid, &policy).verified
        );

        // `domain-s` не должен засчитываться за `domain`.
        let missing_domain = valid.replace("port = domain\n", "");
        assert!(missing_domain.contains("port = domain-s"));
        assert!(
            !verify_pf_output(PF_INFO_ON, PF_MAIN_WITH_ANCHOR, &missing_domain, &policy).verified
        );

        // Блокировка DNS после LAN не защищает локальный DNS.
        let dns_after_lan = "pass quick on lo0 all no state\n\
            pass in quick on utun7 all flags S/SA keep state\n\
            pass out quick on utun7 all flags S/SA keep state\n\
            pass out quick inet from any to 198.18.0.0/15 flags S/SA keep state\n\
            pass out quick all user = 0 flags S/SA keep state\n\
            pass out quick inet from any to 10.0.0.0/8 flags S/SA keep state\n\
            pass out quick inet from any to 172.16.0.0/12 flags S/SA keep state\n\
            pass out quick inet from any to 192.168.0.0/16 flags S/SA keep state\n\
            pass out quick inet6 from any to fe80::/10 flags S/SA keep state\n\
            pass out quick inet6 from any to fc00::/7 flags S/SA keep state\n\
            block drop out quick proto tcp from any to any port = domain\n\
            block drop out quick proto tcp from any to any port = domain-s\n\
            block drop out quick proto udp from any to any port = domain\n\
            block drop out quick proto udp from any to any port = domain-s\n\
            block drop out quick all\n";
        assert!(
            !verify_pf_output(PF_INFO_ON, PF_MAIN_WITH_ANCHOR, dns_after_lan, &policy).verified
        );

        // Финальный запрет не последний.
        let trailing_pass = format!("{valid}pass out quick from any to any\n");
        assert!(
            !verify_pf_output(PF_INFO_ON, PF_MAIN_WITH_ANCHOR, &trailing_pass, &policy).verified
        );

        // `user = 0` в Blocked и отсутствие `user = 0` в Connecting.
        let blocked = Policy::blocked(true, false);
        assert!(!verify_pf_output(PF_INFO_ON, PF_MAIN_WITH_ANCHOR, &valid, &blocked).verified);
        let connecting = Policy {
            kind: PolicyKind::Connecting {
                core: "/usr/local/bin/mihomo".into(),
                mark: None,
            },
            allow_lan: true,
            allow_qd_nodes: false,
            service_cgroup: None,
        };
        let blocked_rules = ruleset_with_options(None, false, true).unwrap();
        assert!(
            !verify_pf_output(PF_INFO_ON, PF_MAIN_WITH_ANCHOR, &blocked_rules, &connecting)
                .verified
        );

        // Голый `utun` или отсутствие `pass in quick on utun7`.
        let bare_utun = valid.replace("on utun7", "on utun");
        assert!(!verify_pf_output(PF_INFO_ON, PF_MAIN_WITH_ANCHOR, &bare_utun, &policy).verified);
        let missing_in = valid.replace("pass in quick on utun7 all flags S/SA keep state\n", "");
        assert!(!verify_pf_output(PF_INFO_ON, PF_MAIN_WITH_ANCHOR, &missing_in, &policy).verified);

        // Оставшиеся правила адаптера или сети туннеля в Blocked.
        let stale_tun = blocked_rules.replace(
            "pass quick on lo0 all no state\n",
            "pass quick on lo0 all no state\npass out quick from any to 198.18.0.0/15\n",
        );
        assert!(!verify_pf_output(PF_INFO_ON, PF_MAIN_WITH_ANCHOR, &stale_tun, &blocked).verified);
        let stale_iface = blocked_rules.replace(
            "pass quick on lo0 all no state\n",
            "pass quick on lo0 all no state\npass in quick on utun7 all\n",
        );
        assert!(
            !verify_pf_output(PF_INFO_ON, PF_MAIN_WITH_ANCHOR, &stale_iface, &blocked).verified
        );

        // Несоответствие LAN.
        assert!(
            !verify_pf_output(
                PF_INFO_ON,
                PF_MAIN_WITH_ANCHOR,
                &blocked_rules,
                &Policy::blocked(false, false)
            )
            .verified
        );
        let missing_lan = blocked_rules.replace("pass out quick from any to fc00::/7\n", "");
        assert!(
            !verify_pf_output(PF_INFO_ON, PF_MAIN_WITH_ANCHOR, &missing_lan, &blocked).verified
        );
    }
}
