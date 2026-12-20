//! Постоянный Kill switch (D-073, D-207): собственная независимая политика ОС.
//!
//! В новой модели (D-207) включённый Kill Switch блокирует выход в интернет постоянно —
//! без ядра, при ручном отключении VPN, при аварии, смене ядер, полном выходе из приложения
//! и после перезагрузки (на Linux через `systemd` + `nftables`). Единственное штатное
//! действие, возвращающее свободный интернет, — явное выключение Kill Switch.
//!
//! Уровни политики:
//! - `Blocked` — минимальные разрешения (loopback, DHCP/NDP, опционально LAN без DNS 53/853);
//! - `Connecting` / `Transition` — плюс исходящие только доверенного ядра (метка / бинарь);
//! - `Mihomo` — плюс адаптер TUN и сеть туннеля `198.18.0.0/15`;
//! - `Qd` — на Linux плюс `qd0`, метка `0x5d71` и (по настройке) TCP `!= 53` к подтверждённым
//!   адресам нод из таблицы маршрутизации `qd`.
//!
//! На Windows (брандмауэр) явное правило `Block` сильнее `Allow`, поэтому порты 53/853
//! исключаются из правила `LocalSubnet` диапазонами портов, а не глобальным запретом.
//! Непрерывный Kill Switch для QD на Windows остаётся выключенным до отдельной реализации WFP.
//!
//! На macOS — якорь PF `com.umiray` (D-196) с `pfctl -E`/`-X`.

#[cfg(any(target_os = "macos", test))]
#[path = "macos/killswitch.rs"]
mod macos;

use serde::{Deserialize, Serialize};

#[cfg(windows)]
use crate::error::AppError;
use crate::error::Result;

/// Метка, которой mihomo/miray помечает свои исходящие (`routing-mark`), — по ней
/// запрет его и выпускает. Нужна только на Linux: nftables не умеют разрешать по пути
/// к бинарю, как брандмауэр Windows. Ставит её сборка конфига в TUN.
pub const CORE_MARK: Option<u32> = if cfg!(target_os = "linux") {
    Some(6666)
} else {
    None
};

/// Метка `SO_MARK` (0x5d71 = 23921), которой `qd-client` помечает все исходящие сокеты
/// к серверу и прямые потоки на Linux.
pub const QD_MARK: Option<u32> = if cfg!(target_os = "linux") {
    Some(0x5d71)
} else {
    None
};

/// Имя TUN-адаптера `qd-client` на Linux. На Windows `qd` работает через WinDivert без
/// виртуального адаптера, поэтому постоянного имени интерфейса там нет.
pub const QD_DEVICE: Option<&str> = if cfg!(target_os = "linux") {
    Some("qd0")
} else {
    None
};

fn default_true() -> bool {
    true
}

/// Подтверждённое состояние защиты (D-207). Живёт в одном владельце (`app::killswitch`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ProtectionState {
    #[default]
    Disabled,
    Applying,
    Blocked,
    Connecting,
    Protected,
    Switching,
    Recovering,
    Degraded,
    Unsupported,
}

/// Профиль сетевых разрешений, независимый от конкретной ОС (D-207).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum PolicyKind {
    Blocked,
    Connecting {
        core: String,
        #[serde(default)]
        mark: Option<u32>,
    },
    Mihomo {
        core: String,
        device: String,
        #[serde(default)]
        mark: Option<u32>,
    },
    Qd {
        core: String,
        device: String,
        #[serde(default)]
        mark: Option<u32>,
    },
    Transition {
        core: String,
        #[serde(default)]
        mark: Option<u32>,
    },
}

/// Полная политика Kill Switch, передаваемая в бэкенд ОС.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Policy {
    pub kind: PolicyKind,
    #[serde(default = "default_true")]
    pub allow_lan: bool,
    #[serde(default = "default_true")]
    pub allow_qd_nodes: bool,
    /// Временная cgroup v2 изолированного служебного воркера Linux (T-215):
    /// допускается только в `Blocked` / `Connecting` и никогда в загрузочной политике.
    #[serde(default)]
    pub service_cgroup: Option<String>,
}

impl Policy {
    pub fn blocked(allow_lan: bool, allow_qd_nodes: bool) -> Self {
        Self {
            kind: PolicyKind::Blocked,
            allow_lan,
            allow_qd_nodes,
            service_cgroup: None,
        }
    }

    pub fn blocked_with_service(
        allow_lan: bool,
        allow_qd_nodes: bool,
        service_cgroup: Option<String>,
    ) -> Self {
        Self {
            kind: PolicyKind::Blocked,
            allow_lan,
            allow_qd_nodes,
            service_cgroup,
        }
    }

    #[cfg(target_os = "linux")]
    pub fn kind_name(&self) -> &'static str {
        match self.kind {
            PolicyKind::Blocked => "blocked",
            PolicyKind::Connecting { .. } => "connecting",
            PolicyKind::Mihomo { .. } => "mihomo",
            PolicyKind::Qd { .. } => "qd",
            PolicyKind::Transition { .. } => "transition",
        }
    }

    #[cfg(any(windows, test))]
    pub fn core(&self) -> &str {
        match &self.kind {
            PolicyKind::Blocked => "",
            PolicyKind::Connecting { core, .. }
            | PolicyKind::Mihomo { core, .. }
            | PolicyKind::Qd { core, .. }
            | PolicyKind::Transition { core, .. } => core.as_str(),
        }
    }

    #[cfg(target_os = "linux")]
    pub fn device(&self) -> &str {
        match &self.kind {
            PolicyKind::Mihomo { device, .. } | PolicyKind::Qd { device, .. } => device.as_str(),
            PolicyKind::Blocked | PolicyKind::Connecting { .. } | PolicyKind::Transition { .. } => {
                ""
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub fn mark(&self) -> Option<u32> {
        match self.kind {
            PolicyKind::Blocked => None,
            PolicyKind::Connecting { mark, .. }
            | PolicyKind::Mihomo { mark, .. }
            | PolicyKind::Qd { mark, .. }
            | PolicyKind::Transition { mark, .. } => mark,
        }
    }
}

/// Результат живой проверки правил в ОС (никогда не выводится из базы настроек).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyOutcome {
    pub verified: bool,
    pub reboot_persistent: bool,
    pub detail: Option<String>,
}

#[cfg(any(windows, test))]
/// Общее начало имён наших правил. По нему же они и удаляются — в том числе оставшиеся
/// от прошлой жизни клиента, снимок которой потерян.
const PREFIX: &str = if cfg!(debug_assertions) {
    "umiray-dev killswitch"
} else {
    "umiray killswitch"
};

#[cfg(any(windows, test))]
/// Адреса самого туннеля. Ядро раздаёт их своему адаптеру, и трафик к ним обязан ходить
/// даже когда всё остальное закрыто.
const TUN_NET: &str = "198.18.0.0/15";

#[cfg(any(windows, test))]
/// Диапазоны портов без DNS (53) и DoT (853) для правила `LocalSubnet` на Windows (массив PowerShell).
const LAN_NON_DNS_PORTS: &str = "@('1-52','54-852','854-65535')";

#[cfg(any(windows, test))]
/// Чем брандмауэр отвечает на «что у тебя стоит», пока никто ничего не настраивал.
/// **Не `Allow`**: у исходящего по умолчанию значение `NotConfigured`, и вернуть вместо него
/// `Allow` значило бы сделать явно настроенным то, что настроено не было.
const FACTORY: &str = "NotConfigured";

/// Что стояло в брандмауэре до нас: по профилю на строку, `Allow` или `Block`.
///
/// Хранится отдельно от фактического состояния защиты: наличие снимка **не** означает,
/// что брандмауэр действительно применяет правила (D-207).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Backup {
    #[serde(default)]
    pub profiles: Vec<Profile>,
    /// Поле прошлых сборок для совместимости чтения.
    #[serde(default)]
    pub allowed: Option<Allowed>,
    /// Последняя применённая политика (для восстановления при обновлении/сбое).
    #[serde(default)]
    pub policy: Option<Policy>,
}

/// Устаревшая форма разрешений (читается при миграции старых снимков).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Allowed {
    pub core: String,
    pub device: String,
    #[serde(default)]
    pub mark: Option<u32>,
}

/// Профиль брандмауэра, каким он был до нас.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub name: String,
    pub enabled: String,
    /// `NotConfigured` · `Allow` · `Block`.
    pub action: String,
}

#[cfg(windows)]
fn powershell(script: &str) -> Result<String> {
    use std::os::windows::process::CommandExt;
    const NO_WINDOW: u32 = 0x0800_0000;

    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(NO_WINDOW)
        .output()
        .map_err(|why| AppError::io(format!("Не удалось вызвать PowerShell: {why}")))?;
    if !out.status.success() {
        return Err(AppError::io(format!(
            "Брандмауэр не принял команду: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub struct Firewall;

impl Firewall {
    /// Состояние профилей брандмауэра.
    pub fn profiles() -> Result<Vec<Profile>> {
        #[cfg(windows)]
        {
            read_profiles()
        }
        #[cfg(target_os = "macos")]
        {
            macos::profiles()
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            Ok(Vec::new())
        }
    }

    /// Можно ли проверить состояние правил без всплывающего окна пароля (для фонового контроля).
    pub fn can_verify_without_prompt() -> bool {
        #[cfg(target_os = "linux")]
        {
            crate::system::helper::is_root()
                || crate::system::broker::is_ready()
                || crate::system::helper::Helper::passwordless_enabled()
        }
        #[cfg(windows)]
        {
            true
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            false
        }
    }

    /// Сбросить кэш подтверждённой политики (актуально для macOS PF).
    pub fn invalidate_verify_cache() {
        #[cfg(target_os = "macos")]
        macos::invalidate_verify_cache();
    }

    /// Применить (или атомарно заменить) политику Kill Switch без снятия блокировки.
    pub fn apply(policy: &Policy) -> Result<()> {
        #[cfg(windows)]
        {
            if !crate::system::elevation::Elevation::is_elevated() {
                return Err(AppError::NeedsElevation {
                    message: "Для управления Kill Switch нужны права администратора — перезапустите приложение.".into(),
                });
            }
            powershell(&renew_script_for_policy(policy))?;
        }
        #[cfg(target_os = "linux")]
        linux_apply(policy)?;
        #[cfg(target_os = "macos")]
        macos::apply_policy(policy)?;
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        let _ = policy;
        Ok(())
    }

    /// Живая проверка фактического состояния правил ОС относительно ожидаемой `policy`.
    pub fn verify(policy: &Policy) -> Result<VerifyOutcome> {
        #[cfg(windows)]
        {
            verify_windows(policy)
        }
        #[cfg(target_os = "linux")]
        {
            linux_verify(policy)
        }
        #[cfg(target_os = "macos")]
        {
            macos::verify_policy(policy)
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = policy;
            Ok(VerifyOutcome {
                verified: false,
                reboot_persistent: false,
                detail: Some("Платформа не поддерживает проверку Kill Switch".into()),
            })
        }
    }

    /// Снять собственную блокировку, отключить автозагрузку защиты (Linux) и проверить снятие.
    pub fn release(previous: &Backup) -> Result<()> {
        #[cfg(windows)]
        {
            if !crate::system::elevation::Elevation::is_elevated() {
                return Err(AppError::NeedsElevation {
                    message: "Для управления Kill Switch нужны права администратора — перезапустите приложение.".into(),
                });
            }
            let restore = restore_script(previous);
            powershell(&format!(
                "$ErrorActionPreference='Stop'
         {restore}
         Get-NetFirewallRule -DisplayName '{PREFIX}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"
            ))?;
        }
        #[cfg(target_os = "linux")]
        {
            let _ = previous;
            crate::system::helper::Helper::run(&["killswitch", "release"])?;
        }
        #[cfg(target_os = "macos")]
        macos::release(previous)?;
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        let _ = previous;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn linux_spec(policy: &Policy) -> (String, String, String, String, String, String) {
    let kind = policy.kind_name().to_string();
    let device = if policy.device().is_empty() {
        "-".to_string()
    } else {
        policy.device().to_string()
    };
    let mark = policy.mark().unwrap_or(0).to_string();
    let lan = if policy.allow_lan { "1" } else { "0" }.to_string();
    let qd_nodes = if policy.allow_qd_nodes { "1" } else { "0" }.to_string();
    let service_cg = policy
        .service_cgroup
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("-")
        .to_string();
    (kind, device, mark, lan, qd_nodes, service_cg)
}

#[cfg(target_os = "linux")]
fn linux_apply(policy: &Policy) -> Result<()> {
    let (kind, device, mark, lan, qd_nodes, service_cg) = linux_spec(policy);
    crate::system::helper::Helper::run(&[
        "killswitch",
        "apply",
        &kind,
        &device,
        &mark,
        &lan,
        &qd_nodes,
        &service_cg,
    ])
}

#[cfg(target_os = "linux")]
fn linux_verify(policy: &Policy) -> Result<VerifyOutcome> {
    let (kind, device, mark, lan, qd_nodes, service_cg) = linux_spec(policy);
    match crate::system::helper::Helper::run_output(&[
        "killswitch",
        "verify",
        &kind,
        &device,
        &mark,
        &lan,
        &qd_nodes,
        &service_cg,
    ]) {
        Ok(out) => {
            let reboot_persistent = out.lines().any(|line| line.trim() == "boot=1");
            Ok(VerifyOutcome {
                verified: true,
                reboot_persistent,
                detail: None,
            })
        }
        Err(why) => Ok(VerifyOutcome {
            verified: false,
            reboot_persistent: false,
            detail: Some(why.to_string()),
        }),
    }
}

#[cfg(windows)]
fn read_profiles() -> Result<Vec<Profile>> {
    let raw = powershell(
        "Get-NetFirewallProfile -All | ForEach-Object { \
         \"$($_.Name)=$($_.Enabled)=$($_.DefaultOutboundAction)\" }",
    )?;
    let profiles = parse_windows_profiles(&raw);
    if profiles.is_empty() {
        return Err(AppError::io(
            "Брандмауэр не назвал ни одного профиля".to_string(),
        ));
    }
    Ok(profiles)
}

#[cfg(any(windows, test))]
fn parse_windows_profiles(raw: &str) -> Vec<Profile> {
    raw.lines()
        .filter_map(|line| {
            let mut parts = line.trim().split('=');
            Some(Profile {
                name: parts.next()?.to_string(),
                enabled: parts.next()?.to_string(),
                action: parts.next()?.to_string(),
            })
        })
        .collect()
}

#[cfg(windows)]
fn verify_windows(policy: &Policy) -> Result<VerifyOutcome> {
    let out = powershell(&format!(
        "$p = Get-NetFirewallProfile -All | ForEach-Object {{ \"$($_.Name)=$($_.Enabled)=$($_.DefaultOutboundAction)\" }}; \
         $r = Get-NetFirewallRule -DisplayName '{PREFIX}*' -ErrorAction SilentlyContinue | Where-Object {{ $_.Enabled -eq 'True' }} | ForEach-Object {{ $_.DisplayName }}; \
         '---PROFILES---'; $p; '---RULES---'; $r"
    ))?;
    let (profiles_raw, rules_raw) = out.split_once("---RULES---").unwrap_or((&out, ""));
    let profiles_raw = profiles_raw.replace("---PROFILES---", "");
    Ok(verify_windows_output(&profiles_raw, rules_raw, policy))
}

#[cfg(any(windows, test))]
pub(crate) fn verify_windows_output(
    profiles_raw: &str,
    rules_raw: &str,
    policy: &Policy,
) -> VerifyOutcome {
    let profiles = parse_windows_profiles(profiles_raw);
    if profiles.is_empty() {
        return VerifyOutcome {
            verified: false,
            reboot_persistent: false,
            detail: Some("Брандмауэр Windows не вернул профили".into()),
        };
    }
    for profile in &profiles {
        if !profile.enabled.eq_ignore_ascii_case("true")
            || !profile.action.eq_ignore_ascii_case("block")
        {
            return VerifyOutcome {
                verified: false,
                reboot_persistent: false,
                detail: Some(format!(
                    "Профиль {} не блокирует выход ({}/{})",
                    profile.name, profile.enabled, profile.action
                )),
            };
        }
    }
    let rules: Vec<&str> = rules_raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let has = |suffix: &str| {
        let full = format!("{PREFIX}: {suffix}");
        rules.iter().any(|name| *name == full)
    };
    if !has("dhcp4") || !has("dhcp6") {
        return VerifyOutcome {
            verified: false,
            reboot_persistent: false,
            detail: Some("Отсутствуют правила DHCP в брандмауэре Windows".into()),
        };
    }
    let need_core = !matches!(policy.kind, PolicyKind::Blocked);
    let need_tun = matches!(policy.kind, PolicyKind::Mihomo { .. });
    if has("ядро") != need_core {
        return VerifyOutcome {
            verified: false,
            reboot_persistent: false,
            detail: Some("Правило процесса ядра не соответствует политике".into()),
        };
    }
    if has("туннель") != need_tun || has("сеть туннеля") != need_tun {
        return VerifyOutcome {
            verified: false,
            reboot_persistent: false,
            detail: Some("Правила адаптера туннеля не соответствуют политике".into()),
        };
    }
    let lan_rules = [
        has("локальная сеть tcp"),
        has("локальная сеть udp"),
        has("локальная сеть icmp4"),
        has("локальная сеть icmp6"),
    ];
    let lan_ok = if policy.allow_lan {
        lan_rules.iter().all(|present| *present)
    } else {
        lan_rules.iter().all(|present| !*present) && !has("локальная сеть")
    };
    if !lan_ok {
        return VerifyOutcome {
            verified: false,
            reboot_persistent: false,
            detail: Some("Правила локальной сети не соответствуют настройке".into()),
        };
    }
    VerifyOutcome {
        verified: true,
        // Брандмауэр Windows сохраняет DefaultOutboundAction=Block между перезагрузками,
        // но полноценная ранняя WFP-защита для QD ещё не реализована (Этап 13).
        reboot_persistent: true,
        detail: None,
    }
}

/// Текст PowerShell для применения любой политики `Policy`.
///
/// Порядок обязателен: сначала разрешения, потом `DefaultOutboundAction Block`.
/// Глобальное правило `Block` на порт 53 не ставим: в брандмауэре Windows запрет
/// сильнее разрешения и перекрыл бы само ядро и TUN-адаптер. Вместо этого локальная сеть
/// разрешается только на портах вне 53 и 853.
#[cfg(any(windows, test))]
fn script_for_policy(policy: &Policy) -> String {
    let mut lines = vec!["$ErrorActionPreference='Stop'".to_string()];

    // Служебный DHCP IPv4/IPv6 для поддержания линков без доступа в интернет.
    lines.push(format!(
        "New-NetFirewallRule -DisplayName '{PREFIX}: dhcp4' -Direction Outbound -Action Allow -Protocol UDP -LocalPort 68 -RemotePort 67 | Out-Null"
    ));
    lines.push(format!(
        "New-NetFirewallRule -DisplayName '{PREFIX}: dhcp6' -Direction Outbound -Action Allow -Protocol UDP -LocalPort 546 -RemotePort 547 -RemoteAddress ff02::1:2 | Out-Null"
    ));

    if !matches!(policy.kind, PolicyKind::Blocked) {
        let core = policy.core().replace('\'', "''");
        lines.push(format!(
            "New-NetFirewallRule -DisplayName '{PREFIX}: ядро' -Direction Outbound -Action Allow -Program '{core}' | Out-Null"
        ));
    }

    if let PolicyKind::Mihomo { device, .. } = &policy.kind {
        let device = device.replace('\'', "''");
        if !device.is_empty() {
            lines.push(format!(
                "New-NetFirewallRule -DisplayName '{PREFIX}: туннель' -Direction Outbound -Action Allow -InterfaceAlias '{device}' | Out-Null"
            ));
            lines.push(format!(
                "New-NetFirewallRule -DisplayName '{PREFIX}: сеть туннеля' -Direction Outbound -Action Allow -RemoteAddress '{TUN_NET}' | Out-Null"
            ));
        }
    }

    if policy.allow_lan {
        lines.push(format!(
            "New-NetFirewallRule -DisplayName '{PREFIX}: локальная сеть tcp' -Direction Outbound -Action Allow -Protocol TCP -RemotePort {LAN_NON_DNS_PORTS} -RemoteAddress LocalSubnet | Out-Null"
        ));
        lines.push(format!(
            "New-NetFirewallRule -DisplayName '{PREFIX}: локальная сеть udp' -Direction Outbound -Action Allow -Protocol UDP -RemotePort {LAN_NON_DNS_PORTS} -RemoteAddress LocalSubnet | Out-Null"
        ));
        lines.push(format!(
            "New-NetFirewallRule -DisplayName '{PREFIX}: локальная сеть icmp4' -Direction Outbound -Action Allow -Protocol ICMPv4 -RemoteAddress LocalSubnet | Out-Null"
        ));
        lines.push(format!(
            "New-NetFirewallRule -DisplayName '{PREFIX}: локальная сеть icmp6' -Direction Outbound -Action Allow -Protocol ICMPv6 -RemoteAddress LocalSubnet | Out-Null"
        ));
    }

    lines
        .push("Set-NetFirewallProfile -All -Enabled True -DefaultOutboundAction Block".to_string());
    lines.join("\n         ")
}

/// Замена разрешений без окна свободного выхода: старые правила запоминаются,
/// новые ставятся, запрет профиля подтверждается, затем старые удаляются.
#[cfg(any(windows, test))]
fn renew_script_for_policy(policy: &Policy) -> String {
    format!(
        "$old = @(Get-NetFirewallRule -DisplayName '{PREFIX}*' -ErrorAction SilentlyContinue)
         {}
         $old | Remove-NetFirewallRule",
        script_for_policy(policy)
    )
}

#[cfg(any(windows, test))]
pub(crate) fn restore_script(previous: &Backup) -> String {
    let profiles = previous
        .profiles
        .iter()
        .map(|profile| {
            let Profile {
                name,
                enabled,
                action,
            } = profile;
            format!(
                "Set-NetFirewallProfile -Name {name} -Enabled {enabled} \
                 -DefaultOutboundAction {action}"
            )
        })
        .collect::<Vec<_>>()
        .join("\n         ");
    if profiles.is_empty() {
        format!("Set-NetFirewallProfile -All -DefaultOutboundAction {FACTORY}")
    } else {
        profiles
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_backup_still_reads_and_means_factory_default() {
        let empty: Backup = serde_json::from_str("{}").expect("снимок без профилей — тоже снимок");
        assert!(empty.profiles.is_empty());
        assert!(empty.policy.is_none());
        assert_eq!(FACTORY, "NotConfigured");
    }

    #[test]
    fn blocked_windows_script_has_no_core_or_tunnel_allowances() {
        let out = script_for_policy(&Policy::blocked(true, true));
        assert!(!out.contains("-Program"));
        assert!(!out.contains("-InterfaceAlias"));
        assert!(!out.contains(TUN_NET));
        assert!(out.contains("-LocalPort 68 -RemotePort 67"));
        assert!(out.contains(&format!("-RemotePort {LAN_NON_DNS_PORTS}")));
        assert!(!out.contains(&format!("-RemotePort '{LAN_NON_DNS_PORTS}'")));
        assert!(!out.contains("-Action Block"));
        assert!(out.contains("-Enabled True -DefaultOutboundAction Block"));

        let no_lan = script_for_policy(&Policy::blocked(false, true));
        assert!(!no_lan.contains("LocalSubnet"));
    }

    #[test]
    fn mihomo_windows_script_allows_core_tunnel_dhcp_and_scoped_lan() {
        let policy = Policy {
            kind: PolicyKind::Mihomo {
                core: r"C:\umiray\mihomo.exe".into(),
                device: "Meta".into(),
                mark: None,
            },
            allow_lan: true,
            allow_qd_nodes: true,
            service_cgroup: None,
        };
        let out = script_for_policy(&policy);
        assert!(out.contains(r"-Program 'C:\umiray\mihomo.exe'"));
        assert!(out.contains("-InterfaceAlias 'Meta'"));
        assert!(out.contains(TUN_NET));
        assert!(out.contains(LAN_NON_DNS_PORTS));
        assert!(out.contains("-Enabled True -DefaultOutboundAction Block"));
        assert!(out.rfind("-Action Allow") < out.find("-DefaultOutboundAction Block"));
    }

    #[test]
    fn transition_windows_script_allows_only_target_core_dhcp_and_lan() {
        let policy = Policy {
            kind: PolicyKind::Transition {
                core: r"C:\umiray\qd.exe".into(),
                mark: None,
            },
            allow_lan: true,
            allow_qd_nodes: false,
            service_cgroup: None,
        };
        let out = script_for_policy(&policy);
        assert!(out.contains(r"-Program 'C:\umiray\qd.exe'"));
        assert!(!out.contains("-InterfaceAlias"));
        assert!(!out.contains(TUN_NET));
        assert!(out.rfind("-Action Allow") < out.find("-DefaultOutboundAction Block"));
    }

    #[test]
    fn a_quote_in_the_device_name_cannot_break_out_of_the_script() {
        let policy = Policy {
            kind: PolicyKind::Mihomo {
                core: r"C:\core.exe".into(),
                device: r"Meta'; Remove-Item C:\ -Recurse; '".into(),
                mark: None,
            },
            allow_lan: true,
            allow_qd_nodes: false,
            service_cgroup: None,
        };
        let out = script_for_policy(&policy);
        assert!(!out.contains("'Meta'; Remove"));
        assert_eq!(out.matches('\'').count() % 2, 0);
    }

    #[test]
    fn the_renewal_puts_new_allowances_before_removing_the_old() {
        let policy = Policy {
            kind: PolicyKind::Mihomo {
                core: r"C:\umiray\mihomo.exe".into(),
                device: "umiray".into(),
                mark: None,
            },
            allow_lan: true,
            allow_qd_nodes: false,
            service_cgroup: None,
        };
        let out = renew_script_for_policy(&policy);
        let remembered = out.find("$old = @(Get-NetFirewallRule").unwrap();
        let first = out.find("New-NetFirewallRule").unwrap();
        let removed = out.find("$old | Remove-NetFirewallRule").unwrap();
        assert!(remembered < first && out.rfind("New-NetFirewallRule") < Some(removed));
        assert!(!out.contains("NotConfigured"));
    }

    #[test]
    fn verify_windows_output_checks_profiles_and_stale_rules() {
        let profiles = "Domain=True=Block\nPrivate=True=Block\nPublic=True=Block\n";
        let blocked_rules = format!(
            "{PREFIX}: dhcp4\n{PREFIX}: dhcp6\n{PREFIX}: локальная сеть tcp\n{PREFIX}: локальная сеть udp\n{PREFIX}: локальная сеть icmp4\n{PREFIX}: локальная сеть icmp6\n"
        );
        assert!(
            verify_windows_output(profiles, &blocked_rules, &Policy::blocked(true, true)).verified
        );
        let partial_lan = format!(
            "{PREFIX}: dhcp4\n{PREFIX}: dhcp6\n{PREFIX}: локальная сеть tcp\n{PREFIX}: локальная сеть udp\n"
        );
        assert!(
            !verify_windows_output(profiles, &partial_lan, &Policy::blocked(true, true)).verified
        );
        assert!(
            !verify_windows_output(profiles, &blocked_rules, &Policy::blocked(false, true))
                .verified
        );
        let stale = format!("{blocked_rules}{PREFIX}: ядро\n");
        assert!(!verify_windows_output(profiles, &stale, &Policy::blocked(true, true)).verified);
        let off = "Domain=False=Block\nPrivate=True=Block\n";
        assert!(!verify_windows_output(off, &blocked_rules, &Policy::blocked(true, true)).verified);
    }

    #[test]
    fn the_restore_gives_back_both_halves_of_every_profile() {
        let backup = Backup {
            profiles: vec![
                Profile {
                    name: "Domain".into(),
                    enabled: "False".into(),
                    action: "NotConfigured".into(),
                },
                Profile {
                    name: "Public".into(),
                    enabled: "True".into(),
                    action: "Block".into(),
                },
            ],
            allowed: None,
            policy: None,
        };
        let out = restore_script(&backup);
        assert!(out.contains("-Name Domain -Enabled False -DefaultOutboundAction NotConfigured"));
        assert!(out.contains("-Name Public -Enabled True -DefaultOutboundAction Block"));
    }

    #[test]
    fn a_lost_backup_lifts_the_block_and_nothing_else() {
        let out = restore_script(&Backup::default());
        assert!(out.contains(FACTORY));
        assert!(!out.contains("-Enabled"));
    }
}
