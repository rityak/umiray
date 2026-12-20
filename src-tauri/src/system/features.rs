//! Что эта ОС умеет хорошо (D-174, D-196). Окно прячет всё, чего нет в списке, — одним хуком,
//! а не ветками по имени системы.
//!
//! Возможность, которую здесь нельзя сделать хорошо и которая не кор, не делается
//! наполовину, а выключается. Новая возможность — строка в `Feature` и строка в `supported`.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Feature {
    /// Второе ядро qd (QuicDiver): Windows (WinDivert) и Linux amd64 (TUN + nftables).
    Qd,
    /// Форк ядра miray выпускается только для Windows и Linux.
    MirayCore,
    /// «Всегда от администратора» — задача планировщика (D-087).
    AlwaysAdmin,
    /// Отдельное правило polkit только для системного пакета (D-206).
    #[cfg(target_os = "linux")]
    PermanentPolkit,
    /// Прописать адрес ядра системе (D-047).
    SystemProxy,
    /// Запрет выхода мимо туннеля (D-073).
    KillSwitch,
    /// Постоянный Kill Switch для qd (Linux: TUN `qd0` + `SO_MARK` в nftables).
    #[cfg(target_os = "linux")]
    QdKillSwitch,
    /// Изолированный служебный доступ umiray при включённом Kill Switch без туннеля (Linux, T-217).
    #[cfg(target_os = "linux")]
    KillSwitchServiceTraffic,
    /// Замер задержки ICMP-эхом и запасной ICMP (D-069).
    IcmpPing,
    /// Подбор MTU мастером (S-031).
    MtuProbe,
    /// Автозапуск при входе (D-049).
    Autostart,
    /// Обновление клиента из окна (D-149). На Linux — через dpkg, rpm или pacman (D-173, D-197).
    SelfUpdate,
}

pub struct Features;

impl Features {
    pub fn supported() -> Vec<Feature> {
        let mut features = vec![Feature::Autostart];
        if !cfg!(target_os = "macos") {
            features.push(Feature::MirayCore);
        }
        if cfg!(target_os = "macos") {
            features.extend([
                Feature::KillSwitch,
                Feature::IcmpPing,
                Feature::MtuProbe,
                Feature::SelfUpdate,
            ]);
        }
        if cfg!(windows) {
            features.extend([
                Feature::Qd,
                Feature::AlwaysAdmin,
                Feature::IcmpPing,
                Feature::MtuProbe,
                Feature::KillSwitch,
                Feature::SelfUpdate,
            ]);
        }
        #[cfg(target_os = "linux")]
        {
            use crate::system::helper::{tool, Helper};
            if Helper::available() {
                features.push(Feature::AlwaysAdmin);
                if Helper::can_manage_passwordless() {
                    features.push(Feature::PermanentPolkit);
                }
            }
            if cfg!(target_arch = "x86_64") {
                features.push(Feature::Qd);
            }
            if tool("nft").is_some() {
                features.push(Feature::KillSwitch);
                features.push(Feature::KillSwitchServiceTraffic);
                if cfg!(target_arch = "x86_64") {
                    features.push(Feature::QdKillSwitch);
                }
            }
            if crate::system::install::Installation::can_self_update() {
                features.push(Feature::SelfUpdate);
            }
        }
        if crate::system::sysproxy::ProxySetting::supported() {
            features.push(Feature::SystemProxy);
        }
        features
    }

    pub fn has(feature: Feature) -> bool {
        Features::supported().contains(&feature)
    }
}
