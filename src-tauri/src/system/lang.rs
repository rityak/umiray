//! Interface language: Russian when a Russian keyboard layout is installed, English
//! otherwise.
//!
//! The layout list rather than the display language: plenty of Russian speakers run an
//! English Windows, but nobody who does not type Russian keeps its layout around.

/// Primary language id of Russian (`LANG_RUSSIAN`), the low byte of a layout's language.
#[cfg(windows)]
const LANG_RUSSIAN: u16 = 0x19;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    En,
    Ru,
}

impl Lang {
    #[cfg(windows)]
    pub fn detect() -> Lang {
        if layouts().into_iter().any(is_russian) {
            Lang::Ru
        } else {
            Lang::En
        }
    }

    #[cfg(target_os = "macos")]
    pub fn detect() -> Lang {
        let said = |args: &[&str]| {
            std::process::Command::new("/usr/bin/defaults")
                .args(args)
                .output()
                .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
                .unwrap_or_default()
        };
        let inputs = said(&["read", "com.apple.HIToolbox", "AppleEnabledInputSources"]);
        let history = said(&["read", "NSGlobalDomain", "AppleInputSourceHistory"]);
        let languages = said(&["read", "NSGlobalDomain", "AppleLanguages"]);
        if [inputs, history, languages]
            .iter()
            .any(|text| text.contains("Russian") || text.contains("ru_RU") || text.contains("\"ru"))
        {
            Lang::Ru
        } else {
            Lang::En
        }
    }

    /// Linux: раскладки рабочего стола (GNOME, KDE), системные (`localectl`) и язык сеанса.
    #[cfg(target_os = "linux")]
    pub fn detect() -> Lang {
        let locale = ["LC_ALL", "LC_MESSAGES", "LANG"]
            .iter()
            .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
            .unwrap_or_default();
        let said = |program: &str, args: &[&str]| {
            std::process::Command::new(program)
                .args(args)
                .output()
                .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
                .unwrap_or_default()
        };
        let gnome = said(
            "gsettings",
            &["get", "org.gnome.desktop.input-sources", "sources"],
        );
        let kde = read_kde_kxkbrc();
        let system = said("localectl", &["status"]);
        if russian_unix(&locale, &gnome, &kde, &system) {
            Lang::Ru
        } else {
            Lang::En
        }
    }
}

#[cfg(target_os = "linux")]
fn read_kde_kxkbrc() -> String {
    let config_dir = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|home| std::path::PathBuf::from(home).join(".config"))
        });
    let Some(path) = config_dir.map(|dir| dir.join("kxkbrc")) else {
        return String::new();
    };
    std::fs::read_to_string(path).unwrap_or_default()
}

/// Русская раскладка у GNOME — `('xkb', 'ru')`, у KDE `kxkbrc` — `LayoutList=us,ru`,
/// у `localectl` — `ru` в списке `X11 Layout: us,ru`.
#[cfg(target_os = "linux")]
fn russian_unix(locale: &str, gnome: &str, kde: &str, system: &str) -> bool {
    locale.starts_with("ru")
        || gnome.contains("'ru'")
        || gnome.contains("'ru+")
        || kde
            .lines()
            .filter_map(|line| line.trim().strip_prefix("LayoutList="))
            .any(|layouts| layouts.split(',').any(|layout| layout.trim() == "ru"))
        || system
            .lines()
            .filter_map(|line| line.trim().strip_prefix("X11 Layout:"))
            .any(|layouts| layouts.split(',').any(|layout| layout.trim() == "ru"))
}

/// Language ids of the installed keyboard layouts (the low word of each `HKL`).
#[cfg(windows)]
fn layouts() -> Vec<u16> {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyboardLayoutList;
    // SAFETY: a zero-sized call only returns the count; the second call writes at most
    // `count` handles into a buffer of exactly that size.
    unsafe {
        let count = GetKeyboardLayoutList(0, std::ptr::null_mut());
        let mut list = vec![std::ptr::null_mut(); count.max(0) as usize];
        let got = GetKeyboardLayoutList(count, list.as_mut_ptr());
        list.truncate(got.max(0) as usize);
        list.into_iter()
            .map(|hkl| (hkl as usize & 0xFFFF) as u16)
            .collect()
    }
}

#[cfg(windows)]
fn is_russian(lang_id: u16) -> bool {
    lang_id & 0x3FF == LANG_RUSSIAN
}

#[cfg(test)]
mod tests {
    #[cfg(any(windows, target_os = "linux"))]
    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    fn a_russian_layout_or_locale_means_russian() {
        assert!(russian_unix("ru_RU.UTF-8", "", "", ""));
        assert!(russian_unix(
            "en_US.UTF-8",
            "[('xkb', 'us'), ('xkb', 'ru')]",
            "",
            ""
        ));
        assert!(russian_unix(
            "en_US.UTF-8",
            "",
            "[Layout]\nLayoutList=us,ru\n",
            ""
        ));
        assert!(russian_unix("", "", "", "   X11 Layout: us,ru\n"));
        assert!(!russian_unix(
            "en_US.UTF-8",
            "[('xkb', 'us')]",
            "[Layout]\nLayoutList=us\n",
            "X11 Layout: us,ua"
        ));
    }

    #[test]
    #[cfg(windows)]
    fn only_the_primary_language_decides() {
        assert!(is_russian(0x0419), "ru-RU");
        assert!(!is_russian(0x0409), "en-US");
        assert!(!is_russian(0x0422), "uk-UA");
    }
}
