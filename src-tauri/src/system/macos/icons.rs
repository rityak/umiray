//! Lazy `.app` icon loading for the process picker, using only macOS system tools.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

use base64::Engine as _;
use sha2::{Digest, Sha256};

const MAX_ALLOWLIST_ENTRIES: usize = 1024;
const MAX_ICON_CACHE: usize = 256;

#[derive(Default)]
struct IconCache {
    allowlist: HashMap<String, String>,
    uris: HashMap<String, Option<String>>,
}

static CACHE: OnceLock<Mutex<IconCache>> = OnceLock::new();
static NEXT_FILE: OnceLock<std::sync::atomic::AtomicUsize> = OnceLock::new();

pub fn key(executable: &str) -> Option<String> {
    bundle(executable)?;
    let digest = Sha256::digest(executable.as_bytes());
    let key: String = digest[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let mut cache = CACHE
        .get_or_init(|| Mutex::new(IconCache::default()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if cache.allowlist.len() >= MAX_ALLOWLIST_ENTRIES {
        cache.allowlist.clear();
    }
    cache.allowlist.insert(key.clone(), executable.into());
    Some(key)
}

pub fn icon(key: &str) -> Option<String> {
    let mut cache = CACHE
        .get_or_init(|| Mutex::new(IconCache::default()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(icon) = cache.uris.get(key) {
        return icon.clone();
    }
    let executable = cache.allowlist.get(key)?.clone();
    if cache.uris.len() >= MAX_ICON_CACHE {
        if let Some(oldest) = cache.uris.keys().next().cloned() {
            cache.uris.remove(&oldest);
        }
    }
    let icon = convert(&executable);
    cache.uris.insert(key.into(), icon.clone());
    icon
}

fn convert(executable: &str) -> Option<String> {
    let bundle = bundle(executable)?;
    let plist = bundle.join("Contents/Info.plist");
    let name = plist_value(&plist, "CFBundleIconFile")
        .or_else(|| plist_value(&plist, "CFBundleIconName"))
        .unwrap_or_else(|| "AppIcon".into());
    let mut file = bundle.join("Contents/Resources").join(name);
    if file.extension().is_none() {
        file.set_extension("icns");
    }
    if !file.is_file() {
        file = bundle.join("Contents/Resources/AppIcon.icns");
    }
    if !file.is_file() {
        return None;
    }
    let serial = NEXT_FILE
        .get_or_init(|| std::sync::atomic::AtomicUsize::new(0))
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let out = std::env::temp_dir().join(format!("umiray-icon-{}-{serial}.png", std::process::id()));
    let converted = Command::new("/usr/bin/sips")
        .args(["-s", "format", "png", "-Z", "64"])
        .arg(&file)
        .arg("--out")
        .arg(&out)
        .output()
        .ok()?;
    if !converted.status.success() {
        return None;
    }
    let png = std::fs::read(&out).ok()?;
    let _ = std::fs::remove_file(out);
    Some(format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(png)
    ))
}

fn plist_value(plist: &Path, key: &str) -> Option<String> {
    let out = Command::new("/usr/bin/plutil")
        .args(["-extract", key, "raw"])
        .arg(plist)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let value = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!value.is_empty()).then_some(value)
}

fn bundle(executable: &str) -> Option<PathBuf> {
    let end = executable.find(".app/")? + ".app".len();
    Some(PathBuf::from(&executable[..end]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bundle_ends_at_the_app_not_at_the_binary() {
        assert_eq!(
            bundle("/Applications/AlDente.app/Contents/MacOS/AlDente").unwrap(),
            PathBuf::from("/Applications/AlDente.app")
        );
        assert!(bundle("/usr/bin/osascript").is_none());
    }

    #[test]
    fn only_listed_app_paths_can_be_loaded() {
        assert_eq!(icon("0000000000000000"), None);
        let path = "/System/Applications/Calendar.app/Contents/MacOS/Calendar";
        let key = key(path).unwrap();
        assert_ne!(key, path);
        assert!(icon(&key).is_some_and(|uri| uri.starts_with("data:image/png;base64,")));
    }
}
