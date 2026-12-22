//! Настройка нужна до создания WebView, когда служба ещё может не работать.
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use umiray_core::paths::default_state_dir;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Auto,
    On,
    Off,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Startup {
    mode: Mode,
    software: bool,
}

fn load(dir: &Path) -> Mode {
    fs::read(dir.join("gpu-mode.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn save(dir: &Path, mode: Mode) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::write(dir.join("gpu-mode.json"), serde_json::to_vec(&mode)?)?;
    let _ = fs::remove_file(dir.join("gpu.probe"));
    Ok(())
}

fn start(dir: &Path, safe: bool) -> Startup {
    let mode = load(dir);
    let probe = dir.join("gpu.probe");
    let software = safe || mode == Mode::Off || (mode == Mode::Auto && probe.exists());
    if mode == Mode::Auto && !software && fs::create_dir_all(dir).is_ok() {
        let _ = fs::File::create_new(probe);
    }
    Startup { mode, software }
}

pub fn prepare() -> Option<Startup> {
    if !cfg!(any(windows, target_os = "linux")) {
        return None;
    }
    let startup = start(
        &default_state_dir(),
        std::env::args_os().any(|a| a == "--disable-gpu"),
    );
    if startup.software {
        #[cfg(target_os = "linux")]
        {
            std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
            std::env::set_var("WEBKIT_DISABLE_COMPOSITING_MODE", "1");
        }
        #[cfg(windows)]
        {
            let key = "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS";
            let mut args = std::env::var_os(key).unwrap_or_default();
            args.push(" --disable-gpu");
            std::env::set_var(key, args);
        }
    }
    Some(startup)
}

#[tauri::command]
pub fn set_gpu_mode(mode: Mode) -> Result<(), String> {
    save(&default_state_dir(), mode).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn gpu_ready(state: tauri::State<'_, Option<Startup>>) {
    if state.inner().is_some_and(|s| s.mode == Mode::Auto) {
        let _ = fs::remove_file(default_state_dir().join("gpu.probe"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_recovers_after_missing_frame_and_manual_mode_persists() {
        let dir = std::env::temp_dir().join(format!("umiray-gpu-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        assert!(!start(&dir, false).software);
        assert!(start(&dir, false).software);
        save(&dir, Mode::On).unwrap();
        assert!(!start(&dir, false).software);
        assert!(start(&dir, true).software);
        assert_eq!(load(&dir), Mode::On);
        save(&dir, Mode::Off).unwrap();
        assert!(start(&dir, false).software);
        save(&dir, Mode::Auto).unwrap();
        assert!(!start(&dir, false).software);
        fs::remove_dir_all(dir).unwrap();
    }
}
