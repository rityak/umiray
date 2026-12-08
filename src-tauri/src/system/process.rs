//! Running processes: catalog for PROCESS-NAME rules (D-153, D-195) and killing an
//! orphaned core by its full path (D-059, D-154).

use std::collections::HashMap;
use std::path::Path;
#[cfg(any(windows, target_os = "linux"))]
use std::sync::Mutex;

use serde::Serialize;

use crate::error::Result;

#[cfg(any(windows, target_os = "linux"))]
use base64::Engine as _;
#[cfg(any(windows, target_os = "linux"))]
use procs_core::{IconData, IconLoader, ProcsMonitor, SnapshotOptions};
#[cfg(any(windows, target_os = "linux"))]
use sha2::{Digest, Sha256};

#[cfg(any(windows, target_os = "linux"))]
const MAX_ALLOWLIST_ENTRIES: usize = 1024;
#[cfg(any(windows, target_os = "linux"))]
const MAX_ICON_URI_CACHE: usize = 256;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessItem {
    /// Exact executable basename expected by mihomo/miray `PROCESS-NAME`.
    pub name: String,
    /// Friendly grouped application name when distinct from `name`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub is_gui: bool,
    pub instances: usize,
    /// Opaque 16-hex identifier mapped server-side to the platform icon source.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon_key: Option<String>,
}

/// Stateful catalog for listing grouped user apps/processes and lazily loading icons.
pub struct ProcessCatalog {
    #[cfg(any(windows, target_os = "linux"))]
    monitor: Mutex<ProcsMonitor>,
    #[cfg(any(windows, target_os = "linux"))]
    icons: IconLoader,
    #[cfg(any(windows, target_os = "linux"))]
    cache: Mutex<IconUriCache>,
}

#[cfg(any(windows, target_os = "linux"))]
#[derive(Default)]
struct IconUriCache {
    allowlist: HashMap<String, String>,
    uris: HashMap<String, (u64, Option<String>)>,
    clock: u64,
}

impl Default for ProcessCatalog {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessCatalog {
    pub fn new() -> Self {
        #[cfg(any(windows, target_os = "linux"))]
        {
            let monitor = ProcsMonitor::new();
            let icons = monitor.icon_loader();
            Self {
                monitor: Mutex::new(monitor),
                icons,
                cache: Mutex::new(IconUriCache::default()),
            }
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            Self {}
        }
    }

    pub fn running(&self) -> Result<Vec<ProcessItem>> {
        #[cfg(any(windows, target_os = "linux"))]
        {
            let snapshot = {
                let mut monitor = self.monitor.lock().unwrap_or_else(|e| e.into_inner());
                monitor.snapshot(SnapshotOptions {
                    include_background: true,
                    include_processes: true,
                    include_stats: false,
                    include_system: false,
                })
            };
            match snapshot {
                Ok(snapshot) => {
                    let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                    if cache.allowlist.len() > MAX_ALLOWLIST_ENTRIES {
                        cache.allowlist.clear();
                    }
                    let mut items = collect_snapshot_items(&snapshot.apps, &mut cache.allowlist);
                    sort_items(&mut items);
                    Ok(items)
                }
                Err(error) => {
                    #[cfg(target_os = "linux")]
                    {
                        let _ = error;
                        linux_fallback_running()
                    }
                    #[cfg(windows)]
                    Err(crate::error::AppError::io(error.to_string()))
                }
            }
        }

        #[cfg(target_os = "macos")]
        {
            macos_running()
        }
    }

    pub fn icon(&self, key: &str) -> Result<Option<String>> {
        #[cfg(any(windows, target_os = "linux"))]
        {
            let real_key = {
                let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                if let Some((_, cached)) = cache.uris.get(key).cloned() {
                    cache.clock = cache.clock.saturating_add(1);
                    let clock = cache.clock;
                    if let Some(entry) = cache.uris.get_mut(key) {
                        entry.0 = clock;
                    }
                    return Ok(cached);
                }
                let Some(real) = cache.allowlist.get(key).cloned() else {
                    return Ok(None);
                };
                real
            };

            let loaded = self.icons.get_icon(&real_key).ok().flatten();
            let encoded = loaded.and_then(encode_icon_uri);

            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache.uris.len() >= MAX_ICON_URI_CACHE {
                if let Some(victim) = cache
                    .uris
                    .iter()
                    .min_by_key(|(_, (used, _))| *used)
                    .map(|(k, _)| k.clone())
                {
                    cache.uris.remove(&victim);
                }
            }
            cache.clock = cache.clock.saturating_add(1);
            let clock = cache.clock;
            cache.uris.insert(key.to_string(), (clock, encoded.clone()));
            Ok(encoded)
        }
        #[cfg(target_os = "macos")]
        {
            Ok(crate::system::icons::icon(key))
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = key;
            Ok(None)
        }
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn opaque_id(real_key: &str) -> String {
    let digest = Sha256::digest(real_key.as_bytes());
    let mut out = String::with_capacity(16);
    for byte in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[cfg(any(windows, target_os = "linux"))]
fn clean_path_string(path: &Path) -> String {
    let raw = path.to_string_lossy();
    raw.strip_suffix(" (deleted)").unwrap_or(&raw).to_string()
}

#[cfg(any(windows, target_os = "linux"))]
fn item_lookup_key(name: &str) -> String {
    #[cfg(windows)]
    {
        name.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        name.to_string()
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn collect_snapshot_items(
    apps: &[procs_core::AppGroup],
    allowlist: &mut HashMap<String, String>,
) -> Vec<ProcessItem> {
    let mut primary: HashMap<String, ProcessItem> = HashMap::with_capacity(apps.len());
    for app in apps {
        let Some(exe_name) = app_executable_name(app) else {
            continue;
        };
        let clean_path = app.exe_path.as_deref().map(clean_path_string).or_else(|| {
            app.processes
                .iter()
                .find_map(|p| p.exe_path.as_deref())
                .map(clean_path_string)
        });
        let title = (!app.name.is_empty()
            && !app.name.eq_ignore_ascii_case(&exe_name)
            && !app
                .name
                .eq_ignore_ascii_case(exe_name.strip_suffix(".exe").unwrap_or(&exe_name)))
        .then(|| app.name.clone());
        let icon_key = app.icon_key.as_deref().map(|real_key| {
            let opaque = opaque_id(real_key);
            allowlist.insert(opaque.clone(), real_key.to_string());
            opaque
        });
        let instances = app.pids.len().max(1);
        let key = item_lookup_key(&exe_name);
        if let Some(existing) = primary.get_mut(&key) {
            existing.is_gui |= app.is_gui;
            existing.instances += instances;
            if existing.title.is_none() {
                existing.title = title;
            }
            if existing.icon_key.is_none() {
                existing.icon_key = icon_key;
            }
            if existing.path.is_none() {
                existing.path = clean_path;
            }
        } else {
            primary.insert(
                key,
                ProcessItem {
                    name: exe_name,
                    title,
                    path: clean_path,
                    is_gui: app.is_gui,
                    instances,
                    icon_key,
                },
            );
        }
    }

    // Subprocesses sharing a desktop `.scope` (e.g. tools started from a terminal or IDE)
    // still expose their own executable basename under All / search without cluttering Apps.
    let mut extras: HashMap<String, ProcessItem> = HashMap::new();
    for app in apps {
        for proc in &app.processes {
            let Some(proc_name) = proc
                .exe_path
                .as_deref()
                .and_then(basename_from_path)
                .or_else(|| (!proc.name.is_empty()).then(|| proc.name.clone()))
            else {
                continue;
            };
            let key = item_lookup_key(&proc_name);
            if primary.contains_key(&key) {
                continue;
            }
            let clean_path = proc.exe_path.as_deref().map(clean_path_string);
            if let Some(existing) = extras.get_mut(&key) {
                existing.instances += 1;
                if existing.path.is_none() {
                    existing.path = clean_path;
                }
            } else {
                extras.insert(
                    key,
                    ProcessItem {
                        name: proc_name,
                        title: None,
                        path: clean_path,
                        is_gui: false,
                        instances: 1,
                        icon_key: None,
                    },
                );
            }
        }
    }

    primary.into_values().chain(extras.into_values()).collect()
}

#[cfg(any(windows, target_os = "linux"))]
fn basename_from_path(path: &Path) -> Option<String> {
    let base = path.file_name()?.to_string_lossy();
    let clean = base.strip_suffix(" (deleted)").unwrap_or(&base);
    (!clean.is_empty()).then(|| clean.to_string())
}

#[cfg(any(windows, target_os = "linux"))]
fn app_executable_name(app: &procs_core::AppGroup) -> Option<String> {
    if let Some(name) = app.exe_path.as_deref().and_then(basename_from_path) {
        return Some(name);
    }
    if let Some(name) = app
        .processes
        .iter()
        .find_map(|p| p.exe_path.as_deref().and_then(basename_from_path))
    {
        return Some(name);
    }
    app.processes
        .first()
        .map(|p| p.name.clone())
        .filter(|name| !name.is_empty())
}

#[cfg(any(windows, target_os = "linux"))]
fn encode_icon_uri(icon: IconData) -> Option<String> {
    match icon {
        IconData::Png(bytes) => {
            let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
            Some(format!("data:image/png;base64,{b64}"))
        }
        IconData::Svg(bytes) => {
            let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
            Some(format!("data:image/svg+xml;base64,{b64}"))
        }
        #[cfg(windows)]
        IconData::Rgba {
            width,
            height,
            bytes,
        } => {
            let mut png_bytes = Vec::new();
            {
                let mut encoder = png::Encoder::new(&mut png_bytes, width, height);
                encoder.set_color(png::ColorType::Rgba);
                encoder.set_depth(png::BitDepth::Eight);
                let mut writer = encoder.write_header().ok()?;
                writer.write_image_data(&bytes).ok()?;
            }
            let b64 = base64::engine::general_purpose::STANDARD.encode(png_bytes);
            Some(format!("data:image/png;base64,{b64}"))
        }
        #[cfg(not(windows))]
        IconData::Rgba { .. } => None,
    }
}

fn sort_items(items: &mut [ProcessItem]) {
    items.sort_by(|a, b| {
        b.is_gui
            .cmp(&a.is_gui)
            .then_with(|| {
                let left = a.title.as_deref().unwrap_or(&a.name).to_lowercase();
                let right = b.title.as_deref().unwrap_or(&b.name).to_lowercase();
                left.cmp(&right)
            })
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
}

#[cfg(target_os = "linux")]
fn linux_fallback_running() -> Result<Vec<ProcessItem>> {
    let mut by_key: HashMap<String, ProcessItem> = HashMap::new();
    for pid in pids()? {
        let proc = Path::new("/proc").join(pid.to_string());
        if std::fs::read(proc.join("cmdline")).map_or(true, |cmd| cmd.is_empty()) {
            continue;
        }
        let exe = std::fs::read_link(proc.join("exe")).ok().map(|p| {
            let raw = p.to_string_lossy();
            std::path::PathBuf::from(raw.strip_suffix(" (deleted)").unwrap_or(&raw))
        });
        let name = exe
            .as_deref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .or_else(|| {
                std::fs::read_to_string(proc.join("comm"))
                    .ok()
                    .map(|c| c.trim().to_string())
            })
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let path = exe.map(|p| p.to_string_lossy().into_owned());
        let key = format!("{}|{}", name.to_lowercase(), path.as_deref().unwrap_or(""));
        if let Some(existing) = by_key.get_mut(&key) {
            existing.instances += 1;
        } else {
            by_key.insert(
                key,
                ProcessItem {
                    name,
                    title: None,
                    path,
                    is_gui: false,
                    instances: 1,
                    icon_key: None,
                },
            );
        }
    }
    let mut items: Vec<ProcessItem> = by_key.into_values().collect();
    sort_items(&mut items);
    Ok(items)
}

#[cfg(target_os = "macos")]
fn macos_running() -> Result<Vec<ProcessItem>> {
    let mut by_key: HashMap<String, ProcessItem> = HashMap::new();
    for (_, path) in snapshot()? {
        let Some(name) = Path::new(&path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.is_empty())
        else {
            continue;
        };
        let (title, is_gui) = macos_app_title(&path, &name);
        let key = format!("{}|{path}", name.to_lowercase());
        if let Some(existing) = by_key.get_mut(&key) {
            existing.instances += 1;
        } else {
            let icon_key = crate::system::icons::key(&path);
            by_key.insert(
                key,
                ProcessItem {
                    name,
                    title,
                    path: Some(path),
                    is_gui,
                    instances: 1,
                    icon_key,
                },
            );
        }
    }
    let mut items: Vec<ProcessItem> = by_key.into_values().collect();
    sort_items(&mut items);
    Ok(items)
}

#[cfg(target_os = "macos")]
fn macos_app_title(path: &str, exe_name: &str) -> (Option<String>, bool) {
    if let Some((bundle_prefix, _)) = path.split_once(".app/Contents/MacOS/") {
        if let Some(bundle_name) = Path::new(bundle_prefix)
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
        {
            let title =
                (!bundle_name.eq_ignore_ascii_case(exe_name)).then(|| bundle_name.to_string());
            return (title, true);
        }
        return (None, true);
    }
    (None, false)
}

pub struct ProcessTable;

impl ProcessTable {
    /// Kill every process started from this very file. By path, not by name: a process with
    /// the same file name elsewhere is someone else's — qd has a standalone client (D-154).
    /// An elevated process we have no rights to stays; `taskkill` could not do more either.
    #[cfg(windows)]
    pub fn kill_by_path(path: &Path) {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
        };

        let (Ok(wanted), Some(name)) = (std::fs::canonicalize(path), path.file_name()) else {
            return;
        };
        let name = name.to_string_lossy();
        let Ok(processes) = snapshot() else {
            return;
        };
        for (pid, exe) in processes {
            if pid == std::process::id() || !exe.eq_ignore_ascii_case(&name) {
                continue;
            }
            let handle = unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                    0,
                    pid,
                )
            };
            if handle.is_null() {
                continue;
            }
            if image(handle).and_then(|image| std::fs::canonicalize(image).ok())
                == Some(wanted.clone())
            {
                unsafe { TerminateProcess(handle, 1) };
            }
            unsafe { CloseHandle(handle) };
        }
    }

    /// Linux: по `/proc/<pid>/exe`, а у ядра, запущенного с правами, его не прочитать
    /// (S-035) — тогда по первому аргументу командной строки: клиент зовёт ядро полным путём.
    #[cfg(target_os = "linux")]
    pub fn kill_by_path(path: &Path) {
        let Ok(wanted) = std::fs::canonicalize(path) else {
            return;
        };
        let Ok(pids) = pids() else {
            return;
        };
        for pid in pids.filter(|&pid| pid != std::process::id()) {
            let proc = Path::new("/proc").join(pid.to_string());
            let exe = std::fs::read_link(proc.join("exe")).ok().map(|p| {
                let raw = p.to_string_lossy();
                std::path::PathBuf::from(raw.strip_suffix(" (deleted)").unwrap_or(&raw))
            });
            let cmd = || {
                let line = std::fs::read(proc.join("cmdline")).ok()?;
                let first = line.split(|&byte| byte == 0).next()?;
                if first.is_empty() {
                    return None;
                }
                Some(std::path::PathBuf::from(
                    String::from_utf8_lossy(first).into_owned(),
                ))
            };
            let matches_exe = exe.as_ref().is_some_and(|p| {
                p == &wanted || std::fs::canonicalize(p).ok().as_ref() == Some(&wanted)
            });
            let matches_cmd = !matches_exe
                && cmd().as_ref().is_some_and(|p| {
                    p == &wanted || std::fs::canonicalize(p).ok().as_ref() == Some(&wanted)
                });
            if matches_exe || matches_cmd {
                // SAFETY: только сигнал; процесс другого пользователя просто откажет.
                unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
            }
        }
    }

    #[cfg(target_os = "macos")]
    pub fn kill_by_path(path: &Path) {
        let Ok(wanted) = std::fs::canonicalize(path) else {
            return;
        };
        let Ok(processes) = snapshot() else {
            return;
        };
        for (pid, exe) in processes {
            if pid != std::process::id()
                && std::fs::canonicalize(exe).ok().as_deref() == Some(wanted.as_path())
            {
                // SAFETY: только сигнал; процесс другого пользователя просто откажет.
                unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
            }
        }
    }
}

/// Номера всех процессов из `/proc`.
#[cfg(target_os = "linux")]
fn pids() -> Result<impl Iterator<Item = u32>> {
    Ok(std::fs::read_dir("/proc")?
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok()))
}

#[cfg(target_os = "macos")]
fn snapshot() -> Result<Vec<(u32, String)>> {
    let out = std::process::Command::new("/bin/ps")
        .args(["-axo", "pid=,comm="])
        .output()?;
    if !out.status.success() {
        return Err(std::io::Error::other("ps не отдал список процессов").into());
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            let (pid, path) = line.split_once(char::is_whitespace)?;
            Some((pid.parse().ok()?, path.trim().to_string()))
        })
        .collect())
}

/// Full path of the process's executable.
#[cfg(windows)]
fn image(handle: windows_sys::Win32::Foundation::HANDLE) -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Threading::QueryFullProcessImageNameW;

    let mut buffer = [0u16; 32_768];
    let mut length = buffer.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut length) };
    (ok != 0).then(|| std::ffi::OsString::from_wide(&buffer[..length as usize]).into())
}

/// Every running process: its id and executable file name.
#[cfg(windows)]
fn snapshot() -> Result<Vec<(u32, String)>> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut found = Vec::new();
    if unsafe { Process32FirstW(snapshot, &mut entry) } != 0 {
        loop {
            let end = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
            if !name.is_empty() {
                found.push((entry.th32ProcessID, name));
            }
            if unsafe { Process32NextW(snapshot, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snapshot) };
    Ok(found)
}

#[cfg(test)]
mod tests {
    #[cfg(not(windows))]
    mod unix {
        #[test]
        fn running_processes_include_this_test() {
            let exe = std::env::current_exe().unwrap();
            let name = exe.file_name().unwrap().to_string_lossy().into_owned();
            let catalog = super::super::ProcessCatalog::new();
            assert!(catalog
                .running()
                .unwrap()
                .iter()
                .any(|process| process.name == name));
        }

        #[test]
        fn unknown_icon_key_is_rejected_cleanly() {
            let catalog = super::super::ProcessCatalog::new();
            assert_eq!(catalog.icon("linux:path:/etc/passwd").unwrap(), None);
        }

        /// Уборка по пути: процесс из нашего файла умирает, одноимённый из другого — живёт.
        #[test]
        fn only_a_process_from_this_very_file_is_killed() {
            let dir = std::env::temp_dir().join(format!("umiray-sweep-{}", std::process::id()));
            let (ours, theirs) = (dir.join("ours"), dir.join("theirs"));
            std::fs::create_dir_all(&ours).unwrap();
            std::fs::create_dir_all(&theirs).unwrap();
            let sleep = if cfg!(target_os = "macos") {
                std::path::Path::new("/bin/sleep")
            } else {
                std::path::Path::new("/usr/bin/sleep")
            };
            let (a, b) = (ours.join("sleep"), theirs.join("sleep"));
            std::fs::copy(sleep, &a).unwrap();
            std::fs::copy(sleep, &b).unwrap();
            let spawn =
                |exe: &std::path::Path| std::process::Command::new(exe).arg("30").spawn().unwrap();
            let (mut mine, mut other) = (spawn(&a), spawn(&b));

            super::super::ProcessTable::kill_by_path(&a);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while mine.try_wait().unwrap().is_none() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            let mine_gone = mine.try_wait().unwrap().is_some();
            let other_alive = other.try_wait().unwrap().is_none();
            let _ = mine.kill();
            let _ = other.kill();
            let _ = mine.wait();
            let _ = other.wait();
            let _ = std::fs::remove_dir_all(&dir);
            assert!(mine_gone, "процесс из нашего файла пережил уборку");
            assert!(other_alive, "уборка задела одноимённый чужой процесс");
        }
    }

    #[cfg(windows)]
    mod win {
        #[test]
        fn running_processes_include_this_test() {
            let exe = std::env::current_exe().unwrap();
            let name = exe.file_name().unwrap().to_string_lossy();
            let catalog = super::super::ProcessCatalog::new();
            assert!(catalog
                .running()
                .unwrap()
                .iter()
                .any(|process| process.name.eq_ignore_ascii_case(&name)));
        }

        #[test]
        fn unknown_icon_key_is_rejected_cleanly() {
            let catalog = super::super::ProcessCatalog::new();
            assert_eq!(
                catalog
                    .icon(r"windows:exe:C:\Windows\System32\cmd.exe")
                    .unwrap(),
                None
            );
        }

        /// The whole point of going by path: a process of the same name started from another
        /// file survives, the one from our file does not.
        #[test]
        fn only_a_process_from_this_very_file_is_killed() {
            let dir = std::env::temp_dir().join(format!("umiray-sweep-{}", std::process::id()));
            let ours = dir.join("ours");
            let theirs = dir.join("theirs");
            std::fs::create_dir_all(&ours).unwrap();
            std::fs::create_dir_all(&theirs).unwrap();
            let cmd = std::path::Path::new(r"C:\Windows\System32\cmd.exe");
            let (a, b) = (ours.join("cmd.exe"), theirs.join("cmd.exe"));
            std::fs::copy(cmd, &a).unwrap();
            std::fs::copy(cmd, &b).unwrap();
            let spawn = |exe: &std::path::Path| {
                std::process::Command::new(exe)
                    .args(["/D", "/Q"])
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .unwrap()
            };
            let (mut mine, mut other) = (spawn(&a), spawn(&b));
            std::thread::sleep(std::time::Duration::from_millis(100));
            assert!(
                other.try_wait().unwrap().is_none(),
                "чужой процесс завершился сам ещё до уборки"
            );

            super::super::ProcessTable::kill_by_path(&a);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while mine.try_wait().unwrap().is_none() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            let mine_gone = mine.try_wait().unwrap().is_some();
            let other_alive = other.try_wait().unwrap().is_none();
            let _ = mine.kill();
            let _ = other.kill();
            let _ = mine.wait();
            let _ = other.wait();
            let _ = std::fs::remove_dir_all(&dir);
            assert!(mine_gone, "процесс из нашего файла пережил уборку");
            assert!(other_alive, "уборка задела одноимённый чужой процесс");
        }
    }
}
