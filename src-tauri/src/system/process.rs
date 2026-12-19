//! Running processes: catalog for PROCESS-NAME rules (D-153, D-195) using `procs-core`
//! (App / ProcessTree / Exact grouping + `rule_spec_from_group` on Linux, Windows & macOS)
//! and killing an orphaned core by its full path (D-059, D-154).

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine as _;
use procs_core::{
    rule_spec_from_group, tcp_connections_by_pid, GroupingMode, IconData, IconLoader, OwnerKind,
    ProcessMatcher, ProcsMonitor, RuleScope, SnapshotOptions,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::Result;

const MAX_ALLOWLIST_ENTRIES: usize = 1024;
const MAX_ICON_URI_CACHE: usize = 256;

/// Обнаруженный сторонний (нативный) клиент qd на машине.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalQd {
    /// Запущен как системная служба (`qd-client.service` на Linux).
    pub service: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessItem {
    /// Primary executable basename expected by mihomo/miray `PROCESS-NAME`.
    pub name: String,
    /// Friendly grouped application name when distinct from `name`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub is_gui: bool,
    pub instances: usize,
    /// All unique executable basenames inside this group/tree (exported via `rule_spec_from_group`).
    /// Picking a grouped app or process tree adds every member exe so child processes are covered too.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<String>,
    /// Grouping scope that produced this entry (`"app" | "tree" | "exact"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Short command-line preview to distinguish specific console/tree instances.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    /// Opaque 16-hex identifier mapped server-side to a `procs_core` icon key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon_key: Option<String>,
    /// Visible active IPv4/IPv6 TCP sockets (excluding LISTEN) summed across unique PIDs (P2 #9).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connections: Option<usize>,
}

/// Stateful catalog for listing grouped user apps/process trees/exact processes and lazily loading icons.
pub struct ProcessCatalog {
    monitor: Mutex<ProcsMonitor>,
    icons: IconLoader,
    cache: Mutex<IconUriCache>,
}

#[derive(Default)]
struct IconUriCache {
    allowlist: HashMap<String, String>,
    by_proc: HashMap<String, String>,
    last_scan: Option<Instant>,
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
        let monitor = ProcsMonitor::new();
        let icons = monitor.icon_loader();
        Self {
            monitor: Mutex::new(monitor),
            icons,
            cache: Mutex::new(IconUriCache::default()),
        }
    }

    pub fn running(&self, mode: &str) -> Result<Vec<ProcessItem>> {
        let (options, scope_label, rule_scope, filter_system) = match mode {
            "tree" => (
                SnapshotOptions {
                    include_background: true,
                    include_processes: true,
                    include_stats: false,
                    include_system: false,
                    grouping: GroupingMode::ProcessTree,
                },
                "tree",
                RuleScope::ProcessTree,
                false,
            ),
            "exact" => (
                SnapshotOptions::process_picker(),
                "exact",
                RuleScope::Exact,
                true,
            ),
            _ => (
                SnapshotOptions {
                    include_background: true,
                    include_processes: true,
                    include_stats: false,
                    include_system: false,
                    grouping: GroupingMode::App,
                },
                "app",
                RuleScope::App,
                false,
            ),
        };
        let snapshot = {
            let mut monitor = self.monitor.lock().unwrap_or_else(|e| e.into_inner());
            monitor.snapshot(options)
        };
        match snapshot {
            Ok(snapshot) => {
                let apps: Vec<&procs_core::AppGroup> = snapshot
                    .apps
                    .iter()
                    .filter(|app| !filter_system || app.owner != OwnerKind::System)
                    .collect();
                // Collect unique PIDs and query OS TCP table once outside both monitor and cache locks (P2 #9).
                let unique_pids = collect_unique_pids(&apps);
                let tcp_counts = if unique_pids.is_empty() {
                    Some(HashMap::new())
                } else {
                    tcp_connections_by_pid(&unique_pids).ok()
                };
                let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                if cache.allowlist.len() > MAX_ALLOWLIST_ENTRIES {
                    cache.allowlist.clear();
                }
                let mut items = collect_snapshot_items(
                    &apps,
                    rule_scope,
                    scope_label,
                    &mut cache.allowlist,
                    tcp_counts.as_ref(),
                );
                if cache.by_proc.len() > MAX_ALLOWLIST_ENTRIES * 2 {
                    cache.by_proc.clear();
                }
                index_proc_icons(&items, &mut cache.by_proc);
                cache.last_scan = Some(Instant::now());
                sort_items(&mut items);
                Ok(items)
            }
            Err(error) => {
                #[cfg(target_os = "linux")]
                {
                    let _ = error;
                    linux_fallback_running()
                }
                #[cfg(target_os = "macos")]
                {
                    let _ = error;
                    macos_fallback_running()
                }
                #[cfg(windows)]
                Err(crate::error::AppError::io(error.to_string()))
            }
        }
    }

    pub fn icon(&self, key: &str) -> Result<Option<String>> {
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

    /// Resolve a process icon data URI by executable name and optional full path via `procs-core`.
    pub fn icon_for_process(&self, name: &str, path: Option<&str>) -> Result<Option<String>> {
        let lookup = |by_proc: &HashMap<String, String>| -> Option<String> {
            if let Some(p) = path.map(str::trim).filter(|p| !p.is_empty()) {
                let clean = p.strip_suffix(" (deleted)").unwrap_or(p).to_lowercase();
                if let Some(key) = by_proc.get(&clean) {
                    return Some(key.clone());
                }
                if let Some(base) = basename_from_path(Path::new(p)) {
                    if let Some(key) = by_proc.get(&base.to_lowercase()) {
                        return Some(key.clone());
                    }
                }
            }
            let low = name.trim().to_lowercase();
            if low.is_empty() {
                return None;
            }
            if let Some(key) = by_proc.get(&low) {
                return Some(key.clone());
            }
            if let Some(stem) = low.strip_suffix(".exe") {
                if let Some(key) = by_proc.get(stem) {
                    return Some(key.clone());
                }
            }
            None
        };

        let (found, stale) = {
            let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            let found = lookup(&cache.by_proc);
            let stale = cache
                .last_scan
                .is_none_or(|at| at.elapsed() >= Duration::from_secs(5));
            (found, stale)
        };

        let key = match found {
            Some(key) => Some(key),
            None if stale => {
                let _ = self.running("app");
                let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                lookup(&cache.by_proc)
            }
            None => None,
        };

        match key {
            Some(opaque) => self.icon(&opaque),
            None => Ok(None),
        }
    }
}

fn index_proc_icons(items: &[ProcessItem], by_proc: &mut HashMap<String, String>) {
    for item in items {
        let Some(icon_key) = item.icon_key.as_deref() else {
            continue;
        };
        if let Some(path) = item.path.as_deref().filter(|p| !p.is_empty()) {
            by_proc.insert(path.to_lowercase(), icon_key.to_string());
        }
        if !item.name.is_empty() {
            let low = item.name.to_lowercase();
            by_proc.insert(low.clone(), icon_key.to_string());
            if let Some(stem) = low.strip_suffix(".exe") {
                by_proc
                    .entry(stem.to_string())
                    .or_insert_with(|| icon_key.to_string());
            }
        }
        for member in &item.members {
            if !member.is_empty() {
                by_proc
                    .entry(member.to_lowercase())
                    .or_insert_with(|| icon_key.to_string());
            }
        }
    }
}

fn opaque_id(real_key: &str) -> String {
    let digest = Sha256::digest(real_key.as_bytes());
    let mut out = String::with_capacity(16);
    for byte in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn clean_path_string(path: &Path) -> String {
    let raw = path.to_string_lossy();
    raw.strip_suffix(" (deleted)").unwrap_or(&raw).to_string()
}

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

fn push_unique_member(members: &mut Vec<String>, candidate: String) {
    if candidate.is_empty() {
        return;
    }
    let dup = members.iter().any(|existing| {
        #[cfg(windows)]
        {
            existing.eq_ignore_ascii_case(&candidate)
        }
        #[cfg(not(windows))]
        {
            existing == &candidate
        }
    });
    if !dup {
        members.push(candidate);
    }
}

fn members_from_group(app: &procs_core::AppGroup, scope: RuleScope, primary: &str) -> Vec<String> {
    let mut members = Vec::new();
    push_unique_member(&mut members, primary.to_string());
    let spec = rule_spec_from_group(app, scope);
    for matcher in spec.matchers {
        if let ProcessMatcher::ExeName(exe_name) = matcher {
            let clean = exe_name
                .strip_suffix(" (deleted)")
                .unwrap_or(&exe_name)
                .to_string();
            push_unique_member(&mut members, clean);
        }
    }
    for proc in &app.processes {
        if let Some(name) = proc
            .exe_path
            .as_deref()
            .and_then(basename_from_path)
            .or_else(|| (!proc.name.is_empty()).then(|| proc.name.clone()))
        {
            push_unique_member(&mut members, name);
        }
    }
    members
}

fn cmdline_preview(app: &procs_core::AppGroup) -> Option<String> {
    let line = app
        .processes
        .iter()
        .find(|p| !p.cmdline.is_empty())
        .map(|p| p.cmdline.join(" "))?;
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let clipped: String = trimmed.chars().take(120).collect();
    Some(clipped)
}

fn collect_unique_pids(apps: &[&procs_core::AppGroup]) -> Vec<u32> {
    let mut seen = HashSet::new();
    let mut pids = Vec::new();
    for app in apps {
        for &pid in &app.pids {
            if seen.insert(pid) {
                pids.push(pid);
            }
        }
        for proc in &app.processes {
            if seen.insert(proc.pid) {
                pids.push(proc.pid);
            }
        }
    }
    pids
}

fn sum_pid_connections(
    pids: &HashSet<u32>,
    tcp_counts: Option<&HashMap<u32, usize>>,
) -> Option<usize> {
    let counts = tcp_counts?;
    let total = pids
        .iter()
        .map(|pid| counts.get(pid).copied().unwrap_or(0))
        .sum();
    Some(total)
}

fn collect_snapshot_items(
    apps: &[&procs_core::AppGroup],
    rule_scope: RuleScope,
    scope_label: &str,
    allowlist: &mut HashMap<String, String>,
    tcp_counts: Option<&HashMap<u32, usize>>,
) -> Vec<ProcessItem> {
    let mut items: Vec<ProcessItem> = Vec::with_capacity(apps.len());
    let mut item_pids: Vec<HashSet<u32>> = Vec::with_capacity(apps.len());
    let mut app_index: HashMap<String, usize> = HashMap::new();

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
        let mut group_pids: HashSet<u32> = app.pids.iter().copied().collect();
        for proc in &app.processes {
            group_pids.insert(proc.pid);
        }
        let instances = group_pids.len().max(app.pids.len()).max(1);
        let members = members_from_group(app, rule_scope, &exe_name);
        let cmdline = (rule_scope != RuleScope::App)
            .then(|| cmdline_preview(app))
            .flatten();

        // In App scope merge groups sharing the same primary executable; in ProcessTree / Exact
        // keep separate trees/instances distinct so console-launched programs remain individually pickable.
        if rule_scope == RuleScope::App {
            let key = item_lookup_key(&exe_name);
            if let Some(&idx) = app_index.get(&key) {
                let existing = &mut items[idx];
                existing.is_gui |= app.is_gui;
                let pid_set = &mut item_pids[idx];
                let before = pid_set.len();
                pid_set.extend(group_pids);
                if before > 0 || !pid_set.is_empty() {
                    existing.instances = pid_set.len().max(1);
                } else {
                    existing.instances += instances;
                }
                existing.connections = sum_pid_connections(pid_set, tcp_counts);
                for member in members {
                    push_unique_member(&mut existing.members, member);
                }
                if existing.title.is_none() {
                    existing.title = title;
                }
                if existing.icon_key.is_none() {
                    existing.icon_key = icon_key;
                }
                if existing.path.is_none() {
                    existing.path = clean_path;
                }
                continue;
            }
            app_index.insert(key, items.len());
        }

        let connections = sum_pid_connections(&group_pids, tcp_counts);
        items.push(ProcessItem {
            name: exe_name,
            title,
            path: clean_path,
            is_gui: app.is_gui,
            instances,
            members,
            scope: Some(scope_label.to_string()),
            cmdline,
            icon_key,
            connections,
        });
        item_pids.push(group_pids);
    }

    // In App scope, subprocesses sharing a desktop `.scope` (e.g. CLI tools started from a terminal
    // or IDE) are also exposed as standalone entries so search/All still finds them directly.
    if rule_scope == RuleScope::App {
        let mut extras: HashMap<String, (ProcessItem, HashSet<u32>)> = HashMap::new();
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
                if app_index.contains_key(&key) {
                    continue;
                }
                let clean_path = proc.exe_path.as_deref().map(clean_path_string);
                if let Some((existing, pids)) = extras.get_mut(&key) {
                    if pids.insert(proc.pid) {
                        existing.instances = pids.len();
                        existing.connections = sum_pid_connections(pids, tcp_counts);
                    }
                    if existing.path.is_none() {
                        existing.path = clean_path;
                    }
                } else {
                    let mut pids = HashSet::new();
                    pids.insert(proc.pid);
                    let connections = sum_pid_connections(&pids, tcp_counts);
                    extras.insert(
                        key,
                        (
                            ProcessItem {
                                name: proc_name.clone(),
                                title: None,
                                path: clean_path,
                                is_gui: false,
                                instances: 1,
                                members: vec![proc_name],
                                scope: Some("exact".to_string()),
                                cmdline: None,
                                icon_key: None,
                                connections,
                            },
                            pids,
                        ),
                    );
                }
            }
        }
        items.extend(extras.into_values().map(|(item, _)| item));
    }

    items
}

fn basename_from_path(path: &Path) -> Option<String> {
    let base = path.file_name()?.to_string_lossy();
    let clean = base.strip_suffix(" (deleted)").unwrap_or(&base);
    (!clean.is_empty()).then(|| clean.to_string())
}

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
        b.connections
            .unwrap_or(0)
            .cmp(&a.connections.unwrap_or(0))
            .then_with(|| b.is_gui.cmp(&a.is_gui))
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
                    name: name.clone(),
                    title: None,
                    path,
                    is_gui: false,
                    instances: 1,
                    members: vec![name],
                    scope: Some("exact".to_string()),
                    cmdline: None,
                    icon_key: None,
                    connections: None,
                },
            );
        }
    }
    let mut items: Vec<ProcessItem> = by_key.into_values().collect();
    sort_items(&mut items);
    Ok(items)
}

#[cfg(target_os = "macos")]
fn macos_fallback_running() -> Result<Vec<ProcessItem>> {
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
            by_key.insert(
                key,
                ProcessItem {
                    name: name.clone(),
                    title,
                    path: Some(path),
                    is_gui,
                    instances: 1,
                    members: vec![name],
                    scope: Some("exact".to_string()),
                    cmdline: None,
                    icon_key: None,
                    connections: None,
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

    /// Имя исполняемого файла самостоятельного или встраиваемого клиента qd на Windows.
    #[cfg(any(windows, test))]
    pub(crate) fn is_external_qd_exe_name(name: &str) -> bool {
        let lower = name.trim().to_ascii_lowercase();
        let base = lower.strip_suffix(".old").unwrap_or(&lower);
        matches!(
            base,
            "qd.exe"
                | "qd-dev.exe"
                | "qd-tun.exe"
                | "qd-client.exe"
                | "qd-client-windows-amd64.exe"
                | "qd-core.exe"
                | "qd-core-windows-amd64.exe"
        )
    }

    // qd-client-window (в том числе --tray) — оболочка, она не держит lock.
    #[cfg(any(target_os = "linux", all(unix, test)))]
    pub(crate) fn is_qd_engine_name(name: &str) -> bool {
        matches!(name, "qd" | "qd-dev" | "qd-client" | "qd-core")
            || name.starts_with("qd-client-linux-")
            || name.starts_with("qd-core-linux-")
    }

    /// Распознать командную строку стороннего (нативного) процесса qd на Linux:
    /// имя бинаря совпадает с qd и отсутствует флаг `-embedded` (его всегда передаёт umiray).
    #[cfg(any(target_os = "linux", all(unix, test)))]
    pub(crate) fn is_external_qd_cmdline(cmdline: &[u8]) -> bool {
        let mut args = cmdline.split(|&byte| byte == 0).filter(|s| !s.is_empty());
        let Some(first) = args.next() else {
            return false;
        };
        let argv0 = String::from_utf8_lossy(first);
        let Some(name) = Path::new(argv0.as_ref())
            .file_name()
            .and_then(|s| s.to_str())
        else {
            return false;
        };
        let is_qd_name = Self::is_qd_engine_name(name);
        if !is_qd_name {
            return false;
        }
        !args.any(|arg| arg == b"-embedded")
    }

    /// Есть ли на Windows запущенный сторонний процесс qd (исключая свой `own_pid`/`own_binary`).
    #[cfg(windows)]
    pub fn has_external_qd_process(own_binary: &Path, own_pid: Option<u32>) -> bool {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };

        let wanted_own = std::fs::canonicalize(own_binary).ok();
        let Ok(processes) = snapshot() else {
            return false;
        };
        for (pid, exe) in processes {
            if pid == std::process::id() || Some(pid) == own_pid {
                continue;
            }
            if !Self::is_external_qd_exe_name(&exe) {
                continue;
            }
            let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if handle.is_null() {
                // Повышенный сторонний qd недоступен без прав — это точно чужой процесс.
                return true;
            }
            let is_own = wanted_own.is_some()
                && image(handle).and_then(|img| std::fs::canonicalize(img).ok()) == wanted_own;
            unsafe { CloseHandle(handle) };
            if !is_own {
                return true;
            }
        }
        false
    }

    /// Аварийно завершить сторонние процессы qd (и при `include_own` свой осиротевший `own_binary`)
    /// после того, как мягкий сигнал выхода не освободил мьютекс `Global\qdClient`.
    #[cfg(windows)]
    pub fn terminate_external_qd(own_binary: &Path) -> bool {
        Self::terminate_external_qd_except(own_binary, None, true)
    }

    #[cfg(windows)]
    fn terminate_external_qd_except(
        own_binary: &Path,
        skip_pid: Option<u32>,
        include_own: bool,
    ) -> bool {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        };

        let wanted_own = std::fs::canonicalize(own_binary).ok();
        let own_name = own_binary
            .file_name()
            .map(|n| n.to_string_lossy().into_owned());
        let Ok(processes) = snapshot() else {
            return false;
        };
        let mut killed = false;
        for (pid, exe) in processes {
            if pid == std::process::id() || Some(pid) == skip_pid {
                continue;
            }
            let name_match = Self::is_external_qd_exe_name(&exe)
                || (include_own
                    && own_name
                        .as_deref()
                        .is_some_and(|n| exe.eq_ignore_ascii_case(n)));
            if !name_match {
                continue;
            }
            let handle = unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
                    0,
                    pid,
                )
            };
            if handle.is_null() {
                continue;
            }
            let path_match = wanted_own.is_some()
                && image(handle).and_then(|img| std::fs::canonicalize(img).ok()) == wanted_own;
            let should_kill = if include_own {
                Self::is_external_qd_exe_name(&exe) || path_match
            } else {
                Self::is_external_qd_exe_name(&exe) && !path_match
            };
            if should_kill && unsafe { TerminateProcess(handle, 1) } != 0 {
                unsafe { WaitForSingleObject(handle, 2000) };
                killed = true;
            }
            unsafe { CloseHandle(handle) };
        }
        killed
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
                .running("app")
                .unwrap()
                .iter()
                .any(|process| process.name == name));
            assert!(catalog
                .running("exact")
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
        #[test]
        fn recognizes_external_qd_windows_executables() {
            for hit in [
                "qd.exe",
                "QD-DEV.EXE",
                "qd-tun.exe",
                "qd-client.exe",
                "qd-client-windows-amd64.exe",
                "qd-client-windows-amd64.exe.old",
                "qd-core.exe",
                "qd-core-windows-amd64.exe",
            ] {
                assert!(
                    super::super::ProcessTable::is_external_qd_exe_name(hit),
                    "{hit}"
                );
            }
            for miss in ["umiray.exe", "mihomo.exe", "firefox.exe", "qd.dll"] {
                assert!(
                    !super::super::ProcessTable::is_external_qd_exe_name(miss),
                    "{miss}"
                );
            }
        }

        #[test]
        fn detects_only_non_embedded_qd_cmdlines_on_linux() {
            assert!(!super::super::ProcessTable::is_external_qd_cmdline(
                b"/opt/qd-client/qd-client-window\0"
            ));
            assert!(super::super::ProcessTable::is_external_qd_cmdline(
                b"/opt/qd-client/qd-client\0-state\0/var/lib/qd-client/client.db\0"
            ));
            assert!(super::super::ProcessTable::is_external_qd_cmdline(
                b"./qd-client-linux-amd64\0"
            ));
            assert!(!super::super::ProcessTable::is_external_qd_cmdline(
                b"/var/lib/umiray/qd-client\0-embedded\0-ui-port\x000\0-state\0/run/umiray-qd-1000/client.db\0"
            ));
            assert!(!super::super::ProcessTable::is_external_qd_cmdline(
                b"/usr/bin/umiray\0"
            ));
        }

        #[test]
        fn merges_unique_pid_tcp_counts_sorts_by_connections_and_survives_stats_failure() {
            use procs_core::{
                AppGroup, LinuxAppMeta, OwnerKind, PlatformMeta, ProcessInfo, ProcessOwner,
                RuleScope,
            };
            use std::collections::HashMap;
            use std::path::PathBuf;

            let proc_info = |pid: u32, name: &str, path: &str| ProcessInfo {
                pid,
                ppid: None,
                name: name.into(),
                exe_path: Some(PathBuf::from(path)),
                cmdline: vec![],
                owner: ProcessOwner::default(),
                stats: None,
            };
            let group_a1 = AppGroup {
                id: "a1".into(),
                name: "Foo".into(),
                exe_path: Some(PathBuf::from("/opt/foo")),
                is_gui: false,
                owner: OwnerKind::CurrentUser,
                // Duplicate pid 100 in pids + processes must NOT be double-counted.
                pids: vec![100, 100],
                processes: vec![proc_info(100, "foo", "/opt/foo")],
                stats: None,
                icon_key: None,
                platform: PlatformMeta::Linux(LinuxAppMeta::default()),
            };
            let group_a2 = AppGroup {
                id: "a2".into(),
                name: "Foo".into(),
                exe_path: Some(PathBuf::from("/opt/foo")),
                is_gui: false,
                owner: OwnerKind::CurrentUser,
                pids: vec![100, 101],
                processes: vec![proc_info(101, "foo", "/opt/foo")],
                stats: None,
                icon_key: None,
                platform: PlatformMeta::Linux(LinuxAppMeta::default()),
            };
            let group_b = AppGroup {
                id: "b".into(),
                name: "Alpha".into(),
                exe_path: Some(PathBuf::from("/opt/alpha")),
                is_gui: true,
                owner: OwnerKind::CurrentUser,
                pids: vec![200],
                processes: vec![proc_info(200, "alpha", "/opt/alpha")],
                stats: None,
                icon_key: None,
                platform: PlatformMeta::Linux(LinuxAppMeta::default()),
            };
            let refs = vec![&group_a1, &group_a2, &group_b];
            let counts = HashMap::from([(100u32, 2usize), (101u32, 2usize), (200u32, 3usize)]);

            let mut allowlist = HashMap::new();
            let mut items = super::super::collect_snapshot_items(
                &refs,
                RuleScope::App,
                "app",
                &mut allowlist,
                Some(&counts),
            );
            super::super::sort_items(&mut items);
            assert_eq!(items.len(), 2);
            // Foo has 2 unique PIDs (100, 101) => 4 TCP connections > Alpha's 3 (even though Alpha is GUI).
            assert_eq!(items[0].name, "foo");
            assert_eq!(items[0].instances, 2);
            assert_eq!(items[0].connections, Some(4));
            assert_eq!(items[1].name, "alpha");
            assert_eq!(items[1].connections, Some(3));

            // When tcp_connections_by_pid fails (None), list is still returned cleanly without counts.
            let mut allowlist2 = HashMap::new();
            let items_no_stats = super::super::collect_snapshot_items(
                &refs,
                RuleScope::App,
                "app",
                &mut allowlist2,
                None,
            );
            assert_eq!(items_no_stats.len(), 2);
            assert!(items_no_stats.iter().all(|item| item.connections.is_none()));
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn process_picker_exact_counts_real_established_tcp_sockets_on_linux() {
            use std::net::{TcpListener, TcpStream};

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let _client = TcpStream::connect(addr).unwrap();
            let (_server, _) = listener.accept().unwrap();

            let exe = std::env::current_exe().unwrap();
            let name = exe.file_name().unwrap().to_string_lossy().into_owned();
            let catalog = super::super::ProcessCatalog::new();
            let exact = catalog.running("exact").unwrap();
            let ours = exact
                .iter()
                .find(|item| item.name == name)
                .expect("текущий тестовый процесс должен быть в списке exact");
            assert!(
                ours.connections.unwrap_or(0) >= 2,
                "ожидалось не менее 2 установленных TCP-сокетов у тестового процесса, получено: {:?}",
                ours.connections
            );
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
                .running("app")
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
