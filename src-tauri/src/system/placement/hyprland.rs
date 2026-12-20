//! Управление своим окном через родной IPC Hyprland (проверено на 0.57.2, T-214).
//!
//! - Ищет окно строго по PID и классу клиента, адресует действия через `address:<addr>`,
//!   независимо от фокуса.
//! - Поддерживает Lua-диспетчеры Hyprland 0.57+ (`hl.dsp.window.*` с явными
//!   `action = "enable" / "disable"`, без слепого toggle) и классический IPC (`setfloating` /
//!   `settiled`) для более старых версий.
//! - При первом открытии в плавающем режиме (или возврате из тайлинга) ограничивает размер
//!   1000 × 700 доступной рабочей областью монитора и центрирует окно по точным координатам
//!   без перехвата фокуса.

use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::time::{sleep, timeout};

use crate::error::{AppError, Result};

const DEFAULT_WIDTH: i32 = 1000;
const DEFAULT_HEIGHT: i32 = 700;
const MIN_WIDTH: i32 = 320;
const MIN_HEIGHT: i32 = 240;

static INITIAL_GEOMETRY_APPLIED: AtomicBool = AtomicBool::new(false);

pub(super) fn socket_path() -> Option<PathBuf> {
    let sig = std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE")?;
    if sig.is_empty() {
        return None;
    }
    let bases = [
        std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from),
        Some(PathBuf::from("/tmp")),
    ];
    for base in bases.into_iter().flatten() {
        let candidate = base.join("hypr").join(&sig).join(".socket.sock");
        if candidate
            .metadata()
            .ok()
            .is_some_and(|meta| meta.file_type().is_socket())
        {
            return Some(candidate);
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClientWindow {
    address: String,
    floating: bool,
    monitor: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Geometry {
    x: i32,
    y: i32,
    width: i32,
    height: i32,
}

fn valid_address(addr: &str) -> bool {
    let Some(hex) = addr.strip_prefix("0x").or_else(|| addr.strip_prefix("0X")) else {
        return false;
    };
    !hex.is_empty() && hex.len() <= 16 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn find_our_window(clients: &Value, pid: u32) -> Option<ClientWindow> {
    let app = crate::paths::APP_NAME;
    clients.as_array()?.iter().find_map(|w| {
        let w_pid = w["pid"].as_u64()? as u32;
        if w_pid != pid {
            return None;
        }
        let class = w["class"].as_str().unwrap_or_default();
        let initial = w["initialClass"].as_str().unwrap_or_default();
        if class != app && initial != app {
            return None;
        }
        let address = w["address"].as_str()?.to_string();
        if !valid_address(&address) {
            return None;
        }
        Some(ClientWindow {
            address,
            floating: w["floating"].as_bool().unwrap_or(false),
            monitor: w["monitor"].as_i64().unwrap_or(0),
        })
    })
}

/// Расчёт начального размера (не более 1000 × 700) и центрированной позиции
/// внутри рабочей области монитора (с учётом scale, transform и reserved-панелей).
fn compute_centered_geometry(monitors: &Value, monitor_id: i64) -> Option<Geometry> {
    let list = monitors.as_array()?;
    let mon = list
        .iter()
        .find(|m| m["id"].as_i64() == Some(monitor_id))
        .or_else(|| list.iter().find(|m| m["focused"].as_bool() == Some(true)))
        .or_else(|| list.first())?;

    let raw_w = mon["width"].as_f64()?;
    let raw_h = mon["height"].as_f64()?;
    let transform = mon["transform"].as_u64().unwrap_or(0);
    let (phys_w, phys_h) = if transform % 2 == 1 {
        (raw_h, raw_w)
    } else {
        (raw_w, raw_h)
    };
    let scale = mon["scale"].as_f64().unwrap_or(1.0).max(0.1);
    let logical_w = (phys_w / scale).floor() as i32;
    let logical_h = (phys_h / scale).floor() as i32;

    let reserved = mon["reserved"].as_array();
    let res = |idx: usize| -> i32 {
        reserved
            .and_then(|arr| arr.get(idx))
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0) as i32
    };
    let left = res(0);
    let top = res(1);
    let right = res(2);
    let bottom = res(3);

    let mon_x = mon["x"].as_i64().unwrap_or(0) as i32;
    let mon_y = mon["y"].as_i64().unwrap_or(0) as i32;

    let work_x = mon_x + left;
    let work_y = mon_y + top;
    let work_w = (logical_w - left - right).max(MIN_WIDTH);
    let work_h = (logical_h - top - bottom).max(MIN_HEIGHT);

    let width = DEFAULT_WIDTH.min(work_w);
    let height = DEFAULT_HEIGHT.min(work_h);
    let x = work_x + (work_w - width) / 2;
    let y = work_y + (work_h - height) / 2;

    Some(Geometry {
        x,
        y,
        width,
        height,
    })
}

async fn send_command(path: &Path, command: &str) -> Result<String> {
    let mut stream = UnixStream::connect(path)
        .await
        .map_err(|e| AppError::io(format!("hyprland ipc: {e}")))?;
    stream
        .write_all(command.as_bytes())
        .await
        .map_err(|e| AppError::io(format!("hyprland ipc write: {e}")))?;
    let _ = stream.shutdown().await;
    let mut reply = String::new();
    stream
        .read_to_string(&mut reply)
        .await
        .map_err(|e| AppError::io(format!("hyprland ipc read: {e}")))?;
    Ok(reply)
}

async fn request_json(path: &Path, command: &str) -> Result<Value> {
    let text = send_command(path, command).await?;
    serde_json::from_str(&text).map_err(|e| AppError::io(format!("hyprland json ({command}): {e}")))
}

fn is_ok_reply(reply: &str) -> bool {
    reply.trim().eq_ignore_ascii_case("ok")
}

fn needs_classic_fallback(reply: &str) -> bool {
    let lower = reply.to_ascii_lowercase();
    lower.contains("invalid dispatcher") || lower.contains("does not exist")
}

/// Отправляет команду в Lua IPC Hyprland 0.57+, а при ответе старой версии (`Invalid dispatcher`)
/// автоматически переключается на классический синтаксис Hyprland.
async fn dispatch_with_fallback(
    path: &Path,
    lua_cmd: &str,
    classic_cmd: &str,
    use_classic: &mut bool,
) -> Result<()> {
    if !*use_classic {
        let reply = send_command(path, lua_cmd).await?;
        if is_ok_reply(&reply) {
            return Ok(());
        }
        if needs_classic_fallback(&reply) {
            *use_classic = true;
        } else {
            return Err(AppError::io(format!(
                "hyprland dispatch отклонён: {}",
                reply.trim()
            )));
        }
    }
    let reply = send_command(path, classic_cmd).await?;
    if is_ok_reply(&reply) {
        Ok(())
    } else {
        Err(AppError::io(format!(
            "hyprland classic dispatch отклонён: {}",
            reply.trim()
        )))
    }
}

async fn apply_to_socket(
    path: &Path,
    pid: u32,
    floating: bool,
    on_show: bool,
    first_geometry_applied: &AtomicBool,
) -> Result<()> {
    let window = loop {
        let clients = request_json(path, "j/clients").await?;
        if let Some(found) = find_our_window(&clients, pid) {
            break found;
        }
        sleep(Duration::from_millis(60)).await;
    };

    let mut use_classic = false;
    let addr = &window.address;
    let lua_float = format!(
        "dispatch hl.dsp.window.float({{ action = \"{}\", window = \"address:{addr}\" }})",
        if floating { "enable" } else { "disable" }
    );
    let classic_float = if floating {
        format!("dispatch setfloating address:{addr}")
    } else {
        format!("dispatch settiled address:{addr}")
    };
    dispatch_with_fallback(path, &lua_float, &classic_float, &mut use_classic).await?;

    if floating {
        let first_time = !first_geometry_applied.load(Ordering::Relaxed);
        let should_position = first_time || !window.floating || !on_show;
        if should_position {
            if let Ok(monitors) = request_json(path, "j/monitors").await {
                if let Some(geom) = compute_centered_geometry(&monitors, window.monitor) {
                    let lua_resize = format!(
                        "dispatch hl.dsp.window.resize({{ x = {}, y = {}, relative = false, window = \"address:{addr}\" }})",
                        geom.width, geom.height
                    );
                    let classic_resize = format!(
                        "dispatch resizewindowpixel exact {} {},address:{addr}",
                        geom.width, geom.height
                    );
                    dispatch_with_fallback(path, &lua_resize, &classic_resize, &mut use_classic)
                        .await?;

                    let lua_move = format!(
                        "dispatch hl.dsp.window.move({{ x = {}, y = {}, relative = false, window = \"address:{addr}\" }})",
                        geom.x, geom.y
                    );
                    let classic_move = format!(
                        "dispatch movewindowpixel exact {} {},address:{addr}",
                        geom.x, geom.y
                    );
                    dispatch_with_fallback(path, &lua_move, &classic_move, &mut use_classic)
                        .await?;
                    first_geometry_applied.store(true, Ordering::Relaxed);
                }
            }
        }
    }
    Ok(())
}

pub(super) async fn apply(path: PathBuf, floating: bool, on_show: bool) -> Result<()> {
    timeout(
        Duration::from_secs(2),
        apply_to_socket(
            &path,
            std::process::id(),
            floating,
            on_show,
            &INITIAL_GEOMETRY_APPLIED,
        ),
    )
    .await
    .map_err(|_| AppError::io("Hyprland не подтвердил переключение окна"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{Arc, Mutex};
    use tokio::net::UnixListener;

    #[test]
    fn finds_only_our_pid_and_class_ignoring_focused_foreign_windows() {
        let clients = json!([
            {"address": "0x1111", "pid": 999, "class": crate::paths::APP_NAME, "floating": false, "monitor": 0, "focusHistoryID": 0},
            {"address": "0x2222", "pid": 42, "class": "firefox", "floating": false, "monitor": 0, "focusHistoryID": 0},
            {"address": "0xdeadbeef", "pid": 42, "class": crate::paths::APP_NAME, "floating": false, "monitor": 1, "focusHistoryID": 3}
        ]);
        let found = find_our_window(&clients, 42).unwrap();
        assert_eq!(found.address, "0xdeadbeef");
        assert_eq!(found.monitor, 1);
        assert!(!found.floating);
        assert_eq!(find_our_window(&clients, 100), None);
    }

    #[test]
    fn rejects_malformed_addresses() {
        assert!(valid_address("0x5581d268b500"));
        assert!(!valid_address("0x123;os.execute()"));
        assert!(!valid_address("5581d268b500"));
        assert!(!valid_address("0x"));
    }

    #[test]
    fn computes_centered_geometry_clamped_to_work_area_with_scale_and_transform() {
        let monitors = json!([
            {
                "id": 0,
                "x": 5120,
                "y": 360,
                "width": 1920,
                "height": 1080,
                "scale": 1.0,
                "transform": 0,
                "reserved": [0, 40, 0, 0]
            },
            {
                "id": 1,
                "x": 0,
                "y": 0,
                "width": 1440,
                "height": 1200,
                "scale": 2.0,
                "transform": 0,
                "reserved": [10, 40, 10, 20]
            },
            {
                "id": 2,
                "x": 1000,
                "y": 0,
                "width": 1920,
                "height": 1080,
                "scale": 1.0,
                "transform": 1,
                "reserved": [0, 40, 0, 0]
            }
        ]);

        // 1920x1080 with top bar 40px -> work area 1920x1040 at (5120, 400).
        // 1000x700 centered -> x = 5120 + 460 = 5580, y = 400 + 170 = 570.
        assert_eq!(
            compute_centered_geometry(&monitors, 0),
            Some(Geometry {
                x: 5580,
                y: 570,
                width: 1000,
                height: 700,
            })
        );

        // Scaled small screen: logical 720x600 minus reserved [10,40,10,20] -> work 700x540 at (10,40).
        // Clamped to 700x540 -> x=10, y=40.
        assert_eq!(
            compute_centered_geometry(&monitors, 1),
            Some(Geometry {
                x: 10,
                y: 40,
                width: 700,
                height: 540,
            })
        );

        // Rotated 90deg (transform=1): logical 1080x1920 minus top 40 -> work 1080x1880 at (1000, 40).
        // 1000x700 centered -> x = 1000 + 40 = 1040, y = 40 + 590 = 630.
        assert_eq!(
            compute_centered_geometry(&monitors, 2),
            Some(Geometry {
                x: 1040,
                y: 630,
                width: 1000,
                height: 700,
            })
        );
    }

    async fn spawn_mock_hyprland(
        classic_only: bool,
        initially_floating: bool,
        pid: u32,
    ) -> (
        PathBuf,
        Arc<Mutex<Vec<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let dir = std::env::temp_dir().join(format!(
            "umiray-hypr-test-{}-{}",
            std::process::id(),
            getrandom::u64().unwrap_or(1)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join(".socket.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&commands);
        let mapped = Arc::new(AtomicBool::new(false));
        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut cmd = String::new();
                let _ = stream.read_to_string(&mut cmd).await;
                let reply = if cmd == "j/clients" {
                    if mapped.swap(true, Ordering::SeqCst) {
                        json!([
                            {"address": "0xbeef01", "pid": pid + 1, "class": "other", "floating": false, "monitor": 0},
                            {"address": "0xabc123", "pid": pid, "class": crate::paths::APP_NAME, "floating": initially_floating, "monitor": 0}
                        ])
                        .to_string()
                    } else {
                        "[]".to_string()
                    }
                } else if cmd == "j/monitors" {
                    json!([{
                        "id": 0, "x": 0, "y": 0, "width": 1920, "height": 1080,
                        "scale": 1.0, "transform": 0, "reserved": [0, 40, 0, 0]
                    }])
                    .to_string()
                } else if classic_only && cmd.contains("hl.dsp.") {
                    "Invalid dispatcher, requested \"hl.dsp.window.float\" does not exist"
                        .to_string()
                } else {
                    recorded.lock().unwrap().push(cmd);
                    "ok".to_string()
                };
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        (sock, commands, handle)
    }

    #[tokio::test]
    async fn hyprland_057_lua_ipc_explicitly_floats_resizes_centers_and_tiles_by_address() {
        let (sock, commands, server) = spawn_mock_hyprland(false, false, 777).await;
        let first_done = AtomicBool::new(false);

        apply_to_socket(&sock, 777, true, true, &first_done)
            .await
            .unwrap();
        assert!(first_done.load(Ordering::Relaxed));
        assert_eq!(
            *commands.lock().unwrap(),
            vec![
                "dispatch hl.dsp.window.float({ action = \"enable\", window = \"address:0xabc123\" })",
                "dispatch hl.dsp.window.resize({ x = 1000, y = 700, relative = false, window = \"address:0xabc123\" })",
                "dispatch hl.dsp.window.move({ x = 460, y = 210, relative = false, window = \"address:0xabc123\" })",
            ]
        );

        commands.lock().unwrap().clear();
        apply_to_socket(&sock, 777, false, false, &first_done)
            .await
            .unwrap();
        assert_eq!(
            *commands.lock().unwrap(),
            vec!["dispatch hl.dsp.window.float({ action = \"disable\", window = \"address:0xabc123\" })"]
        );

        server.abort();
        let _ = std::fs::remove_dir_all(sock.parent().unwrap());
    }

    #[tokio::test]
    async fn hyprland_classic_ipc_fallback_uses_setfloating_settiled_and_exact_geometry() {
        let (sock, commands, server) = spawn_mock_hyprland(true, false, 888).await;
        let first_done = AtomicBool::new(false);

        apply_to_socket(&sock, 888, true, true, &first_done)
            .await
            .unwrap();
        assert_eq!(
            *commands.lock().unwrap(),
            vec![
                "dispatch setfloating address:0xabc123",
                "dispatch resizewindowpixel exact 1000 700,address:0xabc123",
                "dispatch movewindowpixel exact 460 210,address:0xabc123",
            ]
        );

        commands.lock().unwrap().clear();
        apply_to_socket(&sock, 888, false, false, &first_done)
            .await
            .unwrap();
        assert_eq!(
            *commands.lock().unwrap(),
            vec!["dispatch settiled address:0xabc123"]
        );

        server.abort();
        let _ = std::fs::remove_dir_all(sock.parent().unwrap());
    }
}
