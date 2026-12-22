//! Одноразовый VLESS-сервер для отрицательной проверки. Слушает только loopback,
//! допускает только тестовый HTTP-сервер на том же компьютере.
use crate::Check;
use serde_json::json;
use std::{
    fs,
    net::TcpStream,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::Duration,
};
use umiray_core::{
    deps::{
        default_cores_cache_dir, load_verified_installed_core, pinned_core_for_current_platform,
    },
    domain::EngineKind,
};

pub const ID: &str = "11111111-2222-3333-4444-555555555555";
pub struct Relay(Child);
impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn start(dir: &Path, port: u16, origin: u16) -> Check<Relay> {
    let spec = pinned_core_for_current_platform(EngineKind::SingBox).ok_or("unsupported")?;
    let core =
        load_verified_installed_core(spec, &default_cores_cache_dir()).ok_or("relay_missing")?;
    let config = json!({
        "inbounds":[{"type":"vless","listen":"127.0.0.1","listen_port":port,"users":[{"uuid":ID}]}],
        "outbounds":[{"type":"direct","tag":"local"}],
        "route":{"rules":[
            {"ip_cidr":["127.0.0.1/32"],"port":[origin],"action":"route","outbound":"local"},
            {"action":"reject"}
        ]}
    });
    let path = dir.join("relay.json");
    fs::write(&path, config.to_string()).map_err(|_| "relay_config")?;
    let mut relay = Relay(
        Command::new(core.binary_path)
            .arg("run")
            .arg("-c")
            .arg(path)
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "relay_spawn")?,
    );
    for _ in 0..100 {
        if relay.0.try_wait().map_err(|_| "relay_status")?.is_some() {
            return Err("relay_exit");
        }
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return Ok(relay);
        }
        thread::sleep(Duration::from_millis(40));
    }
    Err("relay_timeout")
}
