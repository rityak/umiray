use crate::{relay, Check, Options};
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};
use tempfile::TempDir;
use umiray_core::{
    crypto::{SecretKey, StorageCipher},
    domain::{EngineKind, ProfileDocument, Revision, Rule, RuleAction, RuleMatcher},
    storage::ProfileStore,
};
#[cfg(windows)]
use umiray_service::ipc::spawn_loopback_server as listen;
#[cfg(unix)]
use umiray_service::ipc::spawn_service_server as listen;
use umiray_service::{
    ipc::{ServiceClient, ServiceOp as Op, ServiceResponseEnvelope as Reply, ServiceServerHandle},
    probe::probe_http_proxy_transfer,
    ClientActor, ConnectionState, ServiceRuntime, ServiceSnapshot,
};

const IO: Duration = Duration::from_secs(5);
const STALL: Duration = Duration::from_secs(2);
const SIZE: usize = 65536;

fn reply(mut stream: TcpStream, stall: bool) -> std::io::Result<()> {
    // В Windows принятый сокет может наследовать неблокирующий режим listener.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(IO))?;
    stream.set_write_timeout(Some(IO))?;
    let mut request = [0; 4096];
    let mut pos = 0;
    while pos < request.len() {
        let n = match stream.read(&mut request[pos..]) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if n == 0 {
            return Ok(());
        }
        pos += n;
        if request[..pos].windows(4).any(|s| s == b"\r\n\r\n") {
            break;
        }
    }
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Length: {SIZE}\r\nConnection: close\r\n\r\n"
    )?;
    stream.write_all(&vec![42; if stall { 16384 } else { SIZE }])?;
    if stall {
        thread::sleep(STALL + Duration::from_secs(1))
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn serve(listener: TcpListener) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { break };
        let _ = reply(stream, false);
    }
}

// Отдельный экземпляр службы, транспорт и каталог. Результаты IPC и конфиги не пишем в журнал.
enum Profile<'a> {
    Synthetic,
    File(&'a std::path::Path),
    Relay(u16),
}

struct Bench {
    client: ServiceClient,
    _server: ServiceServerHandle,
    work: TempDir,
    port: u16,
    stall: Arc<AtomicBool>,
    origin: String,
}
impl Bench {
    fn new(root: &TempDir, engine: EngineKind, profile: Profile<'_>) -> Check<Self> {
        let work = tempfile::tempdir_in(root).map_err(|_| "tempdir")?;
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|_| "origin_bind")?;
        let origin = listener
            .local_addr()
            .map_err(|_| "origin_addr")?
            .to_string();
        let stall = Arc::new(AtomicBool::new(false));
        let owner = Arc::downgrade(&stall);
        listener
            .set_nonblocking(true)
            .map_err(|_| "origin_socket")?;
        thread::spawn(move || {
            while owner.strong_count() > 0 {
                match listener.accept() {
                    Ok((socket, _)) => {
                        let Some(mode) = owner.upgrade() else { break };
                        let paused = mode.load(Ordering::SeqCst);
                        thread::spawn(move || {
                            let _ = reply(socket, paused);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(_) => break,
                }
            }
        });
        let port = free_port()?;
        let mut doc = ProfileDocument::default();
        doc.connection_profiles[0].engine = engine;
        doc.connection_profiles[0].vpn_settings.mixed_port = port;
        if !matches!(profile, Profile::Relay(_)) {
            doc.route_profiles[0].rules.push(Rule {
                id: "direct-test".into(),
                matcher: RuleMatcher::Cidr {
                    value: "127.0.0.1/32".into(),
                    no_resolve: true,
                },
                action: RuleAction::Direct,
                only_engines: None,
            });
        }
        let mut store =
            ProfileStore::open_in_memory(StorageCipher::Encrypted(SecretKey::generate()))
                .map_err(|_| "sqlite")?;
        store
            .save_profile(Revision(1), doc, "test", "seed")
            .map_err(|_| "seed")?;
        let addr = origin.clone();
        let probe_stalled = stall.clone();
        let rt = ServiceRuntime::new(store, "acceptance")
            .map_err(|_| "runtime")?
            .with_runtime_dir(work.path().join("runtime"))
            .with_profile_db_path(work.path().join("test.db"))
            .with_tunnel_verifier(Box::new(move |_| {
                let deadline = if probe_stalled.load(Ordering::SeqCst) {
                    STALL
                } else {
                    IO
                };
                probe_http_proxy_transfer(port, &addr, "/probe", deadline)
            }));
        let server =
            listen(work.path().join("ipc"), Arc::new(Mutex::new(rt))).map_err(|_| "ipc_bind")?;
        let client = ServiceClient::new(server.endpoint().clone(), ClientActor::Gui)
            .with_timeout(Duration::from_secs(25));
        let b = Self {
            client,
            _server: server,
            work,
            port,
            stall,
            origin,
        };
        let payload = match profile {
            Profile::File(path) => {
                let file = fs::File::open(path).map_err(|_| "profile_read")?;
                if !file
                    .metadata()
                    .is_ok_and(|m| m.is_file() && m.len() <= 1024 * 1024)
                {
                    return Err("profile_size");
                }
                let mut text = String::new();
                file.take(1024 * 1024 + 1)
                    .read_to_string(&mut text)
                    .map_err(|_| "profile_read")?;
                if text.len() > 1024 * 1024 {
                    return Err("profile_size");
                }
                text
            }
            Profile::Synthetic => {
                format!("vless://{}@127.0.0.1:1?sni=localhost#Synthetic", relay::ID)
            }
            Profile::Relay(port) => format!("vless://{}@127.0.0.1:{port}#Relay", relay::ID),
        };
        let result = b.send(Op::ImportSubscription {
            expected_revision: b.snapshot()?.revision,
            source_id: "test".into(),
            source_name: "test".into(),
            source_url: None,
            raw_payload: payload,
        })?;
        if !matches!(result, Reply::SubscriptionImported { added: 1, .. })
            || !matches!(b.snapshot()?.active_target, Some(RuleAction::Node { .. }))
        {
            return Err("expected_one_node");
        }
        let compatibility = b.send(Op::AnalyzeEngineSwitch {
            target_engine: engine,
        })?;
        if !matches!(compatibility,Reply::EngineCompatibility{report} if report.can_activate && report.compatible_node_ids.len()==1)
        {
            return Err("incompatible_node");
        }
        Ok(b)
    }
    fn send(&self, op: Op) -> Check<Reply> {
        match self.client.send(op, None).map_err(|_| "ipc")? {
            Reply::Error { code, .. } => Err(match code.as_str() {
                "core_spawn_failed" => "core_spawn_failed",
                "incompatible_engine" => "incompatible_engine",
                "parse_error" => "parse_error",
                "revision_conflict" => "revision_conflict",
                "core_not_installed" => "missing_or_bad_hash",
                "ruleset_materialize_failed" => "ruleset_materialize_failed",
                "compile_error" => "compile_error",
                _ => "service_error",
            }),
            other => Ok(other),
        }
    }
    fn snapshot(&self) -> Check<ServiceSnapshot> {
        if let Reply::Snapshot { snapshot, .. } = self.send(Op::GetSnapshot)? {
            Ok(snapshot)
        } else {
            Err("snapshot")
        }
    }
    fn direct(&self) -> Check {
        let res = self.send(Op::SelectTarget {
            expected_revision: self.snapshot()?.revision,
            target: Some(RuleAction::Direct),
        })?;
        if !matches!(res, Reply::MutationApplied { .. })
            || self.snapshot()?.active_target != Some(RuleAction::Direct)
        {
            return Err("direct_selection");
        }
        Ok(())
    }
    fn connect(&self, tun: bool) -> Check<String> {
        match self.send(Op::Connect {
            enable_tun: Some(tun),
            verify_tunnel: true,
        })? {
            Reply::Connected {
                snapshot,
                probe: Some(p),
                ..
            } if p.reachable && p.transferred_bytes == SIZE => match snapshot.connection {
                ConnectionState::Connected {
                    mixed_port,
                    config_sha256,
                    ..
                } if mixed_port == self.port => {
                    for entry in
                        fs::read_dir(self.work.path().join("runtime")).map_err(|_| "runtime_dir")?
                    {
                        let name = entry.map_err(|_| "runtime_entry")?.file_name();
                        let name = name.to_string_lossy();
                        if name.starts_with("runtime-")
                            && (name.ends_with(".yaml") || name.ends_with(".json"))
                        {
                            return Err("runtime_config_retained");
                        }
                    }
                    Ok(config_sha256)
                }
                _ => Err("wrong_port"),
            },
            Reply::ChangeRolledBack { probe, .. }
            | Reply::Connected {
                probe: Some(probe), ..
            } => {
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"failed_probe","bytes":probe.transferred_bytes,"reachable":probe.reachable,"latency_ms":probe.latency_ms})
                );
                Err(match probe.transferred_bytes {
                    0 => "probe_empty",
                    SIZE => "probe_transport_error",
                    _ => "probe_wrong_size",
                })
            }
            Reply::Connected { probe: None, .. } => Err("probe_missing"),
            _ => Err("unexpected_connect_reply"),
        }
    }
    fn disconnect(&self) -> Check {
        if !matches!(self.send(Op::Disconnect)?, Reply::Disconnected { .. })
            || !matches!(self.snapshot()?.connection, ConnectionState::Disconnected)
        {
            return Err("disconnect");
        }
        if TcpStream::connect(("127.0.0.1", self.port)).is_ok() {
            return Err("port_still_open");
        }
        Ok(())
    }
}

fn free_port() -> Check<u16> {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .map_err(|_| "free_port")
}

pub fn proxy(dir: &TempDir, engine: EngineKind, opt: Option<&Options>) -> Check {
    let b = Bench::new(
        dir,
        engine,
        opt.and_then(|o| o.profile.as_deref())
            .map_or(Profile::Synthetic, Profile::File),
    )?;
    if opt.is_some_and(|o| o.profile.is_none()) {
        b.direct()?;
    }
    b.connect(false)?;
    if let Some(url) = opt.and_then(|o| o.url.as_ref()) {
        let proxy =
            ureq::Proxy::new(format!("http://127.0.0.1:{}", b.port)).map_err(|_| "proxy_url")?;
        let agent = ureq::AgentBuilder::new()
            .proxy(proxy)
            .redirects(0)
            .timeout(Duration::from_secs(20))
            .build();
        let response = agent.get(url).call().map_err(|_| "https_request")?;
        if response.status() != 200 {
            return Err("https_status");
        }
        response
            .into_reader()
            .read_exact(&mut [0; 32768])
            .map_err(|_| "https_short_read")?;
    }
    b.disconnect()
}

pub fn config(dir: &TempDir, engine: EngineKind) -> Check {
    let port = free_port()?;
    let b = Bench::new(dir, engine, Profile::Relay(port))?;
    let origin: std::net::SocketAddr = b.origin.parse().map_err(|_| "origin_addr")?;
    let relay = relay::start(b.work.path(), port, origin.port())?;
    let first = b.connect(false)?;
    drop(relay);
    let loss = probe_http_proxy_transfer(b.port, &b.origin, "/probe", STALL);
    if loss.reachable || loss.transferred_bytes >= SIZE {
        return Err("unexpected_direct_bypass");
    }
    if TcpStream::connect(("127.0.0.1", b.port)).is_err() {
        return Err("proxy_died");
    }
    b.disconnect()?;
    b.direct()?;
    let second = b.connect(false)?;
    if first == second {
        return Err("config_unchanged");
    }
    b.disconnect()
}

pub fn swap(dir: &TempDir) -> Check {
    let b = Bench::new(dir, EngineKind::Mihomo, Profile::Synthetic)?;
    b.connect(false)?;
    let response = b.send(Op::SwitchEngine {
        expected_revision: b.snapshot()?.revision,
        engine: EngineKind::SingBox,
    })?;
    if !matches!(response,Reply::VerifiedChangeApplied{probe,..} if probe.reachable && probe.transferred_bytes==SIZE)
    {
        return Err("swap_transfer");
    }
    let Reply::Settings { revision, bundle } = b.send(Op::GetSettings)? else {
        return Err("settings_read");
    };
    let mut settings = bundle.vpn;
    settings.sniffer_enabled = !settings.sniffer_enabled;
    let before = b.snapshot()?;
    let response = b.send(Op::UpdateVpnSettings {
        expected_revision: revision,
        settings: settings.clone(),
        verify_tunnel: true,
    })?;
    let Reply::VerifiedChangeApplied {
        revision: rev,
        snapshot,
        probe,
        ..
    } = response
    else {
        return Err("settings_unverified");
    };
    let ConnectionState::Connected {
        pid, config_sha256, ..
    } = snapshot.connection
    else {
        return Err("settings_disconnected");
    };
    if !matches!(before.connection,ConnectionState::Connected{pid:old,config_sha256:sha,..} if old != pid && config_sha256 != sha)
        || probe.transferred_bytes != SIZE
    {
        return Err("settings_not_live");
    }
    settings.sniffer_enabled = !settings.sniffer_enabled;
    b.stall.store(true, Ordering::SeqCst);
    let response = b.send(Op::UpdateVpnSettings {
        expected_revision: rev,
        settings,
        verify_tunnel: true,
    })?;
    b.stall.store(false, Ordering::SeqCst);
    let restored = b.snapshot()?;
    if !matches!(response,Reply::ChangeRolledBack{restored_revision,probe,..} if restored_revision==rev && probe.transferred_bytes==16384)
        || restored.revision != rev
        || !matches!(restored.connection,ConnectionState::Connected{pid:new,config_sha256:sha,..} if new != pid && config_sha256 == sha)
        || probe_http_proxy_transfer(b.port, &b.origin, "/probe", IO).transferred_bytes != SIZE
    {
        return Err("settings_restore_failed");
    }
    b.stall.store(true, Ordering::SeqCst);
    let response = b.send(Op::SwitchEngine {
        expected_revision: rev,
        engine: EngineKind::Mihomo,
    })?;
    b.stall.store(false, Ordering::SeqCst);
    if !matches!(response,Reply::ChangeRolledBack{restored_revision,probe,..} if restored_revision==rev && probe.transferred_bytes==16384 && !probe.passes_stall_check())
    {
        return Err("rollback");
    }
    let snap = b.snapshot()?;
    if snap.revision != rev
        || !matches!(snap.connection,ConnectionState::Connected{engine:EngineKind::SingBox,mixed_port,..} if mixed_port==b.port)
    {
        return Err("restored_state");
    }
    let p = probe_http_proxy_transfer(b.port, &b.origin, "/probe", IO);
    if !p.reachable || p.transferred_bytes != SIZE {
        return Err("restored_transfer");
    }
    b.disconnect()
}

#[cfg(target_os = "linux")]
pub fn tun(engine: EngineKind, guarded: bool) -> Check {
    fn device() -> Check<String> {
        let out = std::process::Command::new("ip")
            .args(["-j", "route", "get", "203.0.113.1"])
            .output()
            .map_err(|_| "route_read")?;
        let data: serde_json::Value =
            serde_json::from_slice(&out.stdout).map_err(|_| "route_json")?;
        data[0]["dev"].as_str().map(String::from).ok_or("no_route")
    }
    fn transfer() -> Check {
        let agent = ureq::AgentBuilder::new()
            .try_proxy_from_env(false)
            .timeout_connect(Duration::from_secs(3))
            .timeout(Duration::from_secs(5))
            .build();
        let response = agent
            .get("http://203.0.113.1:19876/probe")
            .call()
            .map_err(|_| "tun_http")?;
        let mut body = [0; SIZE];
        response
            .into_reader()
            .read_exact(&mut body)
            .map_err(|_| "tun_read")?;
        if body != [42; SIZE] {
            return Err("tun_payload");
        }
        Ok(())
    }
    let dir = tempfile::tempdir().map_err(|_| "tempdir")?;
    let b = Bench::new(&dir, engine, Profile::Synthetic)?;
    b.direct()?;
    if device()? != "lab0" {
        return Err("baseline_route");
    }
    if guarded {
        let response = b.send(Op::UpdateProtection {
            expected_revision: b.snapshot()?.revision,
            policy: crate::network::guard_policy(),
        })?;
        if !matches!(response, Reply::MutationApplied { .. }) {
            return Err("guard_update");
        }
    } else {
        transfer()?;
    }
    b.connect(true)?;
    let dev = device()?;
    // Netlink видит интерфейсы текущего netns даже при общем с хостом sysfs.
    let link = std::process::Command::new("ip")
        .args(["-j", "-d", "link", "show", "dev", &dev])
        .output()
        .map_err(|_| "tun_route")?;
    let info: serde_json::Value = serde_json::from_slice(&link.stdout).map_err(|_| "tun_route")?;
    if info[0]["linkinfo"]["info_data"]["type"] != "tun" {
        return Err("tun_route");
    }
    transfer()?;
    b.disconnect()?;
    if device()? != "lab0" {
        return Err("route_restore");
    }
    if guarded {
        Ok(())
    } else {
        transfer()
    }
}
