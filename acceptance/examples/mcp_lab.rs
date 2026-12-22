//! Одноразовая служба для проверки настоящего CLI через внешний MCP-клиент.
//! Не принимает путь к работающей службе или произвольные IPC-команды.
use std::{
    io::{self, BufRead, Read, Write},
    net::TcpListener,
    process::{Child, Command, Stdio},
    thread,
    time::Duration,
};
use umiray_core::domain::RuleAction;
use umiray_service::{
    ipc::{ServiceClient, ServiceEndpoint, ServiceOp as Op, ServiceResponseEnvelope as Reply},
    probe::probe_http_proxy_transfer,
    ClientActor, ConnectionState,
};

struct Service(Child);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::Builder::new().prefix("lab-").tempdir_in(".")?;
    let root = dir.path();
    let socket = root.join("ipc");
    // У завершившегося дочернего процесса есть реальный PID на обеих ОС.
    let mut exited = Command::new(
        std::env::current_dir()?.join(format!("umiray{}", std::env::consts::EXE_SUFFIX)),
    )
    .arg("--help")
    .stdout(Stdio::null())
    .spawn()?;
    let dead = exited.id();
    exited.wait()?;
    let run = root.join("run");
    std::fs::create_dir(&run)?;
    let stale = run.join(format!("runtime-singbox-{dead}.json"));
    let live = run.join(format!("runtime-mihomo-{}-5.yaml", std::process::id()));
    std::fs::write(&stale, b"test")?;
    std::fs::write(&live, b"test")?;
    let mut child = Command::new(
        std::env::current_dir()?.join(format!("umiray-service{}", std::env::consts::EXE_SUFFIX)),
    );
    child.arg("--serve");
    for (flag, file) in [
        ("--socket", "ipc"),
        ("--db", "profile.db"),
        ("--key", "key"),
        ("--lock", "lock"),
        ("--runtime-dir", "run"),
        ("--mcp-guard", "guard"),
    ] {
        child.arg(flag).arg(root.join(file));
    }
    let _service = Service(child.stdin(Stdio::null()).stdout(Stdio::null()).spawn()?);
    let client = ServiceClient::new(
        ServiceEndpoint::from_platform_path(&socket),
        ClientActor::Gui,
    );
    for _ in 0..100 {
        if matches!(
            client.send(Op::Handshake, None),
            Ok(Reply::HandshakeOk { .. })
        ) {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if stale.exists() || !live.exists() {
        return Err("runtime cleanup".into());
    }
    let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let Reply::Settings { revision, bundle } = client.send(Op::GetSettings, None)? else {
        return Err("settings".into());
    };
    let mut settings = bundle.vpn;
    settings.mixed_port = port;
    if !matches!(
        client.send(
            Op::UpdateVpnSettings {
                expected_revision: revision,
                settings,
                verify_tunnel: false
            },
            None
        )?,
        Reply::MutationApplied { .. }
    ) {
        return Err("port".into());
    }
    println!("{}", root.file_name().unwrap().to_string_lossy());
    io::stdout().flush()?;
    for line in io::stdin().lock().lines() {
        let line = line?;
        let Reply::Snapshot { snapshot, .. } = client.send(Op::GetSnapshot, None)? else {
            break;
        };
        let expected_revision = snapshot.revision;
        let op = match line.trim() {
            "on" | "off" => Op::SetMcpEnabled {
                expected_revision,
                enabled: line.trim() == "on",
            },
            "direct" => Op::SelectTarget {
                expected_revision,
                target: Some(RuleAction::Direct),
            },
            "probe" => {
                if !matches!(snapshot.connection,ConnectionState::Connected{mixed_port,..} if mixed_port==port)
                {
                    break;
                }
                let server = TcpListener::bind("127.0.0.1:0")?;
                let addr = server.local_addr()?.to_string();
                thread::spawn(move || -> io::Result<()> {
                    let (mut stream, _) = server.accept()?;
                    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
                    let mut buf = [0; 4096];
                    let mut used = 0;
                    while !buf[..used].windows(4).any(|p| p == b"\r\n\r\n") {
                        let n = stream.read(&mut buf[used..])?;
                        if n == 0 {
                            return Err(io::Error::from(io::ErrorKind::InvalidData));
                        }
                        used += n;
                    }
                    stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n",
                    )?;
                    stream.write_all(&[42; 65536])
                });
                let result =
                    probe_http_proxy_transfer(port, &addr, "/probe", Duration::from_secs(5));
                if !result.reachable || result.transferred_bytes != 65536 {
                    eprintln!("Проверка локального прокси: {}", result.detail);
                }
                println!(
                    "{}",
                    if result.reachable {
                        result.transferred_bytes
                    } else {
                        0
                    }
                );
                io::stdout().flush()?;
                continue;
            }
            _ => break,
        };
        println!(
            "{}",
            matches!(client.send(op, None)?, Reply::MutationApplied { .. })
        );
        io::stdout().flush()?;
    }
    let _ = client.send(Op::Disconnect, None);
    Ok(())
}
