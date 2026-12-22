mod bench;
#[cfg(target_os = "linux")]
mod network;
mod relay;
#[cfg(test)]
mod tests;
#[cfg(not(target_os = "linux"))]
mod network {
    pub fn tun(_: umiray_core::domain::EngineKind, _: bool) -> crate::Check {
        Err("unsupported")
    }
    pub fn firewall(_: bool) -> crate::Check {
        Err("unsupported")
    }
}

use serde_json::json;
use std::{
    env,
    fs::File,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use umiray_core::{
    deps::{
        default_cores_cache_dir, load_verified_installed_core, pinned_core_for_current_platform,
    },
    domain::EngineKind::{Mihomo, SingBox},
};

type Check<T = ()> = Result<T, &'static str>;

#[derive(Default)]
struct Options {
    full: bool,
    install: bool,
    url: Option<String>,
    profile: Option<PathBuf>,
    log: Option<PathBuf>,
}

fn parse(mut args: impl Iterator<Item = String>) -> Check<Options> {
    let mut opt = Options::default();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--full" => opt.full = true,
            "--install" => opt.install = true,
            "--log" => opt.log = Some(args.next().ok_or("log_path")?.into()),
            "--profile" => opt.profile = Some(args.next().ok_or("profile_path")?.into()),
            "--url" => {
                let value = args.next().ok_or("url_missing")?;
                let url = url::Url::parse(&value).map_err(|_| "invalid_url")?;
                if url.scheme() != "https"
                    || !url.username().is_empty()
                    || url.password().is_some()
                    || url.fragment().is_some()
                    || url.query().is_some()
                {
                    return Err("expected_https_without_credentials_or_query");
                }
                opt.url = Some(url.into());
            }
            _ => return Err("unknown_argument"),
        }
    }
    if opt.profile.is_some() && opt.url.is_none() {
        return Err("profile_requires_url");
    }
    Ok(opt)
}

fn now() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

struct Log {
    file: File,
    failed: usize,
    skipped: usize,
    passed: usize,
}
impl Log {
    fn emit(&mut self, data: serde_json::Value) -> io::Result<()> {
        writeln!(self.file, "{data}")?;
        self.file.flush()?;
        println!("{data}");
        Ok(())
    }
    fn case(&mut self, name: &str, f: impl FnOnce() -> Check) -> io::Result<bool> {
        let start = Instant::now();
        self.emit(json!({"time_ms":now(),"case":name,"event":"start"}))?;
        let res = f();
        let status = match res {
            Ok(()) => {
                self.passed += 1;
                "pass"
            }
            Err("unsupported") => {
                self.skipped += 1;
                "skip"
            }
            Err(_) => {
                self.failed += 1;
                "fail"
            }
        };
        self.emit(json!({"time_ms":now(),"case":name,"status":status,"elapsed_ms":start.elapsed().as_millis(),"reason":res.err()}))?;
        Ok(res.is_ok())
    }
}

fn run(opt: Options) -> io::Result<ExitCode> {
    let path = opt.log.clone().unwrap_or_else(|| {
        PathBuf::from(format!(
            "umiray-check-{}-{}.jsonl",
            now(),
            std::process::id()
        ))
    });
    let mut log = Log {
        file: File::create_new(&path)?,
        failed: 0,
        skipped: 0,
        passed: 0,
    };
    eprintln!("Журнал: {}", path.display());
    log.emit(json!({
        "time_ms":now(), "os":env::consts::OS, "arch":env::consts::ARCH,
        "version":env!("CARGO_PKG_VERSION"), "suite":if opt.full{"full"}else{"smoke"},
        "external":opt.url.is_some(), "custom_profile":opt.profile.is_some(),
        "install":opt.install
    }))?;
    let dir = tempfile::Builder::new().prefix("umi-").tempdir()?;
    let cores = default_cores_cache_dir();
    let mut both = true;
    for engine in [Mihomo, SingBox] {
        let version = pinned_core_for_current_platform(engine)
            .map(|s| s.version)
            .unwrap_or("unknown");
        if !log.case(&format!("{engine:?}.{version}.sha256"), || {
            let spec = pinned_core_for_current_platform(engine).ok_or("unsupported")?;
            if opt.install {
                umiray_cli::engines::ensure_core_installed(engine, &cores)
                    .map_err(|_| "install_or_hash")?;
            }
            load_verified_installed_core(spec, &cores).ok_or("missing_or_bad_hash")?;
            Ok(())
        })? {
            both = false;
            continue;
        }
        log.case(&format!("{engine:?}.proxy.direct.65536"), || {
            bench::proxy(&dir, engine, None)
        })?;
        if opt.url.is_some() {
            log.case(&format!("{engine:?}.https.32768"), || {
                bench::proxy(&dir, engine, Some(&opt))
            })?;
        }
        if opt.full {
            log.case(&format!("{engine:?}.config.reconnect"), || {
                bench::config(&dir, engine)
            })?;
        }
        log.case(&format!("{engine:?}.tun.route.transfer.restore"), || {
            network::tun(engine, false)
        })?;
        log.case(&format!("{engine:?}.tun.kill_switch.direct"), || {
            network::tun(engine, true)
        })?;
    }
    if opt.full && both {
        log.case("hot_swap.rollback_16384.recover", || bench::swap(&dir))?;
    }
    log.case("nft.single_owner.drop.mark.teardown", || {
        network::firewall(false)
    })?;
    if opt.full {
        log.case("nft.fallback.drop.mark.teardown", || {
            network::firewall(true)
        })?;
    }
    dir.close()?;
    log.emit(
        json!({"time_ms":now(),"summary":{"pass":log.passed,"fail":log.failed,"skip":log.skipped}}),
    )?;
    Ok(ExitCode::from(if log.failed > 0 {
        1
    } else if log.skipped > 0 {
        2
    } else {
        0
    }))
}

fn main() -> ExitCode {
    let args = env::args().skip(1).collect::<Vec<_>>().into_iter();
    if args.clone().next().as_deref() == Some("--help") {
        println!("umiray-check [--full] [--install] [--log FILE] [--url https://HOST/PATH [--profile FILE]]");
        return ExitCode::SUCCESS;
    }
    #[cfg(target_os = "linux")]
    if let Some(result) = network::internal(args.as_slice()) {
        return result;
    }
    match parse(args) {
        Ok(opt) => run(opt).unwrap_or_else(|e| {
            eprintln!("Ошибка файловой системы: {:?}", e.kind());
            ExitCode::from(3)
        }),
        Err(reason) => {
            eprintln!("{reason}. См. --help");
            ExitCode::from(3)
        }
    }
}
