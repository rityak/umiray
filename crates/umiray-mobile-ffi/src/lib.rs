//! Независимый от WebView/Tauri FFI-мост для Android `VpnService` (D-013, D-016, T-018).
//!
//! Вызывается напрямую из Kotlin `VpnService` (при закрытом окне, из Quick Settings Tile
//! и Always-on VPN) и из Tauri Android-плагина `UmirayAndroidPlugin` — оба используют один
//! потокобезопасный экземпляр `MobileRuntime` поверх `umiray-core` и локальной SQLite.

#[cfg(target_os = "android")]
mod jni_bridge;
pub mod runtime;
pub mod xray_config;
pub mod xray_routing;

use crate::runtime::MobileRuntime;
use serde::Deserialize;
use serde_json::{json, Value};
use std::ffi::{c_char, CString};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use umiray_core::domain::{DnsAuthority, DnsPolicy, EngineKind};
use runtime::{ImportFailure, RefreshCancellation};

static GLOBAL_RUNTIME: OnceLock<Mutex<Option<MobileRuntime>>> = OnceLock::new();

fn runtime_slot() -> &'static Mutex<Option<MobileRuntime>> {
    GLOBAL_RUNTIME.get_or_init(|| Mutex::new(None))
}

fn ok_envelope(data: Value) -> String {
    serde_json::to_string(&json!({ "ok": true, "data": data }))
        .unwrap_or_else(|e| err_envelope(format!("ошибка сериализации ответа: {e}")))
}

fn err_envelope(msg: impl Into<String>) -> String {
    serde_json::to_string(&json!({ "ok": false, "error": msg.into() }))
        .unwrap_or_else(|_| r#"{"ok":false,"error":"internal serialization error"}"#.to_string())
}

fn import_error_envelope(error: ImportFailure) -> String {
    json!({
        "ok": false,
        "error": error.message,
        "error_code": error.code,
        "http_status": error.http_status,
    })
    .to_string()
}

/// Инициализирует единый мобильный runtime для процесса Android (идемпотентно).
pub fn global_init(data_dir: &str, rulesets_dir: &str) -> String {
    let mut guard = match runtime_slot().lock() {
        Ok(g) => g,
        Err(e) => return format!(r#"{{"ok":false,"error":"runtime lock poisoned: {e}"}}"#),
    };
    if guard.is_none() {
        match MobileRuntime::open(Path::new(data_dir), Path::new(rulesets_dir)) {
            Ok(rt) => *guard = Some(rt),
            Err(e) => {
                return serde_json::json!({ "ok": false, "error": e }).to_string();
            }
        }
    }
    let snap = guard.as_ref().unwrap().snapshot();
    serde_json::json!({ "ok": true, "data": snap }).to_string()
}

/// Выполняет операцию `op` с JSON-аргументами `args_json` в едином `MobileRuntime`.
///
/// Сетевые операции (`fetch_subscription_url`, `refresh_subscription`, `replace_source_url`, `refresh_all_subscriptions`,
/// `ping_nodes`, `internal_ping_cold_warm`, `measure_nodes_speed`) выполняют I/O строго ВНЕ
/// блокировки `GLOBAL_RUNTIME`, чтобы отзыв разрешения (`onRevoke`) и UI-запросы не зависали.
pub fn global_invoke(op: &str, args_json: &str) -> String {
    dispatch_on_slot(runtime_slot(), op, args_json)
}

pub(crate) fn dispatch_on_slot(
    slot: &Mutex<Option<MobileRuntime>>,
    op: &str,
    args_json: &str,
) -> String {
    let args: Value = if args_json.trim().is_empty() {
        json!({})
    } else {
        match serde_json::from_str(args_json) {
            Ok(v) => v,
            Err(e) => return err_envelope(format!("некорректный JSON аргументов для {op}: {e}")),
        }
    };

    match op {
        "fetch_subscription_url" | "refresh_subscription" | "replace_source_url" => {
            let prep = {
                let guard = match slot.lock() {
                    Ok(g) => g,
                    Err(e) => return err_envelope(format!("runtime lock poisoned: {e}")),
                };
                let Some(rt) = guard.as_ref() else {
                    return err_envelope("Umiray mobile runtime не инициализирован");
                };
                match op {
                    "fetch_subscription_url" => rt.prepare_fetch_subscription_url(&args),
                    "replace_source_url" => rt.prepare_replace_source_url(&args),
                    _ => rt.prepare_refresh_subscription(&args),
                }
            };
            let prep = match prep {
                Ok(p) => p,
                Err(error) => return import_error_envelope(error),
            };
            let outcome = prep.fetch();

            // Фаза 3: повторная сверка ревизии и запись в SQLite под короткой блокировкой
            let mut guard = match slot.lock() {
                Ok(g) => g,
                Err(e) => return err_envelope(format!("runtime lock poisoned: {e}")),
            };
            let Some(rt) = guard.as_mut() else {
                return err_envelope("Umiray mobile runtime не инициализирован");
            };
            match rt.complete_subscription_fetch(prep, outcome) {
                Ok(v) => ok_envelope(v),
                Err(error) => import_error_envelope(error),
            }
        }
        "cancel_refresh_all" => match RefreshCancellation::cancel(&args) {
            Ok(v) => ok_envelope(v),
            Err(e) => err_envelope(e),
        },
        "refresh_all_subscriptions" => {
            let cancellation = match RefreshCancellation::start(&args) {
                Ok(flag) => flag,
                Err(e) => return err_envelope(e),
            };
            let prep = {
                let guard = match slot.lock() {
                    Ok(g) => g,
                    Err(e) => return err_envelope(format!("runtime lock poisoned: {e}")),
                };
                let Some(rt) = guard.as_ref() else {
                    return err_envelope("Umiray mobile runtime не инициализирован");
                };
                rt.prepare_refresh_all(&args)
            };
            let prep = match prep {
                Ok(p) => p,
                Err(e) => return err_envelope(e),
            };

            let revision = prep.expected_revision;
            let fetched = match prep.fetch(&cancellation) {
                Ok(fetched) => fetched,
                Err(e) => return err_envelope(e),
            };

            let mut guard = match slot.lock() {
                Ok(g) => g,
                Err(e) => return err_envelope(format!("runtime lock poisoned: {e}")),
            };
            let Some(rt) = guard.as_mut() else {
                return err_envelope("Umiray mobile runtime не инициализирован");
            };
            if let Err(e) = cancellation.check() {
                return err_envelope(e);
            }
            match rt.commit_refresh_all(revision, fetched, &cancellation) {
                Ok(v) => ok_envelope(v),
                Err(e) => err_envelope(e),
            }
        }
        "ping_nodes" | "internal_ping_cold_warm" => {
            #[derive(Deserialize)]
            struct Args {
                #[serde(default)]
                node_ids: Vec<String>,
            }
            let a: Args = match serde_json::from_value(args) {
                Ok(a) => a,
                Err(e) => return err_envelope(e.to_string()),
            };
            let (batch, throttled) = {
                let guard = match slot.lock() {
                    Ok(g) => g,
                    Err(e) => return err_envelope(format!("runtime lock poisoned: {e}")),
                };
                let Some(rt) = guard.as_ref() else {
                    return err_envelope("Umiray mobile runtime не инициализирован");
                };
                rt.prepare_ping_targets(&a.node_ids)
            };
            let val = if op == "ping_nodes" {
                MobileRuntime::run_ping_targets_io(batch, throttled)
            } else {
                MobileRuntime::run_ping_cold_warm_io(batch)
            };
            ok_envelope(val)
        }
        "measure_nodes_speed" => {
            #[derive(Deserialize)]
            struct Args {
                #[serde(default)]
                node_ids: Vec<String>,
            }
            let a: Args = match serde_json::from_value(args) {
                Ok(a) => a,
                Err(e) => return err_envelope(e.to_string()),
            };
            let targets = {
                let guard = match slot.lock() {
                    Ok(g) => g,
                    Err(e) => return err_envelope(format!("runtime lock poisoned: {e}")),
                };
                let Some(rt) = guard.as_ref() else {
                    return err_envelope("Umiray mobile runtime не инициализирован");
                };
                rt.prepare_speed_targets(&a.node_ids)
            };
            ok_envelope(MobileRuntime::run_speed_targets_io(targets))
        }
        _ => {
            let mut guard = match slot.lock() {
                Ok(g) => g,
                Err(e) => return err_envelope(format!("runtime lock poisoned: {e}")),
            };
            let Some(rt) = guard.as_mut() else {
                return err_envelope("Umiray mobile runtime не инициализирован");
            };
            rt.dispatch_json(op, args_json)
        }
    }
}

/// Базовое состояние мобильной сессии, отдаваемое в Kotlin-слой.
pub fn mobile_runtime_summary_json() -> String {
    let policy = DnsPolicy::default();
    let target = DnsAuthority::EngineManaged.resolve_target(&policy);
    serde_json::json!({
        "core_version": umiray_core::CORE_VERSION,
        "engine": "xray",
        "qd_enabled": EngineKind::Qd.supported_on_android(),
        "dns_target": target,
    })
    .to_string()
}

/// Возвращает JSON-сводку мобильного ядра как C-строку (освобождать через `umiray_mobile_free_str`).
#[no_mangle]
pub extern "C" fn umiray_mobile_runtime_summary() -> *mut c_char {
    CString::new(mobile_runtime_summary_json())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Освобождает строку, выделенную `umiray_mobile_runtime_summary`.
///
/// # Safety
/// Указатель должен быть ранее возвращён `umiray_mobile_runtime_summary` и освобождаться один раз.
#[no_mangle]
pub unsafe extern "C" fn umiray_mobile_free_str(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn mobile_ffi_exposes_xray_only_summary_and_frees_safely() {
        let ptr = umiray_mobile_runtime_summary();
        assert!(!ptr.is_null());
        let text = unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .expect("valid utf-8")
            .to_string();
        unsafe { umiray_mobile_free_str(ptr) };

        let parsed: serde_json::Value = serde_json::from_str(&text).expect("valid json");
        assert_eq!(parsed["engine"], "xray");
        assert_eq!(parsed["qd_enabled"], false);
    }

    #[test]
    fn slow_subscription_fetch_does_not_block_concurrent_state_updates_and_checks_revision() {
        use std::io::Write;
        use std::net::TcpListener;
        use std::path::PathBuf;
        use std::sync::{Arc, Condvar};
        use std::time::{Duration, Instant};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock sub server");
        let port = listener.local_addr().unwrap().port();
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let release_srv = release.clone();

        let srv_handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            // Ждём сигнала, имитируя медленный сервер подписки
            let (lock, cv) = &*release_srv;
            let mut ready = lock.lock().unwrap();
            while !*ready {
                ready = cv.wait(ready).unwrap();
            }
            let body = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&type=tcp#SubNode\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        });

        let slot = Arc::new(Mutex::new(Some(
            MobileRuntime::open_in_memory(PathBuf::from("/tmp/nonexistent-rulesets")).unwrap(),
        )));
        let init_rev: u64 = {
            let raw = dispatch_on_slot(&slot, "initial_snapshot", "{}");
            let v: Value = serde_json::from_str(&raw).unwrap();
            v["data"]["revision"].as_u64().unwrap()
        };

        // Запускаем медленную загрузку подписки в фоновом потоке
        let slot_bg = slot.clone();
        let fetch_handle = std::thread::spawn(move || {
            dispatch_on_slot(
                &slot_bg,
                "fetch_subscription_url",
                &json!({
                    "expected_revision": init_rev,
                    "source_id": "s-slow",
                    "source_name": "Slow",
                    "url": format!("http://127.0.0.1:{port}/sub"),
                })
                .to_string(),
            )
        });

        // Даём фоновому потоку войти в HTTP-запрос
        std::thread::sleep(Duration::from_millis(80));

        // Пока подписка «висит», onRevoke/set_connection_state и select_target не блокируются!
        let t0 = Instant::now();
        let state_raw = dispatch_on_slot(
            &slot,
            "set_connection_state",
            &json!({"connection": {"state": "disconnected"}}).to_string(),
        );
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(200),
            "set_connection_state blocked on slow fetch: {elapsed:?}"
        );
        let state_v: Value = serde_json::from_str(&state_raw).unwrap();
        assert_eq!(state_v["ok"], true);

        // Меняем ревизию параллельно, чтобы проверить повторную сверку перед записью
        let bump_raw = dispatch_on_slot(
            &slot,
            "select_target",
            &json!({"expected_revision": init_rev, "target": null}).to_string(),
        );
        assert_eq!(
            serde_json::from_str::<Value>(&bump_raw).unwrap()["ok"],
            true
        );

        // Отпускаем медленный HTTP-сервер — запись должна отклониться по конфликту ревизий
        {
            let (lock, cv) = &*release;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
        let fetch_raw = fetch_handle.join().unwrap();
        let fetch_v: Value = serde_json::from_str(&fetch_raw).unwrap();
        assert_eq!(fetch_v["ok"], false);
        assert!(
            fetch_v["error"]
                .as_str()
                .unwrap_or("")
                .contains("конфликт ревизий"),
            "expected revision conflict, got: {fetch_v}"
        );
        srv_handle.join().unwrap();
    }

    #[test]
    fn cancelled_batch_refresh_skips_remaining_sources_and_discards_downloads() {
        use std::{io::{Read, Write}, net::TcpListener, sync::mpsc, time::Duration};

        const BODY: &str =
            "vless://11111111-2222-3333-4444-555555555555@node.example:443?security=tls#Node";
        for source_count in [1, 2] {
            let first = TcpListener::bind("127.0.0.1:0").unwrap();
            let second = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
            for (index, listener) in [&first, &second].into_iter().take(source_count).enumerate() {
                let result = rt.dispatch_json("import_subscription", &json!({
                    "expected_revision": rt.snapshot().revision.0,
                    "source_id": format!("s{index}"), "source_name": "Test",
                    "source_url": format!("http://{}/sub", listener.local_addr().unwrap()),
                    "raw_payload": BODY,
                }).to_string());
                assert_eq!(serde_json::from_str::<Value>(&result).unwrap()["ok"], true);
            }
            let revision = rt.snapshot().revision.0;
            let before = rt.list_sources();
            let slot = Mutex::new(Some(rt));
            let token = format!("ffi-cancel-test-{source_count}");
            let args = json!({ "expected_revision": revision, "cancel_token": token }).to_string();
            let cancel = json!({ "token": token }).to_string();
            std::thread::scope(|scope| {
                let (started_tx, started_rx) = mpsc::channel();
                let (resume_tx, resume_rx) = mpsc::channel();
                let server = scope.spawn(move || {
                    let (mut stream, _) = first.accept().unwrap();
                    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let mut request = [0; 2048];
                    assert!(stream.read(&mut request).unwrap() > 0);
                    started_tx.send(()).unwrap();
                    resume_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                    write!(stream, "HTTP/1.1 200 OK\r\nETag: changed\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}", BODY.len()).unwrap();
                });
                let worker = scope.spawn(|| dispatch_on_slot(&slot, "refresh_all_subscriptions", &args));
                started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                let result = dispatch_on_slot(&slot, "cancel_refresh_all", &cancel);
                resume_tx.send(()).unwrap();
                assert_eq!(serde_json::from_str::<Value>(&result).unwrap()["data"]["cancelled"], true);
                let result = serde_json::from_str::<Value>(&worker.join().unwrap()).unwrap();
                assert_eq!(result["error"], "обновление подписок отменено");
                server.join().unwrap();
            });
            second.set_nonblocking(true).unwrap();
            assert_eq!(second.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
            let result = dispatch_on_slot(&slot, "cancel_refresh_all", &cancel);
            assert_eq!(serde_json::from_str::<Value>(&result).unwrap()["data"]["cancelled"], false);
            let rt = slot.into_inner().unwrap().unwrap();
            assert_eq!(rt.snapshot().revision.0, revision);
            assert_eq!(rt.list_sources(), before);
        }
    }

    #[test]
    fn commit_refresh_all_stops_when_token_is_cancelled_before_commit_loop() {
        const BODY: &str =
            "vless://11111111-2222-3333-4444-555555555555@node.example:443?security=tls#Node";
        let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
        for id in ["s1", "s2"] {
            let res = rt.dispatch_json(
                "import_subscription",
                &json!({
                    "expected_revision": rt.snapshot().revision.0,
                    "source_id": id,
                    "source_name": id,
                    "source_url": format!("https://{id}.example/sub"),
                    "raw_payload": BODY,
                })
                .to_string(),
            );
            assert_eq!(serde_json::from_str::<Value>(&res).unwrap()["ok"], true);
        }
        let rev = rt.snapshot().revision;
        let prep = rt
            .prepare_refresh_all(&json!({ "expected_revision": rev.0 }))
            .unwrap();
        let token = "commit-cancel-test";
        let cancel_guard =
            runtime::RefreshCancellation::start(&json!({ "cancel_token": token })).unwrap();
        let fetched: Vec<_> = prep
            .sources
            .into_iter()
            .map(|s| {
                (
                    s,
                    Ok(umiray_core::subscription::SubscriptionFetchOutcome::NotModified {
                        transport: umiray_core::subscription::FetchTransportUsed::Direct,
                        etag: Some("v2".into()),
                        metadata: Default::default(),
                    }),
                )
            })
            .collect();
        let cancel_res = runtime::RefreshCancellation::cancel(&json!({ "token": token })).unwrap();
        assert_eq!(cancel_res["cancelled"], true);
        let err = rt.commit_refresh_all(rev, fetched, &cancel_guard).unwrap_err();
        assert!(err.contains("отменено"), "unexpected err: {err}");
        assert_eq!(rt.snapshot().revision, rev);
    }

    #[test]
    fn mobile_ffi_subscription_preserves_device_limit_without_direct_retry_and_supports_bg_refresh() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::path::PathBuf;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use std::time::Duration;

        // Заглушка 1 (активный прокси): отвечает HTTP 200 с x-hwid-max-devices-reached: true
        let proxy_srv = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
        let proxy_port = proxy_srv.local_addr().unwrap().port();
        // Заглушка 2 (прямой источник): при ошибке провайдера НЕ должна получить ни одного запроса;
        // при последующем прямом фоновом обновлении отдаёт валидный узел без X-Hwid.
        let direct_srv = TcpListener::bind("127.0.0.1:0").expect("bind direct");
        let direct_port = direct_srv.local_addr().unwrap().port();
        let direct_hits = Arc::new(AtomicUsize::new(0));
        let direct_hits_srv = direct_hits.clone();

        let p_handle = std::thread::spawn(move || {
            let (mut s, _) = proxy_srv.accept().expect("accept proxy");
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let resp = "HTTP/1.1 200 OK\r\nx-hwid-max-devices-reached: true\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = s.write_all(resp.as_bytes());
        });

        let d_handle = std::thread::spawn(move || {
            // 2 запроса после отключения прокси: импорт + refresh_all_subscriptions (фоновое обновление без WebView)
            for _ in 0..2 {
                let (mut s, _) = direct_srv.accept().expect("accept direct");
                direct_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                assert!(!req.contains("x-hwid:"), "non-identifying source got X-Hwid: {req}");
                let body = "vless://11111111-2222-3333-4444-555555555555@n.invalid:443?security=tls#BgNode\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let slot = Arc::new(Mutex::new(Some(
            MobileRuntime::open_in_memory(PathBuf::from("/tmp/nonexistent-rulesets")).unwrap(),
        )));

        // Эмулируем активный подключённый VPN на proxy_port
        let _ = dispatch_on_slot(
            &slot,
            "set_connection_state",
            &json!({
                "connection": {
                    "state": "connected",
                    "engine": "xray",
                    "pid": 123,
                    "mixed_port": proxy_port,
                    "config_sha256": "abc",
                    "rulesets_materialized": true
                }
            })
            .to_string(),
        );

        let rev1: u64 = serde_json::from_str::<Value>(&dispatch_on_slot(&slot, "initial_snapshot", "{}"))
            .unwrap()["data"]["revision"]
            .as_u64()
            .unwrap();

        let limit_raw = dispatch_on_slot(
            &slot,
            "fetch_subscription_url",
            &json!({
                "expected_revision": rev1,
                "source_id": "s-limit",
                "source_name": "Limit",
                "url": format!("http://127.0.0.1:{direct_port}/sub"),
            })
            .to_string(),
        );
        let limit_v: Value = serde_json::from_str(&limit_raw).unwrap();
        assert_eq!(limit_v["ok"], false);
        assert_eq!(limit_v["error_code"], "device_limit");
        assert!(
            limit_v["error"]
                .as_str()
                .unwrap_or("")
                .contains("лимит устройств"),
            "must preserve device limit error, got: {limit_v}"
        );
        p_handle.join().unwrap();
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(
            direct_hits.load(Ordering::SeqCst),
            0,
            "direct source must NOT be hit after provider DeviceLimitReached"
        );

        // Отключаем VPN и проверяем импорт + фоновое refresh_all_subscriptions без WebView
        let _ = dispatch_on_slot(
            &slot,
            "set_connection_state",
            &json!({"connection": {"state": "disconnected"}}).to_string(),
        );
        let imp_raw = dispatch_on_slot(
            &slot,
            "fetch_subscription_url",
            &json!({
                "expected_revision": rev1,
                "source_id": "s-bg",
                "source_name": "BgSub",
                "url": format!("http://127.0.0.1:{direct_port}/sub"),
            })
            .to_string(),
        );
        let imp_v: Value = serde_json::from_str(&imp_raw).unwrap();
        assert_eq!(imp_v["ok"], true, "import failed: {imp_v}");
        let rev2 = imp_v["data"]["snapshot"]["revision"].as_u64().unwrap();

        let bg_raw = dispatch_on_slot(
            &slot,
            "refresh_all_subscriptions",
            &json!({"expected_revision": rev2}).to_string(),
        );
        let bg_v: Value = serde_json::from_str(&bg_raw).unwrap();
        assert_eq!(bg_v["ok"], true, "bg refresh failed: {bg_v}");
        assert_eq!(bg_v["data"]["refreshed"], 1);
        d_handle.join().unwrap();
        assert_eq!(direct_hits.load(Ordering::SeqCst), 2);
    }
}
