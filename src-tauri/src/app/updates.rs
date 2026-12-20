//! Signed client updates from GitHub Releases (D-149, T-217). The webview never supplies a URL.

use std::time::Duration;

use serde::Serialize;
use tauri::{ipc::Channel, AppHandle, Manager};
use tauri_plugin_updater::{Update, UpdaterExt};

use crate::app::state::AppState;
use crate::error::{AppError, Result};
use crate::system::service_net::{ServiceNetwork, ServiceRoute};

const MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_UPDATE_BYTES: usize = 128 * 1024 * 1024;

#[derive(Default)]
pub struct Updates(pub tokio::sync::Mutex<Option<Update>>);

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Info {
    pub enabled: bool,
    pub version: Option<String>,
    pub notes: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    pub phase: &'static str,
    pub downloaded: u64,
    pub total: Option<u64>,
}

impl Updates {
    pub async fn check(app: &AppHandle) -> Result<Info> {
        let config = app.config().plugins.0.get("updater");
        let enabled = config
            .and_then(|config| config.get("pubkey"))
            .and_then(|key| key.as_str())
            .is_some_and(|key| !key.trim().is_empty());
        if !enabled {
            return Ok(Info {
                enabled,
                version: None,
                notes: None,
            });
        }
        let route = ensure_update_route_allowed()?;
        let updates = app.state::<Updates>();
        let mut pending = updates.0.lock().await;
        let mut builder = app.updater_builder().timeout(Duration::from_secs(20));
        if let Some(target) = crate::system::install::Installation::updater_target() {
            builder = builder.target(target);
        }

        // В режиме `DirectIsolated` скачиваем манифест через изолированный служебный воркер
        // и передаём его парсеру `tauri-plugin-updater` по одноразовому локальному loopback-ответчику,
        // не открывая прямых сокетов из GUI и сохраняя проверку подписи и версии (T-217).
        let _oneshot_server = if route == ServiceRoute::DirectIsolated {
            let endpoints = configured_endpoints(config);
            let manifest = fetch_first_manifest(&endpoints).await?;
            let (url, guard) = serve_once(manifest, "application/json").await?;
            builder = builder
                .endpoints(vec![url])
                .map_err(|error| AppError::network(error.to_string()))?;
            Some(guard)
        } else {
            None
        };

        let mut update = builder
            .build()
            .map_err(|error| AppError::network(error.to_string()))?
            .check()
            .await
            .map_err(|error| AppError::network(error.to_string()))?;
        if let Some(update) = &mut update {
            update.timeout = Some(Duration::from_secs(600));
        }
        let info = Info {
            enabled,
            version: update.as_ref().map(|update| update.version.clone()),
            notes: update.as_ref().and_then(|update| update.body.clone()),
        };
        *pending = update;
        Ok(info)
    }

    pub async fn install(app: &AppHandle, progress: Channel<Progress>) -> Result<()> {
        use crate::system::features::{Feature, Features};
        // Клиента поставил чужой менеджер пакетов (Arch из deb, D-173): ставить поверх него
        // нечем, и обновляет его тот же менеджер.
        if !Features::has(Feature::SelfUpdate) {
            return Err(AppError::invalid(
                "Этот клиент обновляет менеджер пакетов системы — обновите его там.",
            ));
        }
        let route = ensure_update_route_allowed()?;
        let updates = app.state::<Updates>();
        // One check or installation at a time. A check cannot replace the verified update.
        let mut pending = updates.0.lock().await;
        let update = pending
            .as_mut()
            .ok_or_else(|| AppError::invalid("Check for updates first."))?;
        let mut downloaded = 0;

        let bytes = if route == ServiceRoute::DirectIsolated {
            // Загружаем пакет через изолированный служебный воркер, затем передаём его в
            // `update.download(...)` через одноразовый loopback-ответчик для штатной проверки
            // криптографической подписи minisign (T-217).
            let fetched =
                ServiceNetwork::fetch(update.download_url.as_str(), MAX_UPDATE_BYTES).await?;
            let total = Some(fetched.len() as u64);
            let orig_url = update.download_url.clone();
            let (local_url, _guard) = serve_once(fetched, "application/octet-stream").await?;
            update.download_url = local_url;
            let verified = update
                .download(
                    |chunk, _| {
                        downloaded += chunk as u64;
                        let _ = progress.send(Progress {
                            phase: "download",
                            downloaded,
                            total,
                        });
                    },
                    || {},
                )
                .await;
            update.download_url = orig_url;
            verified.map_err(|error| AppError::network(error.to_string()))?
        } else {
            update
                .download(
                    |chunk, total| {
                        downloaded += chunk as u64;
                        let _ = progress.send(Progress {
                            phase: "download",
                            downloaded,
                            total,
                        });
                    },
                    || {},
                )
                .await
                .map_err(|error| AppError::network(error.to_string()))?
        };
        // download() verifies the signature. Failed downloads leave the VPN untouched.
        let state = app.state::<AppState>();
        let transition = state.connection.stop_for_update(app, &state).await?;
        let _ = progress.send(Progress {
            phase: "install",
            downloaded,
            total: Some(downloaded),
        });
        if crate::system::install::Installation::updater_target().is_some() {
            tokio::task::spawn_blocking(move || {
                crate::system::install::Installation::install_update(&bytes)
            })
            .await
            .map_err(|error| AppError::io(error.to_string()))??;
        } else {
            update
                .install(bytes)
                .map_err(|error| AppError::io(error.to_string()))?;
        }
        // Установщик Windows закрывает клиента сам и сюда не возвращается; пакет deb или rpm
        // меняет файл под работающим процессом — новую версию поднимает перезапуск. Замок
        // перехода — до него: выход гасит ядра под тем же замком и ждал бы его вечно.
        drop(transition);
        app.restart()
    }
}

fn ensure_update_route_allowed() -> Result<ServiceRoute> {
    let route = ServiceNetwork::route();
    match route {
        ServiceRoute::Blocked => Err(AppError::network(
            "Обновление заблокировано Kill Switch (разрешите служебные соединения umiray в настройках защиты)",
        )),
        ServiceRoute::Denied => Err(AppError::network(
            "Обновление запрещено до восстановления проверенной политики Kill Switch",
        )),
        ServiceRoute::Suspended => Err(AppError::network(
            "Обновление приостановлено на время переключения защиты Kill Switch",
        )),
        ServiceRoute::Normal | ServiceRoute::Vpn | ServiceRoute::DirectIsolated => Ok(route),
    }
}

fn configured_endpoints(config: Option<&serde_json::Value>) -> Vec<String> {
    config
        .and_then(|c| c.get("endpoints"))
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

async fn fetch_first_manifest(endpoints: &[String]) -> Result<Vec<u8>> {
    let mut last_err = AppError::network("Не заданы адреса проверки обновлений");
    for url in endpoints {
        match ServiceNetwork::fetch(url, MAX_MANIFEST_BYTES).await {
            Ok(body) => return Ok(body),
            Err(why) => last_err = why,
        }
    }
    Err(last_err)
}

/// Одноразовый локальный HTTP-ответчик на `127.0.0.1:0` со случайным путём-токеном:
/// отдаёт ровно один заранее загруженный буфер байтов и завершается (не является прокси).
async fn serve_once(
    payload: Vec<u8>,
    content_type: &'static str,
) -> Result<(reqwest::Url, tokio::task::JoinHandle<()>)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| AppError::io(format!("loopback updater handoff: {e}")))?;
    let addr = listener
        .local_addr()
        .map_err(|e| AppError::io(e.to_string()))?;
    let nonce = getrandom::u64().unwrap_or(1);
    let token_path = format!("/umiray-update-{nonce:016x}");
    let expected_path = token_path.clone();

    let handle = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut req_buf = [0u8; 4096];
            let n = stream.read(&mut req_buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&req_buf[..n]);
            let first_line = req.lines().next().unwrap_or_default();
            if first_line.contains(&expected_path) {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&payload).await;
            } else {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
            let _ = stream.shutdown().await;
        }
    });

    let url = reqwest::Url::parse(&format!("http://{addr}{token_path}"))
        .map_err(|e| AppError::io(e.to_string()))?;
    Ok((url, handle))
}
