//! Тонкая Android-оболочка Tauri 2 (`umiray-gui`, D-013, T-018).
//!
//! Не владеет SQLite и не держит вторую копию `umiray-core`: делегирует все команды в
//! Kotlin-плагин `UmirayAndroidPlugin`, который работает с единым `UmirayNative`
//! (`libumiray_mobile_ffi.so`) и фоновым `UmirayVpnService` (`libXray.aar`).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::plugin::{Builder as PluginBuilder, PluginHandle, TauriPlugin};
use tauri::{Manager, Runtime, State};

const PLUGIN_PACKAGE: &str = "com.umiray.client";
const PLUGIN_CLASS: &str = "UmirayAndroidPlugin";

struct AndroidBridge<R: Runtime>(PluginHandle<R>);

#[derive(Debug, Serialize)]
struct CoreInvokeReq<'a> {
    op: &'a str,
    args_json: String,
}

#[derive(Debug, Deserialize)]
struct CoreInvokeResp {
    raw_json: String,
}

#[derive(Debug, Deserialize)]
struct CoreEnvelope {
    ok: bool,
    #[serde(default)]
    data: Value,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_code: Option<String>,
    #[serde(default)]
    http_status: Option<u16>,
}

#[derive(Debug, Clone, Serialize)]
struct AppMeta {
    platform: &'static str,
    gpu: Option<Value>,
    is_dev: bool,
    app_name: String,
    version: String,
    service_socket: String,
    service_connected: bool,
}

// Wry удерживает блокировку обработчика IPC до возврата команды. Ожидание
// Kotlin на этом пути блокирует уничтожение WebView при пересоздании Activity.
async fn request_core<R: Runtime>(
    bridge: &AndroidBridge<R>,
    op: &str,
    args: Value,
) -> Result<CoreEnvelope, String> {
    let payload = CoreInvokeReq {
        op,
        args_json: args.to_string(),
    };
    let resp: CoreInvokeResp = bridge
        .0
        .run_mobile_plugin_async("invokeCore", payload)
        .await
        .map_err(|e| format!("ошибка вызова Android-плагина ({op}): {e}"))?;
    serde_json::from_str(&resp.raw_json)
        .map_err(|e| format!("некорректный ответ мобильного ядра ({op}): {e}"))
}

async fn call_core<R: Runtime>(
    bridge: &AndroidBridge<R>,
    op: &str,
    args: Value,
) -> Result<Value, String> {
    let env = request_core(bridge, op, args).await?;
    if env.ok {
        Ok(env.data)
    } else {
        Err(env.error.unwrap_or_else(|| format!("ошибка операции {op}")))
    }
}

async fn call_import<R: Runtime>(
    bridge: &AndroidBridge<R>,
    op: &str,
    args: Value,
) -> Result<Value, Value> {
    let env = request_core(bridge, op, args)
        .await
        .map_err(|_| json!({ "code": "import_failed" }))?;
    if env.ok {
        Ok(env.data)
    } else {
        Err(json!({
            "code": env.error_code.as_deref().unwrap_or("import_failed"),
            "http_status": env.http_status,
        }))
    }
}

async fn call_plugin_json<R: Runtime>(
    bridge: &AndroidBridge<R>,
    method: &str,
    args: Value,
) -> Result<Value, String> {
    let resp: CoreInvokeResp = bridge
        .0
        .run_mobile_plugin_async(method, args)
        .await
        .map_err(|e| format!("ошибка Android-плагина ({method}): {e}"))?;
    let env: CoreEnvelope = serde_json::from_str(&resp.raw_json)
        .map_err(|e| format!("некорректный ответ Android-плагина ({method}): {e}"))?;
    if env.ok {
        Ok(env.data)
    } else {
        Err(env.error.unwrap_or_else(|| format!("ошибка {method}")))
    }
}

#[tauri::command]
async fn app_meta(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<AppMeta, String> {
    let connected = call_core(&bridge, "initial_snapshot", json!({})).await.is_ok();
    Ok(AppMeta {
        platform: "android",
        gpu: None,
        is_dev: cfg!(debug_assertions),
        app_name: if cfg!(debug_assertions) {
            "umiray-dev".to_string()
        } else {
            "umiray".to_string()
        },
        version: env!("CARGO_PKG_VERSION").to_string(),
        service_socket: "android://umiray-vpn-service".to_string(),
        service_connected: connected,
    })
}

#[tauri::command]
async fn initial_snapshot(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_core(&bridge, "initial_snapshot", json!({})).await
}

#[tauri::command]
async fn list_nodes(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_core(&bridge, "list_nodes", json!({})).await
}

#[tauri::command]
async fn list_sources(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_core(&bridge, "list_sources", json!({})).await
}

#[tauri::command]
async fn import_subscription(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    expected_revision: u64,
    source_id: String,
    source_name: String,
    source_url: Option<String>,
    raw_payload: String,
) -> Result<Value, Value> {
    call_import(
        &bridge,
        "import_subscription",
        json!({
            "expected_revision": expected_revision,
            "source_id": source_id,
            "source_name": source_name,
            "source_url": source_url,
            "raw_payload": raw_payload,
        }),
    ).await
}

#[tauri::command]
async fn preview_clipboard_import(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    raw_payload: String,
) -> Result<Value, String> {
    call_core(&bridge, "preview_clipboard_import", json!({ "raw_payload": raw_payload }))
        .await.map_err(|_| "Не удалось проверить содержимое буфера обмена".to_string())
}

#[tauri::command]
async fn import_clipboard_nodes(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    expected_revision: u64,
    source_id: String,
    source_name: String,
    raw_payload: String,
) -> Result<Value, Value> {
    call_import(&bridge, "import_clipboard_nodes", json!({
        "expected_revision": expected_revision,
        "source_id": source_id,
        "source_name": source_name,
        "raw_payload": raw_payload,
    })).await
}

#[tauri::command]
async fn fetch_subscription_url(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    expected_revision: u64,
    source_id: String,
    source_name: String,
    url: String,
) -> Result<Value, Value> {
    call_import(
        &bridge,
        "fetch_subscription_url",
        json!({
            "expected_revision": expected_revision,
            "source_id": source_id,
            "source_name": source_name,
            "url": url,
        }),
    ).await
}

#[tauri::command]
async fn refresh_subscription(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    expected_revision: u64,
    source_id: String,
) -> Result<Value, Value> {
    call_import(
        &bridge,
        "refresh_subscription",
        json!({
            "expected_revision": expected_revision,
            "source_id": source_id,
        }),
    ).await
}

#[tauri::command]
async fn replace_source_url(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    expected_revision: u64,
    source_id: String,
    url: String,
) -> Result<Value, Value> {
    call_import(
        &bridge,
        "replace_source_url",
        json!({
            "expected_revision": expected_revision,
            "source_id": source_id,
            "url": url,
        }),
    )
    .await
}

#[tauri::command]
async fn refresh_all_subscriptions(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    expected_revision: u64,
) -> Result<Value, String> {
    call_core(
        &bridge,
        "refresh_all_subscriptions",
        json!({ "expected_revision": expected_revision }),
    ).await
}

#[tauri::command]
async fn delete_source(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    expected_revision: u64,
    source_id: String,
) -> Result<Value, String> {
    call_core(
        &bridge,
        "delete_source",
        json!({
            "expected_revision": expected_revision,
            "source_id": source_id,
        }),
    ).await
}

#[tauri::command]
async fn select_target(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    expected_revision: u64,
    target: Option<Value>,
) -> Result<Value, String> {
    call_core(
        &bridge,
        "select_target",
        json!({
            "expected_revision": expected_revision,
            "target": target,
        }),
    ).await
}

#[tauri::command]
async fn list_route_presets(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_core(&bridge, "list_route_presets", json!({})).await
}

#[tauri::command]
async fn select_route_preset(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    expected_revision: u64,
    preset_id: String,
) -> Result<Value, String> {
    call_core(
        &bridge,
        "select_route_preset",
        json!({
            "expected_revision": expected_revision,
            "preset_id": preset_id,
        }),
    ).await
}

#[tauri::command]
async fn get_settings(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_core(&bridge, "get_settings", json!({})).await
}

#[tauri::command]
async fn update_vpn_settings(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    expected_revision: u64,
    settings: Value,
) -> Result<Value, String> {
    call_core(
        &bridge,
        "update_vpn_settings",
        json!({
            "expected_revision": expected_revision,
            "settings": settings,
        }),
    ).await
}

#[tauri::command]
async fn update_advanced_settings(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    expected_revision: u64,
    settings: Value,
) -> Result<Value, String> {
    call_core(
        &bridge,
        "update_advanced_settings",
        json!({
            "expected_revision": expected_revision,
            "settings": settings,
        }),
    ).await
}

#[tauri::command]
async fn ping_nodes(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    node_ids: Option<Vec<String>>,
    timeout_ms: Option<u64>,
) -> Result<Value, String> {
    let _ = timeout_ms;
    call_core(
        &bridge,
        "ping_nodes",
        json!({ "node_ids": node_ids.unwrap_or_default() }),
    ).await
}

#[tauri::command]
async fn export_encrypted_backup(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    password: String,
) -> Result<Value, String> {
    call_core(&bridge, "export_encrypted_backup", json!({ "password": password })).await
}

#[tauri::command]
async fn import_encrypted_backup(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    expected_revision: u64,
    password: String,
    backup_json: String,
) -> Result<Value, String> {
    call_core(
        &bridge,
        "import_encrypted_backup",
        json!({
            "expected_revision": expected_revision,
            "password": password,
            "backup_json": backup_json,
        }),
    ).await
}

#[tauri::command]
async fn preview_config(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    engine: Option<String>,
) -> Result<String, String> {
    let _ = engine;
    let val = call_core(&bridge, "preview_config", json!({})).await?;
    Ok(val
        .get("redacted_preview")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string())
}

#[tauri::command]
async fn connect_vpn(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    enable_tun: Option<bool>,
    verify_tunnel: Option<bool>,
) -> Result<Value, String> {
    let _ = (enable_tun, verify_tunnel);
    call_plugin_json(&bridge, "connectVpn", json!({})).await
}

#[tauri::command]
async fn disconnect_vpn(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_plugin_json(&bridge, "disconnectVpn", json!({})).await
}

#[tauri::command]
async fn cancel_connect_vpn(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_plugin_json(&bridge, "cancelConnectVpn", json!({})).await
}

#[tauri::command]
async fn open_vpn_settings(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_plugin_json(&bridge, "openVpnSettings", json!({})).await
}

#[tauri::command]
async fn get_android_system_settings(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
) -> Result<Value, String> {
    call_plugin_json(&bridge, "getAndroidSystemSettings", json!({})).await
}

#[tauri::command]
async fn open_android_system_settings(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    section: String,
) -> Result<Value, String> {
    call_plugin_json(
        &bridge,
        "openAndroidSystemSettings",
        json!({ "section": section }),
    )
    .await
}

#[tauri::command]
async fn measure_nodes_speed(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    node_ids: Vec<String>,
) -> Result<Value, String> {
    call_core(&bridge, "measure_nodes_speed", json!({ "node_ids": node_ids })).await
}

#[tauri::command]
async fn xray_routes(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    edit: Value,
) -> Result<Value, String> {
    call_core(&bridge, "xray_routes", edit).await
}

#[tauri::command]
async fn get_mobile_routing(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_core(&bridge, "get_mobile_routing", json!({})).await
}

#[tauri::command]
async fn set_mobile_routing(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    expected_revision: u64,
    routing: Value,
) -> Result<Value, String> {
    call_core(
        &bridge,
        "set_mobile_routing",
        json!({
            "expected_revision": expected_revision,
            "routing": routing,
        }),
    ).await
}

#[tauri::command]
async fn get_traffic_stats(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_plugin_json(&bridge, "getTrafficStats", json!({})).await
}

#[tauri::command]
async fn get_smart_pool_cache(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_plugin_json(&bridge, "getSmartPoolCache", json!({})).await
}

#[tauri::command]
async fn get_vpn_stats(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_plugin_json(&bridge, "getVpnStats", json!({})).await
}

#[tauri::command]
async fn flush_stats_checkpoint(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_plugin_json(&bridge, "flushStatsCheckpoint", json!({})).await
}

#[tauri::command]
async fn reset_vpn_stats(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_plugin_json(&bridge, "resetVpnStats", json!({})).await
}

#[tauri::command]
async fn list_installed_apps(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    include_system: Option<bool>,
) -> Result<Value, String> {
    call_plugin_json(
        &bridge,
        "listInstalledApps",
        json!({ "include_system": include_system.unwrap_or(false) }),
    ).await
}

#[tauri::command]
async fn get_excluded_apps(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    mode: Option<String>,
) -> Result<Value, String> {
    call_plugin_json(
        &bridge,
        "getExcludedApps",
        json!({ "mode": mode.unwrap_or_else(|| "direct".to_string()) }),
    ).await
}

#[tauri::command]
async fn set_excluded_apps(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    packages: Vec<String>,
    mode: Option<String>,
) -> Result<Value, String> {
    call_plugin_json(
        &bridge,
        "setExcludedApps",
        json!({
            "packages": packages,
            "mode": mode.unwrap_or_else(|| "direct".to_string()),
        }),
    ).await
}

#[tauri::command]
async fn scan_qr_code(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_plugin_json(&bridge, "scanQrCode", json!({})).await
}

#[tauri::command]
async fn take_pending_import(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
) -> Result<Value, String> {
    call_plugin_json(&bridge, "takePendingImport", json!({})).await
}

#[tauri::command]
async fn pick_qr_image(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_plugin_json(&bridge, "pickQrImage", json!({})).await
}

#[tauri::command]
async fn pick_import_file(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_plugin_json(&bridge, "pickImportFile", json!({})).await
}

#[tauri::command]
async fn read_clipboard(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    automatic: Option<bool>,
) -> Result<Value, String> {
    call_plugin_json(&bridge, "readClipboard", json!({ "automatic": automatic.unwrap_or(false) }))
        .await.map_err(|_| "Не удалось прочитать буфер обмена".to_string())
}

#[tauri::command]
async fn copy_to_clipboard(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    text: String,
) -> Result<Value, String> {
    call_plugin_json(&bridge, "copyToClipboard", json!({ "text": text })).await
}

#[tauri::command]
async fn mobile_set_node_lte_override(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    node_id: String,
    lte_override: Option<String>,
) -> Result<Value, String> {
    call_core(&bridge, "set_node_lte_override", json!({
        "node_id": node_id,
        "lte_override": lte_override,
    })).await
}

#[tauri::command]
async fn get_smart_settings(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_plugin_json(&bridge, "getSmartSettings", json!({})).await
}

#[tauri::command]
async fn set_smart_settings(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    settings: Value,
) -> Result<Value, String> {
    call_plugin_json(
        &bridge,
        "setSmartSettings",
        json!({ "settings_json": settings.to_string() }),
    ).await
}

#[tauri::command]
async fn smart_probe_ping(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    node_ids: Vec<String>,
) -> Result<Value, String> {
    call_plugin_json(&bridge, "smartProbePing", json!({ "node_ids": node_ids })).await
}

#[tauri::command]
async fn run_smart_selection(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    trigger: Option<String>,
) -> Result<Value, String> {
    call_plugin_json(
        &bridge,
        "runSmartSelection",
        json!({ "trigger": trigger.unwrap_or_else(|| "startup".to_string()) }),
    ).await
}

#[tauri::command]
async fn compare_smart_service(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    service: String,
    active: String,
    reserve: String,
) -> Result<Value, String> {
    call_plugin_json(
        &bridge,
        "compareSmartService",
        json!({ "service": service, "active": active, "reserve": reserve }),
    ).await
}

#[tauri::command]
async fn get_smart_state(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_plugin_json(&bridge, "getSmartState", json!({})).await
}

#[tauri::command]
async fn set_smart_manual_mode(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    manual_mode: bool,
) -> Result<Value, String> {
    call_plugin_json(
        &bridge,
        "setSmartManualMode",
        json!({ "manual_mode": manual_mode }),
    ).await
}

#[tauri::command]
async fn notify_manual_node_selected(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    node_id: String,
    revision: u64,
) -> Result<Value, String> {
    call_plugin_json(
        &bridge,
        "notifyManualNodeSelected",
        json!({ "node_id": node_id, "revision": revision }),
    ).await
}

#[tauri::command]
async fn switch_active_proxy(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    node_id: String,
    label: String,
) -> Result<Value, String> {
    call_plugin_json(
        &bridge,
        "switchActiveProxy",
        json!({ "node_id": node_id, "label": label }),
    ).await
}

#[tauri::command]
async fn get_app_logs(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_plugin_json(&bridge, "getAppLogs", json!({})).await
}

#[tauri::command]
async fn clear_app_logs(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_plugin_json(&bridge, "clearAppLogs", json!({})).await
}

#[tauri::command]
async fn mobile_get_rulesets_ota_status(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
) -> Result<Value, String> {
    call_plugin_json(&bridge, "getRulesetsOtaStatus", json!({})).await
}

#[tauri::command]
async fn mobile_check_rulesets_ota(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    force: Option<bool>,
) -> Result<Value, String> {
    call_plugin_json(
        &bridge,
        "checkRulesetsOta",
        json!({ "force": force.unwrap_or(true) }),
    )
    .await
}

#[tauri::command]
async fn get_dns_state(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_plugin_json(&bridge, "getDnsState", json!({})).await
}

#[tauri::command]
async fn probe_dns(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    force: Option<bool>,
    include_proxy: Option<bool>,
    scope: Option<String>,
) -> Result<Value, String> {
    call_plugin_json(
        &bridge,
        "probeDns",
        json!({
            "force": force.unwrap_or(true),
            "include_proxy": include_proxy.unwrap_or(true),
            "scope": scope.unwrap_or_else(|| "all".to_string()),
        }),
    ).await
}

#[tauri::command]
async fn get_device_identity(bridge: State<'_, AndroidBridge<tauri::Wry>>) -> Result<Value, String> {
    call_core(&bridge, "get_device_identity", json!({})).await
}

#[tauri::command]
async fn set_custom_hwid(
    bridge: State<'_, AndroidBridge<tauri::Wry>>,
    hwid: Option<String>,
) -> Result<Value, String> {
    call_core(&bridge, "set_custom_hwid", json!({ "hwid": hwid })).await
}

#[tauri::command]
fn gpu_ready() {}

fn init_android_plugin<R: Runtime>() -> TauriPlugin<R> {
    PluginBuilder::new("umiray-android")
        .setup(|app, api| {
            let handle = api.register_android_plugin(PLUGIN_PACKAGE, PLUGIN_CLASS)?;
            app.manage(AndroidBridge(handle));
            Ok(())
        })
        .build()
}

pub fn run() {
    tauri::Builder::default()
        .plugin(init_android_plugin())
        .invoke_handler(tauri::generate_handler![
            app_meta,
            gpu_ready,
            initial_snapshot,
            list_nodes,
            list_sources,
            import_subscription,
            preview_clipboard_import,
            import_clipboard_nodes,
            fetch_subscription_url,
            refresh_subscription,
            replace_source_url,
            refresh_all_subscriptions,
            delete_source,
            select_target,
            list_route_presets,
            select_route_preset,
            get_settings,
            update_vpn_settings,
            update_advanced_settings,
            ping_nodes,
            export_encrypted_backup,
            import_encrypted_backup,
            preview_config,
            connect_vpn,
            disconnect_vpn,
            cancel_connect_vpn,
            open_vpn_settings,
            get_android_system_settings,
            open_android_system_settings,
            measure_nodes_speed,
            xray_routes,
            get_mobile_routing,
            set_mobile_routing,
            get_traffic_stats,
            get_smart_pool_cache,
            get_vpn_stats,
            flush_stats_checkpoint,
            reset_vpn_stats,
            list_installed_apps,
            get_excluded_apps,
            set_excluded_apps,
            scan_qr_code,
            take_pending_import,
            pick_qr_image,
            pick_import_file,
            read_clipboard,
            copy_to_clipboard,
            mobile_set_node_lte_override,
            get_smart_settings,
            set_smart_settings,
            smart_probe_ping,
            run_smart_selection,
            compare_smart_service,
            get_smart_state,
            set_smart_manual_mode,
            notify_manual_node_selected,
            switch_active_proxy,
            get_app_logs,
            clear_app_logs,
            mobile_get_rulesets_ota_status,
            mobile_check_rulesets_ota,
            get_dns_state,
            probe_dns,
            get_device_identity,
            set_custom_hwid,
        ])
        .build(tauri::generate_context!())
        .expect("ошибка запуска Android-оболочки umiray-gui")
        .run(|app, event| match event {
            // Закрытие последнего окна не должно завершать общий процесс с VpnService.
            tauri::RunEvent::ExitRequested { api, code: None, .. } => api.prevent_exit(),
            // После удаления задачи Android создаёт новую Activity в живом процессе.
            tauri::RunEvent::ActivityRequested { activity_id, .. } => {
                if let Some(config) = app.config().app.windows.iter().find(|w| w.label == "main") {
                    // Wry удаляет обработчики локального протокола по метке WebView.
                    // Запоздалый onDestroy старой Activity не должен удалить новые.
                    let mut config = config.clone();
                    config.label = format!("android-main-{activity_id}");
                    if let Err(error) = tauri::WebviewWindowBuilder::from_config(app, &config)
                        .and_then(|builder| builder.activity_id(activity_id).build())
                    {
                        eprintln!("Не удалось восстановить окно Umiray — {error}");
                    }
                }
            }
            _ => {}
        });
}
