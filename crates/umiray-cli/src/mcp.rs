//! Локальный MCP-адаптер `umiray mcp` (JSON-RPC 2.0 over stdio, D-009, D-016, T-010).
//!
//! Работает исключительно как тонкий клиент `umiray-service` с ролью `ClientActor::Mcp`:
//! - не имеет доступа к секретам БД, произвольным командам ОС и отключению Kill Switch;
//! - при выключенном MCP отказывает до запуска службы;
//! - возвращает структурированные ответы, обезличенные на уровне службы.

use serde_json::{json, Value};
use std::io::{BufRead, Write};
use umiray_core::diagnostics::JournalQuery;
use umiray_core::domain::{EngineKind, NodeOverride, Revision};
use umiray_core::settings::{AdvancedEngineSettings, VpnSettings};
use umiray_service::ipc::{ServiceClient, ServiceOp};

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Обрабатывает поток JSON-RPC 2.0 сообщений MCP (по одному JSON-объекту на строку).
pub fn serve_mcp_stdio<R: BufRead, W: Write>(
    reader: R,
    mut writer: W,
    client: &ServiceClient,
) -> std::io::Result<()> {
    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => handle_jsonrpc_message(&req, client),
            Err(e) => Some(jsonrpc_error(
                Value::Null,
                -32700,
                &format!("некорректный JSON-RPC запрос: {e}"),
            )),
        };

        if let Some(resp) = response {
            writeln!(writer, "{}", serde_json::to_string(&resp).unwrap_or_default())?;
            writer.flush()?;
        }
    }
    Ok(())
}

pub fn handle_jsonrpc_message(req: &Value, client: &ServiceClient) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or_default();
    let params = req.get("params").cloned().unwrap_or(Value::Null);

    // Уведомления (без id) не требуют ответа
    if id.is_none() && method.starts_with("notifications/") {
        return None;
    }
    let req_id = id.unwrap_or(Value::Null);

    match method {
        "ping" => Some(json!({"jsonrpc": "2.0", "id": req_id, "result": {}})),
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "serverInfo": {
                    "name": "umiray-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "capabilities": {
                    "tools": {}
                }
            }
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": mcp_tool_definitions()
            }
        })),
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            Some(dispatch_tool_call(req_id, name, &args, client))
        }
        other => Some(jsonrpc_error(
            req_id,
            -32601,
            &format!("метод MCP «{other}» не поддерживается"),
        )),
    }
}

fn mcp_tool_definitions() -> Value {
    json!([
        {
            "name": "umiray_status",
            "description": "Получить снимок состояния службы, активного ядра и ревизии (без секретов).",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "umiray_route_presets",
            "description": "Активный и доступные пресеты маршрутизации.",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "umiray_apply_smart_ru",
            "description": "При отключённом соединении применить пресет РФ и LAN напрямую, остальное через указанный прокси-узел. Сохраняет выбор в профиле.",
            "inputSchema": {
                "type": "object",
                "required": ["expected_revision", "node_id"],
                "properties": {
                    "expected_revision": {"type": "integer", "minimum": 0},
                    "node_id": {"type": "string", "minLength": 1},
                    "request_id": {"type": "string"}
                }
            }
        },
        {
            "name": "umiray_nodes_list",
            "description": "Список узлов с техническими полями протокола (секреты и хосты скрыты).",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "umiray_node_update_technical",
            "description": "Изменить технические параметры узла (sni, utls_fingerprint, alpn, flow, mux_enabled, mtu) с проверкой >32 КиБ и автооткатом при stall.",
            "inputSchema": {
                "type": "object",
                "required": ["expected_revision", "node_id", "override"],
                "properties": {
                    "expected_revision": {"type": "integer"},
                    "node_id": {"type": "string"},
                    "override": {"type": "object"},
                    "verify_tunnel": {"type": "boolean"},
                    "request_id": {"type": "string"}
                }
            }
        },
        {
            "name": "umiray_route_preview",
            "description": "Предпросмотр скомпилированной конфигурации Mihomo или sing-box без секретов.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "engine": {"type": "string", "enum": ["mihomo", "miray", "sing-box"]}
                }
            }
        },
        {
            "name": "umiray_engine_analyze",
            "description": "Проверить совместимость профиля с целевым ядром ДО переключения (несовместимые узлы, цепочки, деградации групп, блокирующие ошибки).",
            "inputSchema": {
                "type": "object",
                "required": ["target_engine"],
                "properties": {
                    "target_engine": {"type": "string", "enum": ["mihomo", "miray", "sing-box", "qd"]}
                }
            }
        },
        {
            "name": "umiray_connect",
            "description": "Запустить активное ядро через службу с проверкой SHA-256 и материализацией .mrs/.srs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "enable_tun": {"type": "boolean"},
                    "verify_tunnel": {"type": "boolean"},
                    "request_id": {"type": "string"}
                }
            }
        },
        {
            "name": "umiray_disconnect",
            "description": "Остановить активное ядро и удалить временный 0600-конфиг.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "request_id": {"type": "string"}
                }
            }
        },
        {
            "name": "umiray_diagnostics_query",
            "description": "Ограниченная фильтрованная выборка диагностического журнала (domain, node_id, levels, limit, cursor).",
            "inputSchema": {"type": "object", "properties": {
                "domain": {"type": "string"},
                "node_id": {"type": "string"},
                "engine": {"enum": ["mihomo", "sing-box"]},
                "levels": {"type": "array", "items": {"enum": ["debug", "info", "warn", "error"]}},
                "since_ts": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 0},
                "cursor": {"type": "integer", "minimum": 0}
            }}
        },
        { "name": "umiray_manual_get", "description": "Прочитать разрешённые скалярные ручные настройки ядра.", "inputSchema": {"type":"object","required":["engine"],"properties":{"engine":{"enum":["mihomo","miray","sing-box"]}}}},
        { "name": "umiray_manual_patch", "description": "Изменить разрешённые настройки активного подключённого ядра с проверкой туннеля; null удаляет перекрытие.", "inputSchema": {"type":"object","required":["engine","expected_revision","changes"],"properties":{"engine":{"enum":["mihomo","miray","sing-box"]},"expected_revision":{"type":"integer"},"changes":{"type":"object"}}}},
        {
            "name": "umiray_settings_get",
            "description": "Получить текущие общие настройки VPN, настройки QD, расширенные настройки ядер и эффективные перекрытия Kill Switch.",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "umiray_vpn_settings_update",
            "description": "Изменить технические общие настройки VPN (ipv6, strict_route, tun_mtu, sniffer_enabled, dns_hijack) с проверкой >=32 КиБ. Поля allow_lan и mixed_port для MCP запрещены.",
            "inputSchema": {
                "type": "object",
                "required": ["expected_revision", "settings"],
                "properties": {
                    "expected_revision": {"type": "integer"},
                    "settings": {"type": "object"},
                    "verify_tunnel": {"type": "boolean"}
                }
            }
        },
        {
            "name": "umiray_advanced_settings_update",
            "description": "Изменить расширенные технические настройки (dns_mode, mihomo/singbox stack, tls_fragment, prefer_h3 и т.д.) с проверкой >=32 КиБ. Поле raw_overrides для MCP запрещено.",
            "inputSchema": {
                "type": "object",
                "required": ["expected_revision", "settings"],
                "properties": {
                    "expected_revision": {"type": "integer"},
                    "settings": {"type": "object"},
                    "verify_tunnel": {"type": "boolean"}
                }
            }
        },
        {
            "name": "umiray_subscription_import",
            "description": "Импортировать недоверенную подписку/JSON/URI-список (секреты обратно не выдаются).",
            "inputSchema": {
                "type": "object",
                "required": ["expected_revision", "source_id", "source_name", "raw_payload"],
                "properties": {
                    "expected_revision": {"type": "integer"},
                    "source_id": {"type": "string"},
                    "source_name": {"type": "string"},
                    "raw_payload": {"type": "string"},
                    "request_id": {"type": "string"}
                }
            }
        }
    ])
}

fn dispatch_tool_call(id: Value, name: &str, args: &Value, client: &ServiceClient) -> Value {
    let request_id = args
        .get("request_id")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);

    let op = match name {
        "umiray_status" => ServiceOp::GetSnapshot,
        "umiray_nodes_list" => ServiceOp::ListNodes,
        "umiray_route_presets" => ServiceOp::ListRoutePresets,
        "umiray_apply_smart_ru" => {
            let Some(rev) = args.get("expected_revision").and_then(Value::as_u64) else {
                return jsonrpc_error(id, -32602, "отсутствует expected_revision");
            };
            let Some(node) = args.get("node_id").and_then(Value::as_str).filter(|n| !n.is_empty()) else {
                return jsonrpc_error(id, -32602, "отсутствует node_id");
            };
            ServiceOp::ApplySmartRu {
                expected_revision: Revision(rev),
                node_id: node.to_owned(),
            }
        }
        "umiray_route_preview" => {
            let Ok(engine) = args.get("engine").cloned().map(serde_json::from_value).transpose() else {
                return jsonrpc_error(id, -32602, "некорректен engine");
            };
            ServiceOp::PreviewConfig { engine }
        }
        "umiray_engine_analyze" => {
            let Some(target_engine) = args
                .get("target_engine")
                .and_then(|v| serde_json::from_value::<EngineKind>(v.clone()).ok())
            else {
                return jsonrpc_error(id, -32602, "отсутствует или некорректен target_engine");
            };
            ServiceOp::AnalyzeEngineSwitch { target_engine }
        }
        "umiray_connect" => ServiceOp::Connect {
            enable_tun: args.get("enable_tun").and_then(|v| v.as_bool()),
            verify_tunnel: args
                .get("verify_tunnel")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
        },
        "umiray_disconnect" => ServiceOp::Disconnect,
        "umiray_diagnostics_query" => {
            let Ok(query) = serde_json::from_value::<JournalQuery>(args.clone()) else {
                return jsonrpc_error(id, -32602, "некорректный фильтр диагностики");
            };
            ServiceOp::QueryDiagnostics { query }
        }
        "umiray_manual_get" | "umiray_manual_patch" => {
            let Some(engine) = args.get("engine").cloned().and_then(|v| serde_json::from_value::<EngineKind>(v).ok()) else { return jsonrpc_error(id, -32602, "некорректен engine"); };
            if name == "umiray_manual_get" { ServiceOp::InspectManual { engine } } else {
                let Some(rev) = args.get("expected_revision").and_then(|v| v.as_u64()) else { return jsonrpc_error(id, -32602, "отсутствует expected_revision"); };
                let Some(changes) = args.get("changes").cloned().and_then(|v| serde_json::from_value(v).ok()) else { return jsonrpc_error(id, -32602, "некорректен changes"); };
                ServiceOp::PatchManual { expected_revision: Revision(rev), engine, changes }
            }
        }
        "umiray_settings_get" => ServiceOp::GetSettings,
        "umiray_vpn_settings_update" => {
            let Some(rev) = args.get("expected_revision").and_then(|v| v.as_u64()) else {
                return jsonrpc_error(id, -32602, "отсутствует expected_revision");
            };
            let settings = match args
                .get("settings")
                .cloned()
                .map(serde_json::from_value::<VpnSettings>)
            {
                Some(Ok(s)) => s,
                _ => return jsonrpc_error(id, -32602, "некорректный объект settings"),
            };
            let verify_tunnel = args
                .get("verify_tunnel")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            ServiceOp::UpdateVpnSettings {
                expected_revision: Revision(rev),
                settings,
                verify_tunnel,
            }
        }
        "umiray_advanced_settings_update" => {
            let Some(rev) = args.get("expected_revision").and_then(|v| v.as_u64()) else {
                return jsonrpc_error(id, -32602, "отсутствует expected_revision");
            };
            let settings = match args
                .get("settings")
                .cloned()
                .map(serde_json::from_value::<AdvancedEngineSettings>)
            {
                Some(Ok(s)) => s,
                _ => return jsonrpc_error(id, -32602, "некорректный объект settings"),
            };
            let verify_tunnel = args
                .get("verify_tunnel")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            ServiceOp::UpdateAdvancedSettings {
                expected_revision: Revision(rev),
                settings,
                verify_tunnel,
            }
        }
        "umiray_node_update_technical" => {
            let Some(rev) = args.get("expected_revision").and_then(|v| v.as_u64()) else {
                return jsonrpc_error(id, -32602, "отсутствует expected_revision");
            };
            let Some(node_id) = args.get("node_id").and_then(|v| v.as_str()) else {
                return jsonrpc_error(id, -32602, "отсутствует node_id");
            };
            let override_cfg = match args
                .get("override")
                .cloned()
                .map(serde_json::from_value::<NodeOverride>)
            {
                Some(Ok(ov)) => ov,
                _ => return jsonrpc_error(id, -32602, "некорректный объект override"),
            };
            let verify_tunnel = args
                .get("verify_tunnel")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            ServiceOp::UpdateNodeTechnical {
                expected_revision: Revision(rev),
                node_id: node_id.to_string(),
                override_cfg,
                verify_tunnel,
            }
        }
        "umiray_subscription_import" => {
            let Some(rev) = args.get("expected_revision").and_then(|v| v.as_u64()) else {
                return jsonrpc_error(id, -32602, "отсутствует expected_revision");
            };
            let Some(source_id) = args.get("source_id").and_then(|v| v.as_str()) else {
                return jsonrpc_error(id, -32602, "отсутствует source_id");
            };
            let Some(source_name) = args.get("source_name").and_then(|v| v.as_str()) else {
                return jsonrpc_error(id, -32602, "отсутствует source_name");
            };
            let Some(raw_payload) = args.get("raw_payload").and_then(|v| v.as_str()) else {
                return jsonrpc_error(id, -32602, "отсутствует raw_payload");
            };
            ServiceOp::ImportSubscription {
                expected_revision: Revision(rev),
                source_id: source_id.to_string(),
                source_name: source_name.to_string(),
                source_url: None,
                raw_payload: raw_payload.to_string(),
            }
        }
        other => {
            return jsonrpc_error(id, -32602, &format!("инструмент MCP «{other}» не найден"));
        }
    };

    match client.send(op, request_id) {
        Ok(resp) => {
            let text = serde_json::to_string(&resp).unwrap_or_default();
            let is_error = matches!(
                resp,
                umiray_service::ipc::ServiceResponseEnvelope::Error { .. }
                    | umiray_service::ipc::ServiceResponseEnvelope::ChangeRolledBack { .. }
            );
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "isError": is_error,
                    "content": [{"type": "text", "text": text}]
                }
            })
        }
        Err(e) => jsonrpc_error(id, -32000, &format!("ошибка связи со службой: {e}")),
    }
}

fn jsonrpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::{Arc, Mutex};
    use umiray_core::crypto::StorageCipher;
    use umiray_core::storage::ProfileStore;
    use umiray_service::ipc::{spawn_service_server, ServiceEndpoint};
    use umiray_service::{ClientActor, ServiceRuntime};

    #[test]
    fn mcp_stdio_handles_initialize_list_and_live_service_calls_without_leaking_secrets() {
        let sock = std::env::temp_dir().join(format!("umiray-mcp-stdio-{}.sock", std::process::id()));
        let store = ProfileStore::open_in_memory(StorageCipher::Plaintext).expect("store");
        let mut rt = ServiceRuntime::new(store, "uid:1000").expect("rt");
        // Включаем MCP и импортируем узел через GUI-актора
        let _ = rt.handle_request(umiray_service::ipc::ServiceRequestEnvelope {
            client_ipc_version: umiray_service::SERVICE_IPC_VERSION,
            actor: ClientActor::Gui,
            request_id: None,
            op: ServiceOp::ImportSubscription {
                expected_revision: Revision(1),
                source_id: "s1".to_string(),
                source_name: "Sub".to_string(),
                source_url: Some("https://sub.invalid/SECRET_URL".to_string()),
                raw_payload: "vless://aaaa1111-2222-3333-4444-555566667777@node.invalid:443#NL-1"
                    .to_string(),
            },
        });
        let _ = rt.handle_request(umiray_service::ipc::ServiceRequestEnvelope {
            client_ipc_version: umiray_service::SERVICE_IPC_VERSION,
            actor: ClientActor::Gui,
            request_id: None,
            op: ServiceOp::SetMcpEnabled {
                expected_revision: Revision(2),
                enabled: true,
            },
        });

        let server = spawn_service_server(&sock, Arc::new(Mutex::new(rt))).expect("spawn service");
        let client = ServiceClient::new(ServiceEndpoint::unix(&sock), ClientActor::Mcp);

        let input = "\
{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n\
{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n\
{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"umiray_nodes_list\",\"arguments\":{}}}\n\
{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"umiray_route_preview\",\"arguments\":{\"engine\":\"sing-box\"}}}\n";

        let mut out = Vec::new();
        serve_mcp_stdio(Cursor::new(input.as_bytes()), &mut out, &client).expect("serve stdio");
        let out_str = String::from_utf8(out).expect("utf8");
        let lines: Vec<Value> = out_str
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid json line"))
            .collect();
        assert_eq!(lines.len(), 4);
        assert!(out_str.contains("umiray_manual_get"));
        assert!(out_str.contains("umiray_manual_patch"));
        assert_eq!(lines[0]["result"]["serverInfo"]["name"], "umiray-mcp");
        assert!(!out_str.contains("aaaa1111-2222-3333-4444-555566667777"));
        assert!(!out_str.contains("SECRET_URL"));
        assert!(!out_str.contains("node.invalid"));

        server.shutdown();
    }
}
