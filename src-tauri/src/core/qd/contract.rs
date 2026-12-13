//! Контракт взаимодействия клиента с локальным API qd v0.4.5-alpha (T-199 #8, D-206).
//!
//! Проверяет ссылки `qd://` до обращения к ядру и ограничивает проксируемую команду
//! `qd_call` точным белым списком `(метод, путь)`. Операции питания (`connect`/`disconnect`),
//! самообновления и прочие внутренние маршруты qd через `qd_call` запрещены.

use serde_json::Value;

use crate::error::{AppError, Result};

/// Разрешённая операция через `qd_call`.
#[derive(Debug, PartialEq)]
pub enum QdRoute {
    /// Чтение состояния разделов qd (`GET`, без повышения прав).
    Get(&'static str),
    /// Изменение настроек/маршрутов/переключателей или обновление списка узлов (`POST`, без повышения прав).
    Post {
        path: &'static str,
        body: Option<Value>,
    },
    /// Импорт ссылки `qd://` под замком подключения, без авто-сброса.
    Import { uri: String },
    /// Явный сброс qd под замком подключения с синхронизацией `wanted`, `label` и `pending`.
    Reset { subscription: bool },
}

/// Проверить метод, путь и базовую форму тела запроса для `qd_call`.
pub fn classify_call(method: &str, path: &str, body: Option<Value>) -> Result<QdRoute> {
    if path.contains('?') || path.contains('#') || path.contains("..") {
        return Err(AppError::invalid(format!(
            "qd: недопустимый путь API: {path}"
        )));
    }
    match (method, path) {
        ("GET", "/client/api/nodes") => {
            ensure_empty_body(body).map(|()| QdRoute::Get("/client/api/nodes"))
        }
        ("GET", "/client/api/about") => {
            ensure_empty_body(body).map(|()| QdRoute::Get("/client/api/about"))
        }
        ("GET", "/client/api/history/1") => {
            ensure_empty_body(body).map(|()| QdRoute::Get("/client/api/history/1"))
        }
        ("GET", "/client/api/history/5") => {
            ensure_empty_body(body).map(|()| QdRoute::Get("/client/api/history/5"))
        }
        ("GET", "/client/api/history/15") => {
            ensure_empty_body(body).map(|()| QdRoute::Get("/client/api/history/15"))
        }
        ("GET", "/client/api/history/60") => {
            ensure_empty_body(body).map(|()| QdRoute::Get("/client/api/history/60"))
        }
        ("GET", "/client/api/settings") => {
            ensure_empty_body(body).map(|()| QdRoute::Get("/client/api/settings"))
        }
        ("GET", "/client/api/routing") => {
            ensure_empty_body(body).map(|()| QdRoute::Get("/client/api/routing"))
        }
        ("GET", "/client/api/routing/processes") => {
            ensure_empty_body(body).map(|()| QdRoute::Get("/client/api/routing/processes"))
        }
        ("POST", "/client/api/toggle") => checked_patch(body, path).map(|body| QdRoute::Post {
            path: "/client/api/toggle",
            body: Some(body),
        }),
        ("POST", "/client/api/subscription/refresh") => {
            ensure_empty_body(body).map(|()| QdRoute::Post {
                path: "/client/api/subscription/refresh",
                body: None,
            })
        }
        ("POST", "/client/api/settings") => checked_patch(body, path).map(|body| QdRoute::Post {
            path: "/client/api/settings",
            body: Some(body),
        }),
        ("POST", "/client/api/routing") => checked_patch(body, path).map(|body| QdRoute::Post {
            path: "/client/api/routing",
            body: Some(body),
        }),
        ("POST", "/client/api/import") => {
            let obj = require_object(body, path)?;
            let raw = obj
                .get("uri")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::invalid("Укажите ссылку qd://"))?;
            let uri = validate_link(raw)?;
            Ok(QdRoute::Import { uri })
        }
        ("POST", "/client/api/reset") => {
            if body != Some(serde_json::json!({"subscription":true})) {
                return Err(AppError::invalid("Подтвердите удаление данных qd"));
            }
            Ok(QdRoute::Reset { subscription: true })
        }
        (_, "/client/api/connect" | "/client/api/disconnect") => Err(AppError::invalid(
            "qd: управление подключением выполняется только через команды питания ядра",
        )),
        _ => Err(AppError::invalid(format!(
            "qd: вызов {method} {path} запрещён контрактом клиента"
        ))),
    }
}

fn ensure_empty_body(body: Option<Value>) -> Result<()> {
    match body {
        None | Some(Value::Null) => Ok(()),
        Some(_) => Err(AppError::invalid("qd: этот запрос не принимает тело")),
    }
}

fn checked_patch(body: Option<Value>, path: &str) -> Result<Value> {
    let patch = require_object(body, path)?;
    let fields = patch.as_object().expect("require_object");
    if fields.is_empty()
        || !fields
            .iter()
            .all(|(key, value)| match (path, key.as_str()) {
                ("/client/api/toggle", "egress" | "adblock") => value.is_boolean(),
                ("/client/api/settings", "refreshMinutes") => {
                    value.as_u64().is_some_and(|v| (1..=1440).contains(&v))
                }
                ("/client/api/settings", "relayMode") => {
                    matches!(value.as_str(), Some("off" | "auto" | "only"))
                }
                ("/client/api/routing", "defaultRole") => value.is_string(),
                ("/client/api/routing", "rules" | "bundles" | "domains") => value
                    .as_array()
                    .is_some_and(|rows| rows.iter().all(Value::is_object)),
                _ => false,
            })
    {
        return Err(AppError::invalid("qd: недопустимые поля запроса"));
    }
    Ok(patch)
}

fn require_object(body: Option<Value>, path: &str) -> Result<Value> {
    match body {
        Some(value @ Value::Object(_)) => Ok(value),
        _ => Err(AppError::invalid(format!(
            "qd: запрос {path} требует JSON-объект"
        ))),
    }
}

/// Независимая проверка ссылки `qd://` до обращения к qd (совпадает с `clientstate.ParseLink`
/// в qd v0.4.5-alpha): схема `qd://` (без учёта регистра, приводится к строчной), непустой ключ
/// до `@`, непустой хост и корректный порт `1..=65535` (если указан).
pub fn validate_link(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if !trimmed
        .get(..5)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("qd://"))
    {
        return Err(AppError::invalid("Это не ссылка qd"));
    }
    let rest = &trimmed[5..];
    if rest.chars().any(char::is_control) {
        return Err(AppError::invalid("Ссылка qd содержит недопустимые символы"));
    }
    let before_fragment = rest.split('#').next().unwrap_or("");
    let before_query = before_fragment.split('?').next().unwrap_or("");
    let authority = before_query.split('/').next().unwrap_or("");
    let Some((user_info, host_port)) = authority.split_once('@') else {
        return Err(AppError::invalid("В ссылке qd отсутствует ключ доступа"));
    };
    let key = user_info.split(':').next().unwrap_or("");
    if key.is_empty() || key.chars().any(char::is_whitespace) {
        return Err(AppError::invalid("В ссылке qd отсутствует ключ доступа"));
    }
    validate_endpoint(host_port)?;
    Ok(format!("qd://{rest}"))
}

fn validate_endpoint(host_port: &str) -> Result<()> {
    if host_port.is_empty() || host_port.chars().any(char::is_whitespace) {
        return Err(AppError::invalid("В ссылке qd не указан адрес узла"));
    }
    if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((host, tail)) = after_open.split_once(']') else {
            return Err(AppError::invalid("Некорректный IPv6-адрес в ссылке qd"));
        };
        if host.is_empty() {
            return Err(AppError::invalid("В ссылке qd не указан адрес узла"));
        }
        if tail.is_empty() {
            return Ok(());
        }
        let Some(port) = tail.strip_prefix(':') else {
            return Err(AppError::invalid("Некорректный порт в ссылке qd"));
        };
        return validate_port(port);
    }
    if let Some((host, port)) = host_port.rsplit_once(':') {
        if host.is_empty() {
            return Err(AppError::invalid("В ссылке qd не указан адрес узла"));
        }
        return validate_port(port);
    }
    Ok(())
}

fn validate_port(port: &str) -> Result<()> {
    let parsed: u16 = port
        .parse()
        .map_err(|_| AppError::invalid(format!("Некорректный порт в ссылке qd: {port}")))?;
    if parsed == 0 {
        return Err(AppError::invalid(
            "Порт в ссылке qd должен быть от 1 до 65535",
        ));
    }
    Ok(())
}

/// Ответил ли qd ошибкой занятой подписки (`ErrSubscribed`).
pub fn is_subscription_in_use(error: &AppError) -> bool {
    match error {
        AppError::Invalid(msg) => {
            let lower = msg.to_ascii_lowercase();
            lower.contains("already in use") || lower.contains("reset the client")
        }
        _ => false,
    }
}

/// Явное сообщение при попытке импортировать ссылку поверх существующей подписки (T-199 #8).
pub fn subscription_in_use_error() -> AppError {
    AppError::invalid(
        "В qd уже добавлена подписка. Сначала явно удалите текущую подписку (сброс очистит настройки и правила qd), затем добавьте новую.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn restricts_patch_fields() {
        for (path, patch) in [
            ("settings", json!({"fixedRate":42})),
            ("settings", json!({"refreshMinutes":0})),
            ("settings", json!({"relayMode":"bad"})),
            ("toggle", json!({"adblock":"false"})),
            ("routing", json!({"rules":null})),
            ("routing", json!({"bundles":[],"other":true})),
        ] {
            assert!(classify_call("POST", &format!("/client/api/{path}"), Some(patch)).is_err());
        }
        assert!(classify_call(
            "POST",
            "/client/api/settings",
            Some(json!({"refreshMinutes":480,"relayMode":"auto"}))
        )
        .is_ok());
    }

    #[test]
    fn validates_and_normalizes_qd_links() {
        assert_eq!(
            validate_link("  QD://secret@example.com:443?k=abc#MySub  ").unwrap(),
            "qd://secret@example.com:443?k=abc#MySub"
        );
        assert_eq!(
            validate_link("qd://secret@example.com").unwrap(),
            "qd://secret@example.com"
        );
        assert_eq!(
            validate_link("qd://secret@[2001:db8::1]:8443#v6").unwrap(),
            "qd://secret@[2001:db8::1]:8443#v6"
        );
        assert_eq!(
            validate_link("qd://secret@[2001:db8::1]").unwrap(),
            "qd://secret@[2001:db8::1]"
        );

        for bad in [
            "",
            "https://example.com",
            "qd://",
            "qd://example.com:443",
            "qd://@example.com:443",
            "qd://secret@",
            "qd://secret@:443",
            "qd://secret@example.com:0",
            "qd://secret@example.com:70000",
            "qd://secret@example.com:abc",
            "qd://secret@[2001:db8::1",
            "qd://secret@[]:443",
            "qd://secret@example.com\n#bad",
        ] {
            assert!(
                validate_link(bad).is_err(),
                "некорректная ссылка должна отклоняться: {bad:?}"
            );
        }
    }

    #[test]
    fn allows_documented_contract_routes_and_rejects_everything_else() {
        assert_eq!(
            classify_call("GET", "/client/api/nodes", None).unwrap(),
            QdRoute::Get("/client/api/nodes")
        );
        assert_eq!(
            classify_call("GET", "/client/api/history/15", None).unwrap(),
            QdRoute::Get("/client/api/history/15")
        );
        assert_eq!(
            classify_call("POST", "/client/api/toggle", Some(json!({"egress": true}))).unwrap(),
            QdRoute::Post {
                path: "/client/api/toggle",
                body: Some(json!({"egress": true})),
            }
        );
        assert_eq!(
            classify_call("POST", "/client/api/subscription/refresh", None).unwrap(),
            QdRoute::Post {
                path: "/client/api/subscription/refresh",
                body: None,
            }
        );
        assert_eq!(
            classify_call(
                "POST",
                "/client/api/import",
                Some(json!({"uri": "QD://k@host:443#Tag"})),
            )
            .unwrap(),
            QdRoute::Import {
                uri: "qd://k@host:443#Tag".into(),
            }
        );
        assert_eq!(
            classify_call(
                "POST",
                "/client/api/reset",
                Some(json!({"subscription": true})),
            )
            .unwrap(),
            QdRoute::Reset { subscription: true }
        );
        assert!(classify_call("POST", "/client/api/reset", None).is_err());
        assert!(classify_call(
            "POST",
            "/client/api/reset",
            Some(json!({"subscription":false}))
        )
        .is_err());

        // Запрещённые пути и методы:
        for (method, path, body) in [
            ("POST", "/client/api/connect", None),
            ("POST", "/client/api/disconnect", None),
            ("GET", "/client/api/state", None),
            ("GET", "/client/api/reset", None),
            ("POST", "/client/api/nodes", None),
            ("DELETE", "/client/api/nodes", None),
            ("GET", "/client/api/history/99", None),
            ("GET", "/client/api/update", None),
            ("POST", "/client/api/setup/install", None),
            ("GET", "/client/api/routing/export", None),
            (
                "POST",
                "/client/api/routing/import",
                Some(json!({"code": ""})),
            ),
            ("GET", "/client/api/nodes?x=1", None),
            ("GET", "/client/api/../etc/passwd", None),
            (
                "POST",
                "/client/api/import",
                Some(json!({"uri": "qd://broken"})),
            ),
            (
                "POST",
                "/client/api/reset",
                Some(json!({"subscription": "yes"})),
            ),
            ("POST", "/client/api/toggle", None),
            ("GET", "/client/api/nodes", Some(json!({"unexpected": 1}))),
        ] {
            assert!(
                classify_call(method, path, body).is_err(),
                "вызов {method} {path} должен быть отклонён"
            );
        }
    }

    #[test]
    fn detects_qd_already_in_use_error() {
        let err = AppError::invalid(
            "a subscription is already in use: reset the client before adding another one",
        );
        assert!(is_subscription_in_use(&err));
        assert!(!is_subscription_in_use(&AppError::invalid(
            "the link carries no key"
        )));
    }
}
