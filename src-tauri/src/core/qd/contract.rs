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
        ("GET", "/client/api/notifications") => {
            ensure_empty_body(body).map(|()| QdRoute::Get("/client/api/notifications"))
        }
        ("POST", "/client/api/notifications/read") => {
            ensure_empty_body(body).map(|()| QdRoute::Post {
                path: "/client/api/notifications/read",
                body: None,
            })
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

/// Независимая проверка ссылки `qd://` до обращения к qd (совпадает с Go `net/url.Parse`,
/// `clientstate.ParseLink` и `adoptNetworkKey` в qd v0.4.5-alpha): схема `qd://` (без учёта
/// регистра, приводится к строчной), валидный userinfo (символы RFC/Go `validUserinfo`,
/// корректное `%XX`-кодирование без двойного декодирования, непустой ключ до `@`),
/// валидные хост, IPv6-скобки, порт `1..=65535`, путь, параметры (`k` — 64 hex при непустом
/// значении, `alt` — валидные адреса) и фрагмент.
pub fn validate_link(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if !trimmed
        .get(..5)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("qd://"))
    {
        return Err(AppError::invalid("Это не ссылка qd"));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(AppError::invalid("Ссылка qd содержит недопустимые символы"));
    }
    let rest = &trimmed[5..];
    let (before_fragment, fragment) = match rest.split_once('#') {
        Some((head, frag)) => (head, Some(frag)),
        None => (rest, None),
    };
    if let Some(frag) = fragment {
        validate_percent_escapes(frag, "фрагменте")?;
    }
    let (before_query, query) = match before_fragment.split_once('?') {
        Some((head, q)) => (head, Some(q)),
        None => (before_fragment, None),
    };
    let (authority, path) = match before_query.split_once('/') {
        Some((auth, p)) => (auth, Some(p)),
        None => (before_query, None),
    };
    if let Some(p) = path {
        validate_percent_escapes(p, "пути")?;
    }
    // Go net/url.parseAuthority делит authority по ПОСЛЕДНЕМУ '@'.
    let Some((user_info, host_port)) = authority.rsplit_once('@') else {
        return Err(AppError::invalid("В ссылке qd отсутствует ключ доступа"));
    };
    validate_userinfo(user_info)?;
    validate_endpoint(host_port, true)?;
    if let Some(q) = query {
        validate_query(q)?;
    }
    Ok(format!("qd://{rest}"))
}

/// Проверка userinfo по правилам Go `net/url.validUserinfo` + `unescape(..., encodeUserPassword)`.
/// Не возвращает и не переписывает секрет — только подтверждает, что Go `url.Parse` примет его
/// и декодированное имя пользователя не пусто.
fn validate_userinfo(user_info: &str) -> Result<()> {
    if user_info.is_empty() {
        return Err(AppError::invalid("В ссылке qd отсутствует ключ доступа"));
    }
    if !user_info.bytes().all(is_valid_userinfo_byte) {
        return Err(AppError::invalid(
            "Ключ доступа в ссылке qd содержит недопустимые символы",
        ));
    }
    let (raw_user, raw_pass) = match user_info.split_once(':') {
        Some((u, p)) => (u, Some(p)),
        None => (user_info, None),
    };
    let decoded_len = validate_percent_escapes(raw_user, "ключе доступа")?;
    if decoded_len == 0 {
        return Err(AppError::invalid("В ссылке qd отсутствует ключ доступа"));
    }
    if let Some(pass) = raw_pass {
        validate_percent_escapes(pass, "ключе доступа")?;
    }
    Ok(())
}

/// Символы, допускаемые Go `net/url.validUserinfo`.
fn is_valid_userinfo_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b':'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b'%'
                | b'@'
        )
}

/// Проверяет корректность всех `%XX`-последовательностей (как Go `net/url.unescape`
/// вне режима query: `+` не преобразуется). Возвращает число декодированных байт.
fn validate_percent_escapes(raw: &str, where_label: &str) -> Result<usize> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut len = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || hex_val(bytes[i + 1]).is_none()
                || hex_val(bytes[i + 2]).is_none()
            {
                return Err(AppError::invalid(format!(
                    "Некорректное URL-кодирование в {where_label} ссылки qd"
                )));
            }
            i += 3;
        } else {
            i += 1;
        }
        len += 1;
    }
    Ok(len)
}

fn validate_query(query: &str) -> Result<()> {
    if query.is_empty() {
        return Ok(());
    }
    // Go net/url.ParseQuery отклоняет ';' как разделитель параметров.
    if query.contains(';') {
        return Err(AppError::invalid(
            "Ссылка qd содержит недопустимый разделитель ';' в параметрах",
        ));
    }
    let mut seen_k: Option<String> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_key, raw_val) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let key = decode_query_component(raw_key)?;
        let val = decode_query_component(raw_val)?;
        match key.as_str() {
            "k" => {
                if !val.is_empty()
                    && (val.len() != 64 || !val.bytes().all(|b| b.is_ascii_hexdigit()))
                {
                    return Err(AppError::invalid(
                        "Сетевой ключ (параметр k) в ссылке qd повреждён: ожидается ровно 64 шестнадцатеричных символа (32 байта)",
                    ));
                }
                let lowered = val.to_ascii_lowercase();
                if let Some(prev) = &seen_k {
                    if prev != &lowered {
                        return Err(AppError::invalid(
                            "Ссылка qd содержит конфликтующие значения сетевого ключа k",
                        ));
                    }
                } else {
                    seen_k = Some(lowered);
                }
            }
            "alt" if !val.is_empty() => {
                validate_endpoint(&val, false)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn decode_query_component(raw: &str) -> Result<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(AppError::invalid(
                        "Некорректное URL-кодирование в параметрах ссылки qd",
                    ));
                }
                let hi = hex_val(bytes[i + 1]).ok_or_else(|| {
                    AppError::invalid("Некорректное URL-кодирование в параметрах ссылки qd")
                })?;
                let lo = hex_val(bytes[i + 2]).ok_or_else(|| {
                    AppError::invalid("Некорректное URL-кодирование в параметрах ссылки qd")
                })?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8(out)
        .map_err(|_| AppError::invalid("Параметры ссылки qd содержат некорректный UTF-8"))
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn validate_endpoint(host_port: &str, check_url_escapes: bool) -> Result<()> {
    if host_port.is_empty()
        || host_port.chars().any(char::is_whitespace)
        || host_port.bytes().any(|b| {
            matches!(
                b,
                b'<' | b'>' | b'"' | b'`' | b'{' | b'}' | b'|' | b'\\' | b'^'
            )
        })
    {
        return Err(AppError::invalid(
            "В ссылке qd указан некорректный адрес узла",
        ));
    }
    if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((host, tail)) = after_open.split_once(']') else {
            return Err(AppError::invalid("Некорректный IPv6-адрес в ссылке qd"));
        };
        if host.is_empty() || host.contains('[') || tail.contains('[') || tail.contains(']') {
            return Err(AppError::invalid("Некорректный IPv6-адрес в ссылке qd"));
        }
        if check_url_escapes {
            validate_percent_escapes(host, "адресе узла")?;
        }
        if tail.is_empty() {
            return Ok(());
        }
        let Some(port) = tail.strip_prefix(':') else {
            return Err(AppError::invalid("Некорректный порт в ссылке qd"));
        };
        return validate_port(port);
    }
    if host_port.contains('[') || host_port.contains(']') {
        return Err(AppError::invalid("Некорректный адрес узла в ссылке qd"));
    }
    let (host, port) = match host_port.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host_port, None),
    };
    if host.is_empty() {
        return Err(AppError::invalid("В ссылке qd не указан адрес узла"));
    }
    if check_url_escapes {
        validate_percent_escapes(host, "адресе узла")?;
    }
    if let Some(port) = port {
        // Несколько двоеточий без IPv6-скобок отвергаются net.SplitHostPort и net/url.parseHost.
        if port.contains(':') {
            return Err(AppError::invalid("Некорректный порт в ссылке qd"));
        }
        return validate_port(port);
    }
    Ok(())
}

fn validate_port(port: &str) -> Result<()> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AppError::invalid(format!(
            "Некорректный порт в ссылке qd: {port}"
        )));
    }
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

/// Ответил ли qd ошибкой занятой подписки (`ErrSubscribed`), включая локализованное сообщение.
pub fn is_subscription_in_use(error: &AppError) -> bool {
    match error {
        AppError::Invalid(msg) => {
            let lower = msg.to_ascii_lowercase();
            lower.contains("already in use")
                || lower.contains("reset the client")
                || msg.contains("уже добавлена подписка")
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
        assert!(
            validate_link("qd://%ZZ@example.invalid:443").is_err(),
            "accepted invalid escaped username"
        );
        let key64 = "0123456789abcdef".repeat(4);
        assert_eq!(
            validate_link(&format!("  QD://secret@example.com:443?k={key64}#MySub  ")).unwrap(),
            format!("qd://secret@example.com:443?k={key64}#MySub")
        );
        assert_eq!(
            validate_link("qd://secret@example.com").unwrap(),
            "qd://secret@example.com"
        );
        // Экранированные символы в ключе и пароле принимаются без двойного декодирования.
        assert_eq!(
            validate_link(
                "qd://user%2Bkey:pa%3Ass@example.com:443/sub%20path?alt=a.example.com:443#My%20Sub"
            )
            .unwrap(),
            "qd://user%2Bkey:pa%3Ass@example.com:443/sub%20path?alt=a.example.com:443#My%20Sub"
        );
        assert_eq!(
            validate_link("qd://secret@[fe80::1%25eth0]:443").unwrap(),
            "qd://secret@[fe80::1%25eth0]:443"
        );
        assert_eq!(
            validate_link(&format!(
                "qd://secret@[2001:db8::1]:8443?k={}&alt=backup.example.com:444&alt=[2001:db8::2]#My%20Sub",
                key64.to_uppercase()
            ))
            .unwrap(),
            format!(
                "qd://secret@[2001:db8::1]:8443?k={}&alt=backup.example.com:444&alt=[2001:db8::2]#My%20Sub",
                key64.to_uppercase()
            )
        );
        // Пустой параметр k трактуется QD как отсутствие ключа.
        assert!(validate_link("qd://secret@example.com:443?k=").is_ok());
        // URL-кодированный валидный 64-hex ключ.
        let encoded_valid_k = format!("%30{}", &key64[1..]);
        assert!(validate_link(&format!("qd://secret@example.com:443?k={encoded_valid_k}")).is_ok());
        assert_eq!(
            validate_link("qd://secret@[2001:db8::1]").unwrap(),
            "qd://secret@[2001:db8::1]"
        );

        let key64_other = "fedcba9876543210".repeat(4);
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
            "qd://secret@example.com:443?k=zz",
            "qd://secret@example.com:443?k=abc",
            "qd://secret@example.com:443?k=%7a%7a",
            "qd://%ZZ@example.invalid:443",
            "qd://%2@example.invalid:443",
            "qd://abc%@example.invalid:443",
            "qd://user:%ZZ@example.invalid:443",
            "qd://user space@example.invalid:443",
            "qd://ключ@example.invalid:443",
            "qd://secret@ex%ZZ.invalid:443",
            "qd://secret@[fe80::1%ZZeth0]:443",
            "qd://secret@example.invalid:443/bad%ZZpath",
            "qd://secret@example.invalid:443/bad%",
            "qd://secret@example.invalid:443?alt=bad%ZZ",
            "qd://secret@example.invalid:443#bad%ZZ",
            "qd://secret@example.invalid:443#bad%",
            "qd://secret@example.invalid:",
            "qd://secret@example.invalid:+443",
            "qd://secret@2001:db8::1",
            &format!("qd://secret@example.com:443?k={}g", &key64[..63]),
            &format!("qd://secret@example.com:443?k={key64}0"),
            &format!("qd://secret@example.com:443?k=zz&k={key64}"),
            &format!("qd://secret@example.com:443?k=&k={key64}"),
            &format!("qd://secret@example.com:443?k={key64}&k={key64_other}"),
            "qd://secret@example.com:443?k=%ZZ",
            "qd://secret@example.com:443?alt=bad:99999",
            "qd://secret@example.com:443?k=abc;alt=x:443",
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
            classify_call("GET", "/client/api/notifications", None).unwrap(),
            QdRoute::Get("/client/api/notifications")
        );
        assert_eq!(
            classify_call("POST", "/client/api/notifications/read", None).unwrap(),
            QdRoute::Post {
                path: "/client/api/notifications/read",
                body: None,
            }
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
