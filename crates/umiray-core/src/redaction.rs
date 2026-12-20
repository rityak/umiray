//! Пополевое маскирование `ProtocolConfig` для MCP и журналов (D-016).
//!
//! Технические параметры протокола (транспорт, uTLS, ALPN, flow, mux, MTU) остаются
//! видимыми и редактируемыми, а секреты (`UUID`, пароли, ключи, токены) никогда не
//! раскрываются наружу.

use crate::domain::ProtocolConfig;
use serde::{Deserialize, Serialize};

pub const REDACTED_MARKER: &str = "[REDACTED]";

/// Обезличенное представление параметров протокола для MCP и диагностики.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedProtocolConfig {
    pub protocol: String,
    pub transport: Option<String>,
    pub port: u16,
    pub utls_fingerprint: Option<String>,
    pub alpn: Vec<String>,
    pub flow: Option<String>,
    pub mux_enabled: bool,
    pub mtu: Option<u16>,
    pub secret_keys_present: Vec<String>,
}

impl From<&ProtocolConfig> for RedactedProtocolConfig {
    fn from(cfg: &ProtocolConfig) -> Self {
        Self {
            protocol: cfg.protocol.clone(),
            transport: cfg.transport.clone(),
            port: cfg.port,
            utls_fingerprint: cfg.utls_fingerprint.clone(),
            alpn: cfg.alpn.clone(),
            flow: cfg.flow.clone(),
            mux_enabled: cfg.mux_enabled,
            mtu: cfg.mtu,
            secret_keys_present: cfg.secrets.keys().cloned().collect(),
        }
    }
}

/// Заменяет известные секреты в тексте диагностического сообщения.
pub fn scrub_secrets(message: &str, secrets: &[&str]) -> String {
    let mut cleaned = message.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            cleaned = cleaned.replace(secret, REDACTED_MARKER);
        }
    }
    cleaned
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn protocol_redaction_preserves_technical_fields_and_hides_secrets() {
        let mut secrets = BTreeMap::new();
        secrets.insert("uuid".to_string(), "00000000-0000-4000-8000-000000000001".to_string());
        secrets.insert("private_key".to_string(), "super-secret-key".to_string());

        let cfg = ProtocolConfig {
            protocol: "vless".to_string(),
            transport: Some("ws".to_string()),
            server: "edge-a.invalid".to_string(),
            port: 443,
            sni: Some("cdn.invalid".to_string()),
            utls_fingerprint: Some("firefox".to_string()),
            alpn: vec!["h2".to_string()],
            flow: Some("xtls-rprx-vision".to_string()),
            mux_enabled: true,
            mtu: Some(1400),
            extra: BTreeMap::new(),
            secrets,
        };

        let redacted = RedactedProtocolConfig::from(&cfg);
        let json = serde_json::to_string(&redacted).expect("serialize redacted config");

        assert_eq!(redacted.protocol, "vless");
        assert_eq!(redacted.transport.as_deref(), Some("ws"));
        assert_eq!(redacted.utls_fingerprint.as_deref(), Some("firefox"));
        assert_eq!(redacted.mtu, Some(1400));
        assert!(!json.contains("00000000-0000-4000-8000-000000000001"));
        assert!(!json.contains("super-secret-key"));
        assert!(!json.contains("edge-a.invalid"));
        assert_eq!(redacted.secret_keys_present, vec!["private_key", "uuid"]);
    }

    #[test]
    fn scrub_secrets_masks_tokens_in_logs() {
        let line = "handshake failed for token=abc123secret on node";
        assert_eq!(
            scrub_secrets(line, &["abc123secret", ""]),
            "handshake failed for token=[REDACTED] on node"
        );
    }
}
