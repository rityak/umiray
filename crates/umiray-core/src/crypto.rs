//! Криптографическая упаковка локальных секретов и резервных копий `.umiray-backup` (D-015, Q-006, Q-011).
//!
//! - В БД SQLite чувствительные поля (URL подписок, `ProtocolConfig.secrets`, хосты узлов)
//!   шифруются `XChaCha20Poly1305` с привязкой AAD к таблице/записи/полю — без OpenSSL и SQLCipher.
//! - На ПК ключ хранится в локальном провайдере (или файле с правами `0600` для беспарольного Linux TTY).
//! - На Android (D-013, `allowBackup="false"`) допускается режим `StorageCipher::Plaintext`.
//! - Перенос профиля между машинами (Q-011):
//!   1) полный зашифрованный `.umiray-backup` (Argon2id + XChaCha20Poly1305 + SHA-256);
//!   2) открытый обезличенный JSON (`RedactedProfileExport`) без секретов и URL подписок.

use crate::domain::{
    ConnectionProfile, Group, ProfileDocument, ProtectionPolicy, Revision, RouteProfile, SourceKind,
};
use crate::redaction::RedactedProtocolConfig;
use crate::settings::QdSettings;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

const FIELD_ENVELOPE_PREFIX: &str = "umry:v1:";
const BACKUP_MAGIC: &[u8; 8] = b"UMRYBK01";
const BACKUP_FORMAT_VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("ошибка генерации или чтения локального ключа: {0}")]
    KeyStore(String),
    #[error("некорректная длина ключа (ожидалось 32 байта)")]
    InvalidKeyLength,
    #[error("не удалось зашифровать данные")]
    EncryptFailed,
    #[error("не удалось расшифровать данные: неверный ключ или повреждённое хранилище")]
    DecryptFailed,
    #[error("неверный пароль или повреждённый файл резервной копии .umiray-backup")]
    InvalidBackupOrPassphrase,
    #[error("неподдерживаемый формат или версия резервной копии")]
    UnsupportedBackupFormat,
    #[error("пароль для резервной копии не может быть пустым")]
    EmptyPassphrase,
    #[error("ошибка сериализации профиля: {0}")]
    Serialization(String),
}

/// 256-битный симметричный ключ, автоматически затираемый в памяти при освобождении.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; 32]);

impl SecretKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// Абстракция локального провайдера ключей (файл `0600` для Linux TTY, DPAPI/Keychain/SecretService).
pub trait KeyProvider {
    fn load_or_create_key(&self) -> Result<SecretKey, CryptoError>;
}

/// Файловый провайдер ключа с правами `0600` на Unix (работает без GUI и без пароля в Linux TTY).
#[derive(Debug, Clone)]
pub struct FileKeyProvider {
    path: PathBuf,
}

impl FileKeyProvider {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl KeyProvider for FileKeyProvider {
    fn load_or_create_key(&self) -> Result<SecretKey, CryptoError> {
        if self.path.exists() {
            let raw =
                fs::read_to_string(&self.path).map_err(|e| CryptoError::KeyStore(e.to_string()))?;
            let decoded = BASE64
                .decode(raw.trim())
                .map_err(|e| CryptoError::KeyStore(e.to_string()))?;
            if decoded.len() != 32 {
                return Err(CryptoError::InvalidKeyLength);
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&decoded);
            return Ok(SecretKey::from_bytes(key));
        }

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| CryptoError::KeyStore(e.to_string()))?;
            }
        }

        let key = SecretKey::generate();
        let encoded = BASE64.encode(key.as_bytes());
        write_private_file(&self.path, encoded.as_bytes())?;
        Ok(key)
    }
}

fn write_private_file(path: &Path, data: &[u8]) -> Result<(), CryptoError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| CryptoError::KeyStore(e.to_string()))?;
        file.write_all(data)
            .map_err(|e| CryptoError::KeyStore(e.to_string()))?;
        file.sync_all()
            .map_err(|e| CryptoError::KeyStore(e.to_string()))?;
    }
    #[cfg(not(unix))]
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| CryptoError::KeyStore(e.to_string()))?;
        file.write_all(data)
            .map_err(|e| CryptoError::KeyStore(e.to_string()))?;
        file.sync_all()
            .map_err(|e| CryptoError::KeyStore(e.to_string()))?;
    }
    Ok(())
}

/// Режим упаковки чувствительных полей в SQLite.
#[derive(Clone, Debug)]
pub enum StorageCipher {
    /// ПК (по умолчанию): AEAD XChaCha20-Poly1305 с локальным ключом без мастер-пароля.
    Encrypted(SecretKey),
    /// Android (`allowBackup="false"`, D-013) или явные тесты без шифрования.
    Plaintext,
}

impl StorageCipher {
    pub fn seal(&self, aad: &str, plaintext: &[u8]) -> Result<String, CryptoError> {
        match self {
            Self::Plaintext => Ok(format!("plain:v1:{}", BASE64.encode(plaintext))),
            Self::Encrypted(key) => {
                let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
                let mut nonce_bytes = [0u8; NONCE_LEN];
                OsRng.fill_bytes(&mut nonce_bytes);
                let nonce = XNonce::from_slice(&nonce_bytes);
                let ciphertext = cipher
                    .encrypt(
                        nonce,
                        Payload {
                            msg: plaintext,
                            aad: aad.as_bytes(),
                        },
                    )
                    .map_err(|_| CryptoError::EncryptFailed)?;

                let mut combined = Vec::with_capacity(NONCE_LEN + ciphertext.len());
                combined.extend_from_slice(&nonce_bytes);
                combined.extend_from_slice(&ciphertext);
                Ok(format!(
                    "{FIELD_ENVELOPE_PREFIX}{}",
                    BASE64.encode(combined)
                ))
            }
        }
    }

    pub fn open(&self, aad: &str, encoded: &str) -> Result<Vec<u8>, CryptoError> {
        match self {
            Self::Plaintext => {
                let b64 = encoded
                    .strip_prefix("plain:v1:")
                    .ok_or(CryptoError::DecryptFailed)?;
                BASE64.decode(b64).map_err(|_| CryptoError::DecryptFailed)
            }
            Self::Encrypted(key) => {
                let b64 = encoded
                    .strip_prefix(FIELD_ENVELOPE_PREFIX)
                    .ok_or(CryptoError::DecryptFailed)?;
                let combined = BASE64.decode(b64).map_err(|_| CryptoError::DecryptFailed)?;
                if combined.len() <= NONCE_LEN {
                    return Err(CryptoError::DecryptFailed);
                }
                let (nonce_bytes, ciphertext) = combined.split_at(NONCE_LEN);
                let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
                cipher
                    .decrypt(
                        XNonce::from_slice(nonce_bytes),
                        Payload {
                            msg: ciphertext,
                            aad: aad.as_bytes(),
                        },
                    )
                    .map_err(|_| CryptoError::DecryptFailed)
            }
        }
    }
}

/// Параметры KDF Argon2id для файла `.umiray-backup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupKdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for BackupKdfParams {
    fn default() -> Self {
        Self {
            m_cost_kib: 19 * 1024, // 19 MiB (рекомендация OWASP минимум для Argon2id)
            t_cost: 2,
            p_cost: 1,
        }
    }
}

impl BackupKdfParams {
    /// Быстрые параметры для unit-тестов (не использовать в проде).
    pub fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

/// Шифрует полный профиль Umiray в переносимый файл `.umiray-backup` с паролем пользователя (Q-011).
///
/// Формат:
/// `[0..8]   magic "UMRYBK01"`
/// `[8]      version (1)`
/// `[9..13]  m_cost_kib (u32 LE)`
/// `[13..17] t_cost (u32 LE)`
/// `[17..21] p_cost (u32 LE)`
/// `[21..37] salt (16 bytes)`
/// `[37..61] nonce (24 bytes)`
/// `[61..]   XChaCha20Poly1305 ciphertext (AAD = header[0..61])`
pub fn encrypt_backup_with_params(
    doc: &ProfileDocument,
    passphrase: &str,
    kdf: BackupKdfParams,
) -> Result<Vec<u8>, CryptoError> {
    if passphrase.is_empty() {
        return Err(CryptoError::EmptyPassphrase);
    }

    let payload_json =
        serde_json::to_vec(doc).map_err(|e| CryptoError::Serialization(e.to_string()))?;

    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let key = derive_backup_key(passphrase, &salt, kdf)?;

    let mut header = Vec::with_capacity(8 + 1 + 12 + SALT_LEN + NONCE_LEN);
    header.extend_from_slice(BACKUP_MAGIC);
    header.push(BACKUP_FORMAT_VERSION);
    header.extend_from_slice(&kdf.m_cost_kib.to_le_bytes());
    header.extend_from_slice(&kdf.t_cost.to_le_bytes());
    header.extend_from_slice(&kdf.p_cost.to_le_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &payload_json,
                aad: &header,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;

    let mut out = header;
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn encrypt_backup(doc: &ProfileDocument, passphrase: &str) -> Result<Vec<u8>, CryptoError> {
    encrypt_backup_with_params(doc, passphrase, BackupKdfParams::default())
}

/// Расшифровывает переносимый файл `.umiray-backup` и восстанавливает `ProfileDocument`.
pub fn decrypt_backup(bytes: &[u8], passphrase: &str) -> Result<ProfileDocument, CryptoError> {
    const HEADER_LEN: usize = 8 + 1 + 12 + SALT_LEN + NONCE_LEN;
    if passphrase.is_empty() {
        return Err(CryptoError::EmptyPassphrase);
    }
    if bytes.len() <= HEADER_LEN {
        return Err(CryptoError::UnsupportedBackupFormat);
    }
    if &bytes[0..8] != BACKUP_MAGIC {
        return Err(CryptoError::UnsupportedBackupFormat);
    }
    if bytes[8] != BACKUP_FORMAT_VERSION {
        return Err(CryptoError::UnsupportedBackupFormat);
    }

    let m_cost_kib = u32::from_le_bytes(bytes[9..13].try_into().unwrap());
    let t_cost = u32::from_le_bytes(bytes[13..17].try_into().unwrap());
    let p_cost = u32::from_le_bytes(bytes[17..21].try_into().unwrap());
    let salt = &bytes[21..37];
    let nonce_bytes = &bytes[37..61];
    let header = &bytes[0..HEADER_LEN];
    let ciphertext = &bytes[HEADER_LEN..];

    let kdf = BackupKdfParams {
        m_cost_kib,
        t_cost,
        p_cost,
    };
    let key = derive_backup_key(passphrase, salt, kdf)?;

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map_err(|_| CryptoError::InvalidBackupOrPassphrase)?;

    serde_json::from_slice(&plaintext).map_err(|_| CryptoError::InvalidBackupOrPassphrase)
}

fn derive_backup_key(
    passphrase: &str,
    salt: &[u8],
    kdf: BackupKdfParams,
) -> Result<SecretKey, CryptoError> {
    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|_| CryptoError::UnsupportedBackupFormat)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut derived = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut derived)
        .map_err(|_| CryptoError::EncryptFailed)?;
    Ok(SecretKey::from_bytes(derived))
}

/// Обезличенный источник для открытого экспорта без URL подписки и токенов (Q-011).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedSourceExport {
    pub id: String,
    pub name: String,
    pub kind: SourceKind,
    pub has_subscription_url: bool,
    pub enabled: bool,
}

/// Обезличенный узел для открытого экспорта без хоста, UUID, паролей и ключей.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedNodeExport {
    pub id: String,
    pub source_id: String,
    pub display_name: String,
    pub favorite: bool,
    pub protocol: RedactedProtocolConfig,
}

/// Открытый экспорт структуры профиля без секретов (маршруты, группы, настройки, DNS).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedProfileExport {
    pub format_version: u32,
    pub includes_secrets: bool,
    pub revision: Revision,
    pub sources: Vec<RedactedSourceExport>,
    pub nodes: Vec<RedactedNodeExport>,
    pub groups: Vec<Group>,
    pub route_profiles: Vec<RouteProfile>,
    pub connection_profiles: Vec<ConnectionProfile>,
    pub active_connection_id: String,
    pub protection: ProtectionPolicy,
    #[serde(default)]
    pub qd_settings: QdSettings,
}

/// Строит открытый экспорт структуры профиля без секретов и URL подписок (Q-011).
pub fn export_redacted_structure(doc: &ProfileDocument) -> RedactedProfileExport {
    RedactedProfileExport {
        format_version: 1,
        includes_secrets: false,
        revision: doc.revision,
        sources: doc
            .sources
            .iter()
            .map(|s| RedactedSourceExport {
                id: s.id.clone(),
                name: s.name.clone(),
                kind: s.kind.clone(),
                has_subscription_url: s.url.is_some(),
                enabled: s.enabled,
            })
            .collect(),
        nodes: doc
            .nodes
            .iter()
            .map(|n| RedactedNodeExport {
                id: n.id.clone(),
                source_id: n.source_id.clone(),
                display_name: n.effective_display_name().to_string(),
                favorite: n.favorite,
                protocol: RedactedProtocolConfig::from(&n.effective_protocol()),
            })
            .collect(),
        groups: doc.groups.clone(),
        route_profiles: doc.route_profiles.clone(),
        connection_profiles: doc.connection_profiles.clone(),
        active_connection_id: doc.active_connection_id.clone(),
        protection: doc.protection.clone(),
        qd_settings: doc.qd_settings.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{Node, ProtocolConfig, Source};
    use std::collections::BTreeMap;

    fn sample_doc_with_secrets() -> ProfileDocument {
        let mut doc = ProfileDocument::default();
        doc.sources.push(Source {
            id: "src-sub".to_string(),
            name: "Provider".to_string(),
            kind: SourceKind::SubscriptionUrl,
            url: Some("https://sub.example.invalid/token=TOP_SECRET_SUB_TOKEN".to_string()),
            etag: Some("etag-1".to_string()),
            updated_at: Some(1_700_000_000),
            enabled: true,
        });
        let mut secrets = BTreeMap::new();
        secrets.insert(
            "uuid".to_string(),
            "11111111-2222-3333-4444-555555555555".to_string(),
        );
        secrets.insert(
            "private_key".to_string(),
            "SUPER_SECRET_REALITY_KEY".to_string(),
        );
        doc.nodes.push(Node {
            id: "node-1".to_string(),
            source_id: "src-sub".to_string(),
            external_key: Some("fp-abc".to_string()),
            display_name: "FI-Edge".to_string(),
            favorite: true,
            protocol: ProtocolConfig {
                protocol: "vless".to_string(),
                transport: Some("tcp".to_string()),
                server: "secret-node.example.invalid".to_string(),
                port: 443,
                sni: Some("cdn.example.invalid".to_string()),
                utls_fingerprint: Some("chrome".to_string()),
                alpn: vec!["h2".to_string()],
                flow: Some("xtls-rprx-vision".to_string()),
                mux_enabled: false,
                mtu: Some(1400),
                extra: BTreeMap::new(),
                secrets,
            },
            override_cfg: None,
            dialer_node_id: None,
        });
        doc
    }

    #[test]
    fn field_cipher_binds_aad_and_rejects_tampering() {
        let cipher = StorageCipher::Encrypted(SecretKey::generate());
        let sealed = cipher
            .seal("nodes:node-1:secrets", b"secret-payload")
            .expect("seal");
        assert!(!sealed.contains("secret-payload"));

        let opened = cipher.open("nodes:node-1:secrets", &sealed).expect("open");
        assert_eq!(opened, b"secret-payload");

        // Подмена AAD (перенос блоба в другую строку/таблицу) отклоняется
        assert_eq!(
            cipher.open("nodes:node-2:secrets", &sealed),
            Err(CryptoError::DecryptFailed)
        );
    }

    #[test]
    fn backup_roundtrip_wrong_password_and_redacted_export() {
        let doc = sample_doc_with_secrets();
        let bytes = encrypt_backup_with_params(
            &doc,
            "correct-horse-battery",
            BackupKdfParams::fast_for_tests(),
        )
        .expect("encrypt backup");

        // В бинарном файле не должно быть открытых секретов или URL подписки
        let raw_lossy = String::from_utf8_lossy(&bytes);
        assert!(!raw_lossy.contains("TOP_SECRET_SUB_TOKEN"));
        assert!(!raw_lossy.contains("11111111-2222-3333-4444-555555555555"));
        assert!(!raw_lossy.contains("SUPER_SECRET_REALITY_KEY"));

        let restored = decrypt_backup(&bytes, "correct-horse-battery").expect("decrypt backup");
        assert_eq!(restored, doc);

        assert_eq!(
            decrypt_backup(&bytes, "wrong-password"),
            Err(CryptoError::InvalidBackupOrPassphrase)
        );

        let redacted = export_redacted_structure(&doc);
        let redacted_json = serde_json::to_string(&redacted).expect("serialize redacted");
        assert!(!redacted.includes_secrets);
        assert!(!redacted_json.contains("TOP_SECRET_SUB_TOKEN"));
        assert!(!redacted_json.contains("11111111-2222-3333-4444-555555555555"));
        assert!(!redacted_json.contains("SUPER_SECRET_REALITY_KEY"));
        assert!(!redacted_json.contains("secret-node.example.invalid"));
    }

    #[test]
    fn file_key_provider_creates_persists_and_restricts_permissions() {
        let dir = std::env::temp_dir().join(format!("umiray-key-test-{}", uuid::Uuid::new_v4()));
        let key_path = dir.join("local.key");
        let provider = FileKeyProvider::new(&key_path);

        let k1 = provider.load_or_create_key().expect("create key");
        let k2 = provider.load_or_create_key().expect("reload key");
        assert_eq!(k1.as_bytes(), k2.as_bytes());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
