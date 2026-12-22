//! Практичное SQLite-хранилище профиля Umiray 2.0 (`umiray-core::storage`, D-015, Q-006, Q-011, S-005).
//!
//! - Единый bundled `rusqlite` для Windows, Linux, macOS и Android (без OpenSSL/SQLCipher).
//! - На ПК все чувствительные данные (URL подписок, `ProtocolConfig.secrets`, адрес сервера узла)
//!   шифруются `XChaCha20Poly1305` до записи в SQLite — в файле БД и домашней папке нет открытых YAML/JSON.
//! - Никогда не создаёт пустую БД поверх существующего повреждённого файла.
//! - Отдельная база `client.db` автономного QD (D-015) не объединяется с базой Umiray.

use crate::crypto::{
    decrypt_backup, encrypt_backup_with_params, export_redacted_structure, BackupKdfParams,
    CryptoError, RedactedProfileExport, StorageCipher,
};
use crate::domain::{
    validate_profile, ConnectionProfile, Group, Node, NodeOverride, ProfileDocument,
    ProtectionPolicy, ProtocolConfig, Revision, RouteProfile, Source, SourceKind, ValidationError,
};
use crate::settings::{AdvancedEngineSettings, QdSettings, VpnSettings};
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const CURRENT_SCHEMA_VERSION: u32 = 3;
const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("файл базы данных повреждён или не является SQLite; перезапись запрещена: {0}")]
    CorruptedDatabase(String),
    #[error("неподдерживаемая версия схемы БД: {found} (поддерживается до {supported})")]
    UnsupportedSchemaVersion { found: u32, supported: u32 },
    #[error("конфликт ревизий в хранилище: ожидалась {expected:?}, актуальная {actual:?}")]
    RevisionConflict {
        expected: Revision,
        actual: Revision,
    },
    #[error("нарушение целостности профиля: {0:?}")]
    Validation(Vec<ValidationError>),
    #[error("криптографическая ошибка хранилища: {0}")]
    Crypto(#[from] CryptoError),
    #[error("ошибка SQLite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("ошибка сериализации данных хранилища: {0}")]
    Json(#[from] serde_json::Error),
    #[error("ошибка файловой системы: {0}")]
    Io(#[from] std::io::Error),
}

/// Открытая техническая часть протокола, хранящаяся рядом с зашифрованным секретным блобом.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredTechnicalProtocol {
    protocol: String,
    transport: Option<String>,
    port: u16,
    sni: Option<String>,
    utls_fingerprint: Option<String>,
    alpn: Vec<String>,
    flow: Option<String>,
    mux_enabled: bool,
    mtu: Option<u16>,
    #[serde(default)]
    extra: BTreeMap<String, String>,
    #[serde(default)]
    dialer_node_id: Option<String>,
}

/// Зашифрованный секретный блоб узла (хост + все `ProtocolConfig.secrets`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredSecretPayload {
    server: String,
    secrets: BTreeMap<String, String>,
}

/// Запись аудита ревизий (без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeRecord {
    pub revision: Revision,
    pub actor: String,
    pub summary: String,
    pub created_at: u64,
}

/// Хранилище профиля Umiray на базе локальной SQLite.
pub struct ProfileStore {
    conn: Connection,
    cipher: StorageCipher,
}

impl ProfileStore {
    /// Открывает или инициализирует SQLite-хранилище на диске.
    ///
    /// Если файл уже существует и не пуст, предварительно проверяет заголовок SQLite и `PRAGMA quick_check`,
    /// чтобы не создать пустую БД поверх повреждённого или чужого файла (`storage.md`).
    pub fn open_file(path: &Path, cipher: StorageCipher) -> Result<Self, StorageError> {
        let existed_non_empty = match fs::metadata(path) {
            Ok(meta) => meta.len() > 0,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(StorageError::Io(e)),
        };

        if existed_non_empty {
            verify_sqlite_file_header(path)?;
        } else if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| {
            if existed_non_empty {
                StorageError::CorruptedDatabase(e.to_string())
            } else {
                StorageError::Sqlite(e)
            }
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }

        let store = Self { conn, cipher };
        store.configure_pragmas(existed_non_empty)?;
        store.init_or_verify_schema(existed_non_empty)?;

        // Если файл существовал — проверяем, что данные действительно читаются и расшифровываются.
        if existed_non_empty {
            let _ = store.load_profile()?;
        }

        Ok(store)
    }

    /// Открывает SQLite в памяти (для модульных и интеграционных тестов).
    pub fn open_in_memory(cipher: StorageCipher) -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn, cipher };
        store.configure_pragmas(false)?;
        store.init_or_verify_schema(false)?;
        Ok(store)
    }

    fn configure_pragmas(&self, verify_existing: bool) -> Result<(), StorageError> {
        self.conn.pragma_update(None, "foreign_keys", "ON")?;
        self.conn.pragma_update(None, "busy_timeout", 5000)?;
        let _ = self.conn.pragma_update(None, "journal_mode", "WAL");
        if verify_existing {
            let check: String = self
                .conn
                .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
                .map_err(|e| StorageError::CorruptedDatabase(e.to_string()))?;
            if check != "ok" {
                return Err(StorageError::CorruptedDatabase(check));
            }
        }
        Ok(())
    }

    fn init_or_verify_schema(&self, existed_non_empty: bool) -> Result<(), StorageError> {
        let has_meta: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_meta')",
            [],
            |r| r.get(0),
        )?;

        if existed_non_empty && !has_meta {
            return Err(StorageError::CorruptedDatabase(
                "файл SQLite не содержит таблицу schema_meta Umiray".to_string(),
            ));
        }

        if has_meta {
            let found: u32 = self.conn.query_row(
                "SELECT CAST(value AS INTEGER) FROM schema_meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )?;
            if found > CURRENT_SCHEMA_VERSION {
                return Err(StorageError::UnsupportedSchemaVersion {
                    found,
                    supported: CURRENT_SCHEMA_VERSION,
                });
            }
            if found < 2 {
                self.migrate_v1_to_v2()?;
            }
            if found < 3 {
                let tx = self.conn.unchecked_transaction()?;
                tx.execute("ALTER TABLE connection_profiles ADD COLUMN manual_json TEXT NOT NULL DEFAULT '{}'", [])?;
                tx.execute(
                    "UPDATE schema_meta SET value = '3' WHERE key = 'schema_version'",
                    [],
                )?;
                tx.commit()?;
            }
            return Ok(());
        }

        self.conn.execute_batch(
            r#"
            CREATE TABLE schema_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE profile_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                revision INTEGER NOT NULL,
                active_connection_id TEXT NOT NULL,
                protection_json TEXT NOT NULL,
                qd_settings_json TEXT NOT NULL,
                mcp_enabled INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE sources (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                kind TEXT NOT NULL,
                url_sealed TEXT,
                etag TEXT,
                updated_at INTEGER,
                enabled INTEGER NOT NULL,
                sort_order INTEGER NOT NULL
            );
            CREATE TABLE nodes (
                id TEXT PRIMARY KEY,
                source_id TEXT NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
                external_key TEXT,
                display_name TEXT NOT NULL,
                favorite INTEGER NOT NULL,
                technical_json TEXT NOT NULL,
                secrets_sealed TEXT NOT NULL,
                override_json TEXT,
                sort_order INTEGER NOT NULL
            );
            CREATE TABLE groups (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                strategy TEXT NOT NULL,
                node_ids_json TEXT NOT NULL,
                source_ids_json TEXT NOT NULL,
                nested_group_ids_json TEXT NOT NULL,
                sort_order INTEGER NOT NULL
            );
            CREATE TABLE route_profiles (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                default_action_json TEXT NOT NULL,
                rules_json TEXT NOT NULL,
                dns_policy_json TEXT NOT NULL,
                dns_authority_json TEXT NOT NULL,
                sort_order INTEGER NOT NULL
            );
            CREATE TABLE connection_profiles (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                engine TEXT NOT NULL,
                route_profile_id TEXT NOT NULL REFERENCES route_profiles(id),
                active_target_json TEXT,
                vpn_settings_json TEXT NOT NULL,
                advanced_settings_json TEXT NOT NULL,
                engine_settings_json TEXT NOT NULL,
                manual_json TEXT NOT NULL DEFAULT '{}',
                sort_order INTEGER NOT NULL
            );
            CREATE TABLE change_history (
                revision INTEGER PRIMARY KEY,
                actor TEXT NOT NULL,
                summary TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            "#,
        )?;

        self.conn.execute(
            "INSERT INTO schema_meta (key, value) VALUES ('schema_version', ?1)",
            params![CURRENT_SCHEMA_VERSION.to_string()],
        )?;

        let initial = ProfileDocument::default();
        self.write_profile_unchecked(&initial, "system", "init_default_profile")?;
        Ok(())
    }

    fn migrate_v1_to_v2(&self) -> Result<(), StorageError> {
        let default_qd = serde_json::to_string(&QdSettings::default())?;
        let default_vpn = serde_json::to_string(&VpnSettings::default())?;
        let default_adv = serde_json::to_string(&AdvancedEngineSettings::default())?;

        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "ALTER TABLE profile_state ADD COLUMN qd_settings_json TEXT NOT NULL DEFAULT ''",
            [],
        )?;
        tx.execute(
            "UPDATE profile_state SET qd_settings_json = ?1 WHERE qd_settings_json = ''",
            params![default_qd],
        )?;
        tx.execute(
            "ALTER TABLE connection_profiles ADD COLUMN vpn_settings_json TEXT NOT NULL DEFAULT ''",
            [],
        )?;
        tx.execute(
            "UPDATE connection_profiles SET vpn_settings_json = ?1 WHERE vpn_settings_json = ''",
            params![default_vpn],
        )?;
        tx.execute(
            "ALTER TABLE connection_profiles ADD COLUMN advanced_settings_json TEXT NOT NULL DEFAULT ''",
            [],
        )?;
        tx.execute(
            "UPDATE connection_profiles SET advanced_settings_json = ?1 WHERE advanced_settings_json = ''",
            params![default_adv],
        )?;
        tx.execute(
            "UPDATE schema_meta SET value = '2' WHERE key = 'schema_version'",
            [],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Загружает текущий согласованный профиль из SQLite с расшифровкой секретных полей.
    pub fn load_profile(&self) -> Result<ProfileDocument, StorageError> {
        let (revision_val, active_connection_id, protection_json, qd_settings_json, mcp_enabled_int): (
            i64,
            String,
            String,
            String,
            i64,
        ) = self.conn.query_row(
            "SELECT revision, active_connection_id, protection_json, qd_settings_json, mcp_enabled FROM profile_state WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;

        let protection: ProtectionPolicy = serde_json::from_str(&protection_json)?;
        let qd_settings: QdSettings = if qd_settings_json.trim().is_empty() {
            QdSettings::default()
        } else {
            serde_json::from_str(&qd_settings_json)?
        };

        let mut sources = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT id, name, kind, url_sealed, etag, updated_at, enabled FROM sources ORDER BY sort_order ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })?;
            for row in rows {
                let (id, name, kind_json, url_sealed, etag, updated_at, enabled) = row?;
                let kind: SourceKind = serde_json::from_str(&kind_json)?;
                let url = match url_sealed {
                    Some(sealed) => {
                        let aad = format!("sources:{id}:url");
                        let raw = self.cipher.open(&aad, &sealed)?;
                        Some(
                            String::from_utf8(raw)
                                .map_err(|_| StorageError::Crypto(CryptoError::DecryptFailed))?,
                        )
                    }
                    None => None,
                };
                sources.push(Source {
                    id,
                    name,
                    kind,
                    url,
                    etag,
                    updated_at: updated_at.map(|v| v as u64),
                    enabled: enabled != 0,
                });
            }
        }

        let mut nodes = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT id, source_id, external_key, display_name, favorite, technical_json, secrets_sealed, override_json FROM nodes ORDER BY sort_order ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<String>>(7)?,
                ))
            })?;
            for row in rows {
                let (
                    id,
                    source_id,
                    external_key,
                    display_name,
                    favorite,
                    technical_json,
                    secrets_sealed,
                    override_json,
                ) = row?;
                let tech: StoredTechnicalProtocol = serde_json::from_str(&technical_json)?;
                let aad = format!("nodes:{id}:secrets");
                let secret_bytes = self.cipher.open(&aad, &secrets_sealed)?;
                let secret_payload: StoredSecretPayload = serde_json::from_slice(&secret_bytes)?;
                let override_cfg: Option<NodeOverride> = match override_json {
                    Some(j) => Some(serde_json::from_str(&j)?),
                    None => None,
                };
                nodes.push(Node {
                    id,
                    source_id,
                    external_key,
                    display_name,
                    favorite: favorite != 0,
                    protocol: ProtocolConfig {
                        protocol: tech.protocol,
                        transport: tech.transport,
                        server: secret_payload.server,
                        port: tech.port,
                        sni: tech.sni,
                        utls_fingerprint: tech.utls_fingerprint,
                        alpn: tech.alpn,
                        flow: tech.flow,
                        mux_enabled: tech.mux_enabled,
                        mtu: tech.mtu,
                        extra: tech.extra,
                        secrets: secret_payload.secrets,
                    },
                    override_cfg,
                    dialer_node_id: tech.dialer_node_id,
                });
            }
        }

        let mut groups = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT id, name, strategy, node_ids_json, source_ids_json, nested_group_ids_json FROM groups ORDER BY sort_order ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                ))
            })?;
            for row in rows {
                let (id, name, strategy_json, node_ids_j, source_ids_j, nested_j) = row?;
                groups.push(Group {
                    id,
                    name,
                    strategy: serde_json::from_str(&strategy_json)?,
                    node_ids: serde_json::from_str(&node_ids_j)?,
                    source_ids: serde_json::from_str(&source_ids_j)?,
                    nested_group_ids: serde_json::from_str(&nested_j)?,
                });
            }
        }

        let mut route_profiles = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT id, name, default_action_json, rules_json, dns_policy_json, dns_authority_json FROM route_profiles ORDER BY sort_order ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                ))
            })?;
            for row in rows {
                let (id, name, default_action_j, rules_j, dns_policy_j, dns_authority_j) = row?;
                route_profiles.push(RouteProfile {
                    id,
                    name,
                    default_action: serde_json::from_str(&default_action_j)?,
                    rules: serde_json::from_str(&rules_j)?,
                    dns_policy: serde_json::from_str(&dns_policy_j)?,
                    dns_authority: serde_json::from_str(&dns_authority_j)?,
                });
            }
        }

        let mut connection_profiles = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT id, name, engine, route_profile_id, active_target_json, vpn_settings_json, advanced_settings_json, engine_settings_json, manual_json FROM connection_profiles ORDER BY sort_order ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                ))
            })?;
            for row in rows {
                let (
                    id,
                    name,
                    engine_j,
                    route_profile_id,
                    active_target_j,
                    vpn_j,
                    adv_j,
                    settings_j,
                    manual_j,
                ) = row?;
                let active_target = match active_target_j {
                    Some(j) => Some(serde_json::from_str(&j)?),
                    None => None,
                };
                let vpn_settings = if vpn_j.trim().is_empty() {
                    VpnSettings::default()
                } else {
                    serde_json::from_str(&vpn_j)?
                };
                let advanced = if adv_j.trim().is_empty() {
                    AdvancedEngineSettings::default()
                } else {
                    serde_json::from_str(&adv_j)?
                };
                connection_profiles.push(ConnectionProfile {
                    id,
                    name,
                    engine: serde_json::from_str(&engine_j)?,
                    route_profile_id,
                    active_target,
                    vpn_settings,
                    advanced,
                    engine_settings: serde_json::from_str(&settings_j)?,
                    manual: serde_json::from_str(&manual_j)?,
                });
            }
        }

        Ok(ProfileDocument {
            revision: Revision(revision_val as u64),
            sources,
            nodes,
            groups,
            route_profiles,
            connection_profiles,
            active_connection_id,
            protection,
            qd_settings,
            mcp_enabled: mcp_enabled_int != 0,
        })
    }

    /// Атомарно сохраняет новую ревизию профиля с проверкой ожидаемой ревизии и ссылочной целостности.
    pub fn save_profile(
        &mut self,
        expected_revision: Revision,
        mut next_doc: ProfileDocument,
        actor: &str,
        summary: &str,
    ) -> Result<Revision, StorageError> {
        let current_rev = self.current_revision()?;
        if current_rev != expected_revision {
            return Err(StorageError::RevisionConflict {
                expected: expected_revision,
                actual: current_rev,
            });
        }

        validate_profile(&next_doc).map_err(StorageError::Validation)?;
        let next_rev = current_rev.next();
        next_doc.revision = next_rev;
        self.write_profile_unchecked(&next_doc, actor, summary)?;
        Ok(next_rev)
    }

    pub fn current_revision(&self) -> Result<Revision, StorageError> {
        let rev: i64 =
            self.conn
                .query_row("SELECT revision FROM profile_state WHERE id = 1", [], |r| {
                    r.get(0)
                })?;
        Ok(Revision(rev as u64))
    }

    pub fn recent_changes(&self, limit: usize) -> Result<Vec<ChangeRecord>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT revision, actor, summary, created_at FROM change_history ORDER BY revision DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok(ChangeRecord {
                revision: Revision(r.get::<_, i64>(0)? as u64),
                actor: r.get(1)?,
                summary: r.get(2)?,
                created_at: r.get::<_, i64>(3)? as u64,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Экспортирует полный профиль в зашифрованный `.umiray-backup` с паролем (Q-011).
    pub fn export_encrypted_backup(
        &self,
        passphrase: &str,
        kdf: BackupKdfParams,
    ) -> Result<Vec<u8>, StorageError> {
        let doc = self.load_profile()?;
        Ok(encrypt_backup_with_params(&doc, passphrase, kdf)?)
    }

    /// Восстанавливает профиль из `.umiray-backup` атомарно (при ошибке БД не меняется).
    pub fn restore_encrypted_backup(
        &mut self,
        backup_bytes: &[u8],
        passphrase: &str,
        actor: &str,
    ) -> Result<Revision, StorageError> {
        let mut restored = decrypt_backup(backup_bytes, passphrase)?;
        validate_profile(&restored).map_err(StorageError::Validation)?;
        let next_rev = self.current_revision()?.next();
        restored.revision = next_rev;
        self.write_profile_unchecked(&restored, actor, "restore_encrypted_backup")?;
        Ok(next_rev)
    }

    /// Экспортирует обезличенную структуру профиля (без секретов и URL подписок, Q-011).
    pub fn export_redacted(&self) -> Result<RedactedProfileExport, StorageError> {
        let doc = self.load_profile()?;
        Ok(export_redacted_structure(&doc))
    }

    fn write_profile_unchecked(
        &self,
        doc: &ProfileDocument,
        actor: &str,
        summary: &str,
    ) -> Result<(), StorageError> {
        let now = unix_timestamp_secs();
        let tx = self.conn.unchecked_transaction()?;

        tx.execute("DELETE FROM connection_profiles", [])?;
        tx.execute("DELETE FROM route_profiles", [])?;
        tx.execute("DELETE FROM groups", [])?;
        tx.execute("DELETE FROM nodes", [])?;
        tx.execute("DELETE FROM sources", [])?;

        for (idx, src) in doc.sources.iter().enumerate() {
            let url_sealed = match &src.url {
                Some(u) => {
                    let aad = format!("sources:{}:url", src.id);
                    Some(self.cipher.seal(&aad, u.as_bytes())?)
                }
                None => None,
            };
            tx.execute(
                "INSERT INTO sources (id, name, kind, url_sealed, etag, updated_at, enabled, sort_order) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    src.id,
                    src.name,
                    serde_json::to_string(&src.kind)?,
                    url_sealed,
                    src.etag,
                    src.updated_at.map(|v| v as i64),
                    i64::from(src.enabled),
                    idx as i64
                ],
            )?;
        }

        for (idx, node) in doc.nodes.iter().enumerate() {
            let tech = StoredTechnicalProtocol {
                protocol: node.protocol.protocol.clone(),
                transport: node.protocol.transport.clone(),
                port: node.protocol.port,
                sni: node.protocol.sni.clone(),
                utls_fingerprint: node.protocol.utls_fingerprint.clone(),
                alpn: node.protocol.alpn.clone(),
                flow: node.protocol.flow.clone(),
                mux_enabled: node.protocol.mux_enabled,
                mtu: node.protocol.mtu,
                extra: node.protocol.extra.clone(),
                dialer_node_id: node.dialer_node_id.clone(),
            };
            let secret_payload = StoredSecretPayload {
                server: node.protocol.server.clone(),
                secrets: node.protocol.secrets.clone(),
            };
            let secret_json = serde_json::to_vec(&secret_payload)?;
            let aad = format!("nodes:{}:secrets", node.id);
            let secrets_sealed = self.cipher.seal(&aad, &secret_json)?;
            let override_json = match &node.override_cfg {
                Some(ov) if !ov.is_empty() => Some(serde_json::to_string(ov)?),
                _ => None,
            };

            tx.execute(
                "INSERT INTO nodes (id, source_id, external_key, display_name, favorite, technical_json, secrets_sealed, override_json, sort_order) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    node.id,
                    node.source_id,
                    node.external_key,
                    node.display_name,
                    i64::from(node.favorite),
                    serde_json::to_string(&tech)?,
                    secrets_sealed,
                    override_json,
                    idx as i64
                ],
            )?;
        }

        for (idx, group) in doc.groups.iter().enumerate() {
            tx.execute(
                "INSERT INTO groups (id, name, strategy, node_ids_json, source_ids_json, nested_group_ids_json, sort_order) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    group.id,
                    group.name,
                    serde_json::to_string(&group.strategy)?,
                    serde_json::to_string(&group.node_ids)?,
                    serde_json::to_string(&group.source_ids)?,
                    serde_json::to_string(&group.nested_group_ids)?,
                    idx as i64
                ],
            )?;
        }

        for (idx, rp) in doc.route_profiles.iter().enumerate() {
            tx.execute(
                "INSERT INTO route_profiles (id, name, default_action_json, rules_json, dns_policy_json, dns_authority_json, sort_order) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    rp.id,
                    rp.name,
                    serde_json::to_string(&rp.default_action)?,
                    serde_json::to_string(&rp.rules)?,
                    serde_json::to_string(&rp.dns_policy)?,
                    serde_json::to_string(&rp.dns_authority)?,
                    idx as i64
                ],
            )?;
        }

        for (idx, conn) in doc.connection_profiles.iter().enumerate() {
            let active_target_json = match &conn.active_target {
                Some(t) => Some(serde_json::to_string(t)?),
                None => None,
            };
            tx.execute(
                "INSERT INTO connection_profiles (id, name, engine, route_profile_id, active_target_json, vpn_settings_json, advanced_settings_json, engine_settings_json, sort_order, manual_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    conn.id,
                    conn.name,
                    serde_json::to_string(&conn.engine)?,
                    conn.route_profile_id,
                    active_target_json,
                    serde_json::to_string(&conn.vpn_settings)?,
                    serde_json::to_string(&conn.advanced)?,
                    serde_json::to_string(&conn.engine_settings)?,
                    idx as i64,
                    serde_json::to_string(&conn.manual)?
                ],
            )?;
        }

        tx.execute(
            "INSERT OR REPLACE INTO profile_state (id, revision, active_connection_id, protection_json, qd_settings_json, mcp_enabled, updated_at) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                doc.revision.0 as i64,
                doc.active_connection_id,
                serde_json::to_string(&doc.protection)?,
                serde_json::to_string(&doc.qd_settings)?,
                i64::from(doc.mcp_enabled),
                now as i64
            ],
        )?;

        tx.execute(
            "INSERT OR REPLACE INTO change_history (revision, actor, summary, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![doc.revision.0 as i64, actor, summary, now as i64],
        )?;

        tx.commit()?;
        Ok(())
    }
}

/// Проверяет, что отдельная база автономного QD (`client.db`) не совпадает с файлом БД Umiray (D-015).
pub fn is_qd_database_isolated(umiray_db: &Path, qd_db: &Path) -> bool {
    umiray_db != qd_db
}

fn verify_sqlite_file_header(path: &Path) -> Result<(), StorageError> {
    let mut file = fs::File::open(path)?;
    let mut header = [0u8; 16];
    if file.read_exact(&mut header).is_err() || &header != SQLITE_HEADER_MAGIC {
        return Err(StorageError::CorruptedDatabase(
            "некорректный заголовок SQLite format 3".to_string(),
        ));
    }
    Ok(())
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{FileKeyProvider, KeyProvider, SecretKey};
    use crate::parser::parse_untrusted_payload;

    #[test]
    fn v2_database_migrates_manual_column_transactionally() {
        let store = ProfileStore::open_in_memory(StorageCipher::Plaintext).unwrap();
        store
            .conn
            .execute(
                "ALTER TABLE connection_profiles DROP COLUMN manual_json",
                [],
            )
            .unwrap();
        store
            .conn
            .execute(
                "UPDATE schema_meta SET value = '2' WHERE key = 'schema_version'",
                [],
            )
            .unwrap();
        store.init_or_verify_schema(true).unwrap();
        assert!(store
            .load_profile()
            .unwrap()
            .active_connection()
            .unwrap()
            .manual
            .is_empty());
        let version: String = store
            .conn
            .query_row(
                "SELECT value FROM schema_meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(version, "3");
    }

    #[test]
    fn desktop_sqlite_hides_secrets_and_subscription_urls_on_disk() {
        let dir = std::env::temp_dir().join(format!("umiray-store-{}", uuid::Uuid::new_v4()));
        let db_path = dir.join("profile.db");
        let key_path = dir.join("local.key");

        let key = FileKeyProvider::new(&key_path)
            .load_or_create_key()
            .expect("create tty key");
        let mut store =
            ProfileStore::open_file(&db_path, StorageCipher::Encrypted(key.clone())).expect("open");

        let mut doc = store.load_profile().expect("load default");
        let parsed = parse_untrusted_payload(
            "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@hidden-edge.invalid:443?sni=cdn.invalid&pbk=SECRET_PBK_999#Edge1",
        )
        .expect("parse");

        doc.sources.push(Source {
            id: "src-1".to_string(),
            name: "MainSub".to_string(),
            kind: SourceKind::SubscriptionUrl,
            url: Some("https://provider.invalid/sub?token=SUB_SECRET_TOKEN_777".to_string()),
            etag: None,
            updated_at: Some(12345),
            enabled: true,
        });
        doc.nodes.push(Node {
            id: "node-1".to_string(),
            source_id: "src-1".to_string(),
            external_key: Some(parsed.nodes[0].fingerprint.clone()),
            display_name: parsed.nodes[0].display_name.clone(),
            favorite: true,
            protocol: parsed.nodes[0].protocol.clone(),
            override_cfg: None,
            dialer_node_id: None,
        });

        let rev2 = store
            .save_profile(doc.revision, doc.clone(), "cli", "import_sub")
            .expect("save rev 2");
        assert_eq!(rev2, Revision(2));
        drop(store);

        // Проверяем сырые байты на диске (profile.db + WAL) — ни один секрет не должен лежать открыто
        for entry in fs::read_dir(&dir).expect("read dir") {
            let entry = entry.expect("entry");
            let name = entry.file_name().to_string_lossy().to_string();
            assert!(
                !name.ends_with(".yaml") && !name.ends_with(".yml") && !name.ends_with(".json")
            );
            let raw = fs::read(entry.path()).expect("read bytes");
            let lossy = String::from_utf8_lossy(&raw);
            assert!(!lossy.contains("SUB_SECRET_TOKEN_777"));
            assert!(!lossy.contains("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"));
            assert!(!lossy.contains("SECRET_PBK_999"));
            assert!(!lossy.contains("hidden-edge.invalid"));
        }

        // Повторное открытие тем же локальным ключом (как из Linux TTY без пароля)
        let reopened =
            ProfileStore::open_file(&db_path, StorageCipher::Encrypted(key)).expect("reopen");
        let loaded = reopened.load_profile().expect("reload");
        assert_eq!(loaded.revision, Revision(2));
        assert_eq!(
            loaded.sources[0].url.as_deref(),
            Some("https://provider.invalid/sub?token=SUB_SECRET_TOKEN_777")
        );
        assert_eq!(
            loaded.nodes[0]
                .protocol
                .secrets
                .get("uuid")
                .map(String::as_str),
            Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        );

        // Неверный ключ при открытии — ошибка без перезаписи файла
        let wrong_key = SecretKey::generate();
        assert!(ProfileStore::open_file(&db_path, StorageCipher::Encrypted(wrong_key)).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_to_overwrite_corrupted_database_file() {
        let dir = std::env::temp_dir().join(format!("umiray-corrupt-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("profile.db");
        let garbage = b"NOT A SQLITE DATABASE - MUST NOT BE OVERWRITTEN";
        fs::write(&db_path, garbage).expect("write garbage");

        let err = ProfileStore::open_file(&db_path, StorageCipher::Plaintext)
            .err()
            .expect("must fail on corrupt file");
        assert!(matches!(err, StorageError::CorruptedDatabase(_)));

        // Файл на диске остался нетронутым
        let after = fs::read(&db_path).expect("read after");
        assert_eq!(after.as_slice(), garbage);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn encrypted_backup_restore_and_android_plaintext_mode_work() {
        let mut desktop_store =
            ProfileStore::open_in_memory(StorageCipher::Encrypted(SecretKey::generate()))
                .expect("desktop store");
        let mut doc = desktop_store.load_profile().expect("load");
        doc.sources.push(Source {
            id: "s1".to_string(),
            name: "Sub".to_string(),
            kind: SourceKind::SubscriptionUrl,
            url: Some("https://sub.invalid/secret-token".to_string()),
            etag: None,
            updated_at: None,
            enabled: true,
        });
        doc.active_connection_mut().unwrap().manual.insert(
            crate::domain::EngineKind::Mihomo,
            BTreeMap::from([("/unified-delay".into(), serde_json::json!(true))]),
        );
        desktop_store
            .save_profile(doc.revision, doc, "gui", "add_source")
            .expect("save");

        let backup = desktop_store
            .export_encrypted_backup("transfer-pass-123", BackupKdfParams::fast_for_tests())
            .expect("export backup");

        // Импорт резервной копии на Android (простая SQLite, D-013)
        let mut android_store =
            ProfileStore::open_in_memory(StorageCipher::Plaintext).expect("android store");
        let rev = android_store
            .restore_encrypted_backup(&backup, "transfer-pass-123", "android")
            .expect("restore on android");
        assert_eq!(
            android_store
                .load_profile()
                .unwrap()
                .active_connection()
                .unwrap()
                .manual[&crate::domain::EngineKind::Mihomo]["/unified-delay"],
            serde_json::json!(true)
        );
        assert_eq!(rev, Revision(2));

        let restored = android_store.load_profile().expect("load restored");
        assert_eq!(
            restored.sources[0].url.as_deref(),
            Some("https://sub.invalid/secret-token")
        );

        assert!(is_qd_database_isolated(
            Path::new("/var/lib/umiray/profile.db"),
            Path::new("/var/lib/umiray/qd/client.db")
        ));
    }
}
