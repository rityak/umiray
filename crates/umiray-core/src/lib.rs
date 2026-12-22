//! Предметное ядро Umiray 2.0 (без зависимости от Tauri, собирается на ПК и Android).
//!
//! Содержит доменную модель, локальное SQLite-хранилище с AEAD-упаковкой секретов,
//! парсер подписок и сверку узлов, экспорт `.umiray-backup`, абстракцию `DnsAuthority`
//! (с заготовкой под будущий Smart DNS), пополевое маскирование секретов для MCP и
//! контракты компиляторов конфигураций ядер.

pub mod compiler;
pub mod crypto;
pub mod deps;
pub mod diagnostics;
pub mod domain;
pub mod migration;
pub mod parser;
pub mod paths;
pub mod presets;
pub mod redaction;
pub mod settings;
pub mod smart;
pub mod storage;
pub mod subscription;
pub mod updater;
pub mod verify;
pub mod view;

pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod manual;
