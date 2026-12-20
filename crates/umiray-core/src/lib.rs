//! Предметное ядро Umiray 2.0 (без зависимости от Tauri, собирается на ПК и Android).
//!
//! Содержит доменную модель, политику защиты, абстракцию `DnsAuthority` (с заготовкой
//! под будущий Smart DNS), пополевое маскирование секретов для MCP и контракты
//! компиляторов конфигураций ядер.

pub mod compiler;
pub mod domain;
pub mod redaction;
pub mod verify;

pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");
