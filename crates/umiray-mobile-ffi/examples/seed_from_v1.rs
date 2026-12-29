//! Конвертирует read-only базу Umiray 1.x в локальную SQLite Android (`StorageCipher::Plaintext`)
//! без вывода секретов, URL или адресов серверов.
//!
//! Использование:
//!   cargo run -p umiray-mobile-ffi --example seed_from_v1 -- <v1_umiray.db> <out_android_umiray.db>

use std::env;
use std::fs;
use std::path::PathBuf;
use umiray_core::crypto::StorageCipher;
use umiray_core::domain::{EngineKind, ProfileDocument, RuleAction};
use umiray_core::migration::{import_legacy_v1_into_profile, LegacyImportOptions};
use umiray_core::settings::InterceptMode;
use umiray_core::storage::ProfileStore;
use umiray_mobile_ffi::xray_config::incompatibility_reason;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        eprintln!("Usage: seed_from_v1 <legacy_v1_umiray.db> <out_android_umiray.db>");
        std::process::exit(2);
    }
    let src_db = PathBuf::from(&args[1]);
    let out_db = PathBuf::from(&args[2]);

    if out_db.exists() {
        let _ = fs::remove_file(&out_db);
    }
    let _ = fs::remove_file(format!("{}-wal", out_db.display()));
    let _ = fs::remove_file(format!("{}-shm", out_db.display()));

    let mut store = ProfileStore::open_file(&out_db, StorageCipher::Plaintext)?;
    let mut doc: ProfileDocument = store.load_profile()?;
    let rev = doc.revision;

    // На Android импортируем источники и узлы; пресеты оставляем встроенные Android.
    let report = import_legacy_v1_into_profile(
        &src_db,
        &mut doc,
        LegacyImportOptions {
            import_sources: true,
            import_presets: false,
            import_state: false,
            source_ids: None,
            preset_ids: None,
            set_active_preset: false,
        },
    )?;

    // Нормализуем под D-022 (Xray + TUN, отключены ПК Kill Switch и MCP)
    doc.mcp_enabled = false;
    doc.protection.kill_switch_enabled = false;
    let compatible_nodes: Vec<_> = doc.nodes.iter()
        .filter(|node| incompatibility_reason(node).is_none())
        .map(|node| node.id.clone())
        .collect();
    let first_compat_node = compatible_nodes.first().cloned();

    let active_id = doc.active_connection_id.clone();
    if let Some(conn) = doc
        .connection_profiles
        .iter_mut()
        .find(|c| c.id == active_id)
    {
        conn.engine = EngineKind::Xray;
        conn.vpn_settings.intercept_mode = InterceptMode::Tun;
        if conn.vpn_settings.mixed_port == 0 {
            conn.vpn_settings.mixed_port = 2080;
        }
        conn.active_target = first_compat_node.map(|node_id| RuleAction::Node { node_id });
    }

    store.save_profile(rev, doc.clone(), "android-seed", "import_from_host_v1")?;
    drop(store);

    println!(
        "Seed complete: sources={} nodes_total={} xray_compatible={} xray_incompatible={} warnings={}",
        doc.sources.len(),
        doc.nodes.len(),
        compatible_nodes.len(),
        doc.nodes.len() - compatible_nodes.len(),
        report.warnings.len(),
    );
    for w in &report.warnings {
        println!("  warning: {w}");
    }
    Ok(())
}
