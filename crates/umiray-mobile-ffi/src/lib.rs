//! Независимый от WebView/Tauri FFI-мост для Android `VpnService` (D-013, D-016).
//!
//! Вызывается напрямую из Kotlin `VpnService` (при закрытом окне, из Quick Settings Tile
//! и Always-on VPN) и опирается на общий крейт `umiray-core` + единственное мобильное ядро
//! `sing-box` (`libbox`).

use std::ffi::{c_char, CString};
use umiray_core::domain::{DnsAuthority, DnsPolicy, EngineKind};

/// Базовое состояние мобильной сессии, отдаваемое в Kotlin-слой.
pub fn mobile_runtime_summary_json() -> String {
    let policy = DnsPolicy::default();
    let target = DnsAuthority::EngineManaged.resolve_target(&policy);
    serde_json::json!({
        "core_version": umiray_core::CORE_VERSION,
        "engine": EngineKind::SingBox,
        "qd_enabled": EngineKind::Qd.supported_on_android(),
        "dns_target": target,
    })
    .to_string()
}

/// Возвращает JSON-сводку мобильного ядра как C-строку (освобождать через `umiray_mobile_free_str`).
#[no_mangle]
pub extern "C" fn umiray_mobile_runtime_summary() -> *mut c_char {
    CString::new(mobile_runtime_summary_json())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Освобождает строку, выделенную `umiray_mobile_runtime_summary`.
///
/// # Safety
/// Указатель должен быть ранее возвращён `umiray_mobile_runtime_summary` и освобождаться один раз.
#[no_mangle]
pub unsafe extern "C" fn umiray_mobile_free_str(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn mobile_ffi_exposes_singbox_only_summary_and_frees_safely() {
        let ptr = umiray_mobile_runtime_summary();
        assert!(!ptr.is_null());
        let text = unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .expect("valid utf-8")
            .to_string();
        unsafe { umiray_mobile_free_str(ptr) };

        let parsed: serde_json::Value = serde_json::from_str(&text).expect("valid json");
        assert_eq!(parsed["engine"], "sing-box");
        assert_eq!(parsed["qd_enabled"], false);
    }
}
