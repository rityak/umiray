//! Тонкая оболочка Tauri 2 (`umiray-gui`, D-003, D-013, D-016, T-009, T-018).
//!
//! Разделена на десктопную ветку (`desktop.rs`, взаимодействует с `umiray-service`)
//! и мобильную ветку (`android.rs`, взаимодействует с Kotlin `UmirayVpnService` + `umiray-mobile-ffi`).

#[cfg(not(target_os = "android"))]
mod desktop;
#[cfg(not(target_os = "android"))]
mod gpu;

#[cfg(target_os = "android")]
mod android;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(not(target_os = "android"))]
    desktop::run();

    #[cfg(target_os = "android")]
    android::run();
}
