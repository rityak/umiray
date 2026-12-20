fn main() {
    println!(
        "umiray-helper {} (protocol v{}, backend={:?})",
        env!("CARGO_PKG_VERSION"),
        umiray_helper::HELPER_PROTOCOL_VERSION,
        umiray_helper::PlatformBackend::current()
    );
}
