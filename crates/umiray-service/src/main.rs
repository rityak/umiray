fn main() {
    let state = umiray_service::ServiceState::default();
    println!(
        "umiray-service {} (ipc v{}, revision={})",
        env!("CARGO_PKG_VERSION"),
        umiray_service::SERVICE_IPC_VERSION,
        state.snapshot().revision.0
    );
}
