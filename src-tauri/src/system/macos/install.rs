//! На macOS клиент запускается из своего `.app`: самозамены в каталоге данных нет.

pub struct Installation;

impl Installation {
    pub fn handoff(_identifier: &str) -> bool {
        false
    }

    pub fn updater_target() -> Option<&'static str> {
        None
    }

    pub fn install_update(_bytes: &[u8]) -> crate::error::Result<()> {
        Ok(())
    }
}
