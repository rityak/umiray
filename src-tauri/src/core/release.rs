//! Доставка QD (D-161, D-206). При обновлении сверяем версию API, контрольные суммы
//! обоих архивов и отпечаток исполняемого файла в Linux-помощнике.

use sha2::{Digest, Sha256};

use crate::error::{AppError, Result};
use crate::system::service_net::ServiceNetwork;

const QD_TAG: &str = "v0.4.5-alpha";
const QD_SUMS: &str = include_str!("qd-checksums.txt");

pub struct Release;

impl Release {
    /// Версия и хеш поставляются с клиентом. Данные сервера не меняют доверенную сумму.
    pub async fn fetch(
        repo: &str,
        asset: &str,
        limit: usize,
        what: &str,
    ) -> Result<(String, Vec<u8>)> {
        let want = checksum(QD_SUMS, asset)
            .ok_or_else(|| AppError::invalid(format!("Нет контрольной суммы для {asset}")))?;
        let url = format!("{repo}/releases/download/{QD_TAG}/{asset}");
        let body = ServiceNetwork::fetch(&url, limit).await?;
        if sha256(&body) != want {
            return Err(AppError::invalid(format!(
                "Контрольная сумма {what} не совпала — файл не записан"
            )));
        }
        Ok((QD_TAG.to_owned(), body))
    }
}

pub fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Строка `checksums.txt` для файла → его SHA-256 строчными. Формат `sha256sum`:
/// хеш, пробелы, имя; звёздочка перед именем — двоичный режим.
pub fn checksum(sums: &str, file: &str) -> Option<String> {
    sums.lines().find_map(|line| {
        let (hash, name) = line.split_once(char::is_whitespace)?;
        (name.trim().trim_start_matches('*') == file).then(|| hash.to_ascii_lowercase())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_qd_release_has_both_pinned_assets() {
        assert_eq!(QD_TAG, "v0.4.5-alpha");
        for asset in ["qd-core-windows-amd64.exe", "qd-client-linux-amd64.tar.gz"] {
            let hash = checksum(QD_SUMS, asset).unwrap();
            assert_eq!(hash.len(), 64);
            assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        assert_eq!(checksum(QD_SUMS, "unknown"), None);
    }

    #[test]
    fn the_checksum_line_is_found_by_file_name() {
        let sums = "ABC123  qd-core-windows-amd64.exe\n\
                    def456 *qd-windows-amd64.exe\n";
        assert_eq!(
            checksum(sums, "qd-core-windows-amd64.exe").as_deref(),
            Some("abc123")
        );
        assert_eq!(
            checksum(sums, "qd-windows-amd64.exe").as_deref(),
            Some("def456")
        );
        assert_eq!(checksum(sums, "qd-core-linux-amd64"), None);
    }

    #[test]
    fn the_digest_is_lowercase_hex() {
        assert_eq!(
            sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
