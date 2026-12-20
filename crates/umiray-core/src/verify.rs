//! Проверка SHA-256 хэшей компонентов (D-015) и порог проверки тихого TCP stall (D-016).

use sha2::{Digest, Sha256};

/// Минимальный объём полезной передачи (32 КиБ) для проверки туннеля против тихого stall (15–20 КБ).
pub const MIN_STALL_CHECK_BYTES: usize = 32 * 1024;

/// Вычисляет SHA-256 в нижнем регистре hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Сверяет SHA-256 хэш скачанного/запускаемого компонента без учёта регистра.
pub fn verify_sha256_hex(bytes: &[u8], expected_hex: &str) -> bool {
    let expected = expected_hex.trim();
    expected.len() == 64 && sha256_hex(bytes).eq_ignore_ascii_case(expected)
}

/// Подтверждает, что проверка канала передала достаточный объём данных (защита от ложного HTTP 204).
pub fn passes_stall_threshold(transferred_bytes: usize) -> bool {
    transferred_bytes >= MIN_STALL_CHECK_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_verification_accepts_valid_and_rejects_mismatch() {
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert!(verify_sha256_hex(b"abc", expected));
        assert!(verify_sha256_hex(b"abc", &expected.to_uppercase()));
        assert!(!verify_sha256_hex(b"abd", expected));
        assert!(!verify_sha256_hex(b"abc", "short"));
    }

    #[test]
    fn stall_threshold_requires_at_least_32_kib() {
        assert!(!passes_stall_threshold(0));
        assert!(!passes_stall_threshold(16 * 1024));
        assert!(passes_stall_threshold(MIN_STALL_CHECK_BYTES));
    }
}
