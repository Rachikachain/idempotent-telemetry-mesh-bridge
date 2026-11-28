//! HMAC-SHA256 authentication (RFC 2104) and constant-time comparison.

use sha2::{Digest, Sha256};

const BLOCK_SIZE: usize = 64;

/// Computes HMAC-SHA256 over `message` with `key`.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut normalized = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        normalized[..digest.len()].copy_from_slice(&digest);
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= normalized[i];
        opad[i] ^= normalized[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

/// Compares two byte slices in constant time with respect to their contents.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Verifies a lowercase-hex HMAC tag over `message`.
pub fn verify_hex(key: &[u8], message: &[u8], expected_hex: &str) -> bool {
    let expected = match decode_hex(expected_hex) {
        Some(bytes) => bytes,
        None => return false,
    };
    let actual = hmac_sha256(key, message);
    constant_time_eq(&actual, &expected)
}

/// Decodes a hexadecimal string into raw bytes.
pub fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        return None;
    }
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(value.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

/// Encodes bytes as lowercase hex.
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_matches_rfc4231_test_cases() {
        let key = [0x0bu8; 20];
        let expected1 = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
        assert_eq!(encode_hex(&hmac_sha256(&key, b"Hi There")), expected1);

        let expected2 = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
        assert_eq!(
            encode_hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            expected2
        );
    }

    #[test]
    fn verify_hex_rejects_wrong_tag() {
        let tag = encode_hex(&hmac_sha256(b"k", b"m"));
        assert!(verify_hex(b"k", b"m", &tag));
        assert!(!verify_hex(b"k", b"m2", &tag));
        assert!(!verify_hex(b"k", b"m", "zz"));
    }
}
