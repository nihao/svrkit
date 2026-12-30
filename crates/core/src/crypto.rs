//! Pure-Rust, 100% safe cryptographic and encoding primitives backed by audited crates:
//! FIPS 180-4 SHA-256 (`sha2`), RFC 2104 HMAC-SHA256 (`hmac`), constant-time equality (`subtle`),
//! lowercase hex, and strict RFC 4648 Base64 (`base64`, unpadded URL-safe and standard padded).

use std::fmt;
use std::io;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac as _};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

type HmacSha256 = Hmac<Sha256>;

/// Streaming FIPS 180-4 SHA-256 incremental hasher implementing [`std::io::Write`] without
/// exposing third-party digest crate types in the public API.
#[derive(Clone)]
pub struct Sha256Hasher {
    inner: Sha256,
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Sha256Hasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sha256Hasher").finish_non_exhaustive()
    }
}

impl Sha256Hasher {
    /// Creates a new SHA-256 incremental hasher.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Sha256::new(),
        }
    }

    /// Feeds `bytes` into the running SHA-256 state.
    pub fn update(&mut self, bytes: &[u8]) {
        self.inner.update(bytes);
    }

    /// Consumes the hasher and returns the raw 32-byte SHA-256 digest.
    #[must_use]
    pub fn finalize(self) -> [u8; 32] {
        self.inner.finalize().into()
    }

    /// Consumes the hasher and returns the 64-character lowercase hexadecimal SHA-256 digest.
    #[must_use]
    pub fn finalize_hex(self) -> String {
        hex_lower(&self.finalize())
    }
}

impl io::Write for Sha256Hasher {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Constant-time byte-slice equality check to avoid timing side-channels on MAC comparison.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Encodes `bytes` as lowercase hexadecimal ASCII.
#[must_use]
pub fn hex_lower(bytes: &[u8]) -> String {
    #[inline]
    const fn nibble(n: u8) -> char {
        let v = n & 0x0f;
        (if v < 10 { b'0' + v } else { b'a' + (v - 10) }) as char
    }
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(nibble(b >> 4));
        out.push(nibble(b));
    }
    out
}

/// Computes the FIPS 180-4 SHA-256 digest of `data` formatted as a 64-character lowercase hex string.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&sha256(data))
}

/// Pure-Rust, 100% safe FIPS 180-4 SHA-256 implementation.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Computes the FIPS 180-4 SHA-256 digest incrementally over `parts` without intermediate heap
/// concatenation.
#[must_use]
pub fn sha256_slices(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize()
}

/// Pure-Rust, 100% safe RFC 2104 HMAC-SHA256 implementation.
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    hmac_sha256_slices(key, &[message])
}

/// Computes RFC 2104 HMAC-SHA256 incrementally over `parts` without intermediate heap
/// concatenation.
#[must_use]
pub fn hmac_sha256_slices(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        unreachable!("HMAC-SHA256 accepts keys of any length");
    };
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// Encodes `input` using RFC 4648 §5 URL-safe Base64 without `=` padding.
#[must_use]
pub fn base64url_encode(input: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(input)
}

/// Strictly decodes RFC 4648 §5 URL-safe unpadded Base64.
///
/// Rejects padding (`=`), invalid alphabet characters, invalid lengths (`len % 4 == 1`),
/// and non-canonical non-zero trailing bits.
#[must_use]
pub fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(input).ok()
}

/// Strictly decodes RFC 4648 §5 URL-safe unpadded Base64 directly into caller-provided `out`,
/// returning the decoded byte count without heap allocation.
#[must_use]
pub fn base64url_decode_slice(input: &str, out: &mut [u8]) -> Option<usize> {
    URL_SAFE_NO_PAD.decode_slice(input, out).ok()
}

/// Encodes `input` using RFC 4648 §4 standard Base64 with `=` padding.
#[must_use]
pub fn base64_std_encode(input: &[u8]) -> String {
    STANDARD.encode(input)
}

/// Strictly decodes RFC 4648 §4 standard Base64 with `=` padding.
///
/// Rejects non-multiple-of-4 lengths, invalid alphabet characters, misplaced padding,
/// and non-canonical non-zero trailing bits.
#[must_use]
pub fn base64_std_decode(input: &str) -> Option<Vec<u8>> {
    STANDARD.decode(input).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_test_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn sha256_hasher_streams_incrementally_and_implements_io_write() {
        use std::io::Write as _;

        let mut hasher = Sha256Hasher::default();
        hasher.update(b"ab");
        let cloned = hasher.clone();
        hasher.update(b"c");
        assert_eq!(hasher.finalize(), sha256(b"abc"));

        let mut writer = cloned;
        writer.write_all(b"c").expect("write");
        writer.flush().expect("flush");
        assert_eq!(
            writer.finalize_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(format!("{:?}", Sha256Hasher::new()).contains("Sha256Hasher"));
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231_test_cases() {
        let key1 = [0x0b_u8; 20];
        assert_eq!(
            hex_lower(&hmac_sha256(&key1, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        assert_eq!(
            hex_lower(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let key6 = [0xaa_u8; 131];
        assert_eq!(
            hex_lower(&hmac_sha256(
                &key6,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );

        // Empty key and empty message remain valid and deterministic.
        assert_eq!(
            hex_lower(&hmac_sha256(b"", b"")),
            "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad"
        );
    }

    #[test]
    fn constant_time_eq_checks_length_and_contents() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"secret1"));
        assert!(!constant_time_eq(b"", b"\0"));
    }

    #[test]
    fn base64url_matches_rfc_4648_vectors_and_rejects_invalid() {
        let vectors: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
            (&[0xfb, 0xff, 0xfe], "-__-"),
        ];
        for &(raw, expected) in vectors {
            let encoded = base64url_encode(raw);
            assert_eq!(encoded, expected);
            assert_eq!(base64url_decode(&encoded).as_deref(), Some(raw));
        }
        assert_eq!(base64url_decode("Zg=="), None);
        assert_eq!(base64url_decode("+/+/"), None);
        assert_eq!(base64url_decode("A"), None);
        assert_eq!(base64url_decode("Zh"), None);
        assert_eq!(base64url_decode("Zm9"), None);
        assert_eq!(base64url_decode("Zm9v\n"), None);
        assert_eq!(base64url_decode(" Zm9v"), None);
    }

    #[test]
    fn base64_std_matches_rfc_4648_vectors_and_rejects_invalid() {
        let vectors: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
            (b"user:pass", "dXNlcjpwYXNz"),
            (&[0xfb, 0xff, 0xfe], "+//+"),
        ];
        for &(raw, expected) in vectors {
            let encoded = base64_std_encode(raw);
            assert_eq!(encoded, expected);
            assert_eq!(base64_std_decode(&encoded).as_deref(), Some(raw));
        }
        assert_eq!(base64_std_decode("Zg"), None);
        assert_eq!(base64_std_decode("Zm8"), None);
        assert_eq!(base64_std_decode("-__-"), None);
        assert_eq!(base64_std_decode("Zg==AAAA"), None);
        assert_eq!(base64_std_decode("Zh=="), None);
        assert_eq!(base64_std_decode("Zm9="), None);
        assert_eq!(base64_std_decode("A=AA"), None);
        assert_eq!(base64_std_decode("Zm9v\r\n"), None);
    }
}
