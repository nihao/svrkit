//! Pure, zero-I/O, deterministic AES-256-GCM authenticated envelope encryption with
//! domain-separated SHA-256 key derivation and AAD binding.
//!
//! Callers must supply an explicit unique 96-bit nonce per encryption under a given key; this
//! module intentionally avoids implicit OS RNG access so `svrkit-core` remains 100% deterministic
//! and `SK-AR-02` pure.

use core::fmt;

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::crypto::{base64_std_decode, base64_std_encode, sha256_slices};
use crate::error::{ApplicationError, ErrorKind};
use crate::secret::Secret;

/// AES-256-GCM key length in bytes (256 bits).
pub const AEAD_KEY_LEN: usize = 32;

/// AES-256-GCM nonce length in bytes (96 bits).
pub const AEAD_NONCE_LEN: usize = NONCE_LEN;

/// AES-256-GCM authentication tag length in bytes (128 bits).
pub const AEAD_TAG_LEN: usize = 16;

/// Errors returned by AES-256-GCM envelope sealing and opening operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AeadError {
    /// Plaintext was empty where a non-empty secret was required.
    #[error("AEAD plaintext must not be empty")]
    EmptyPlaintext,
    /// Provided nonce bytes did not match [`AEAD_NONCE_LEN`] (12 bytes).
    #[error("AEAD nonce must be exactly {AEAD_NONCE_LEN} bytes")]
    InvalidNonceLength,
    /// Base64 encoding of ciphertext or nonce was malformed.
    #[error("invalid standard Base64 encoding in AEAD envelope")]
    InvalidBase64,
    /// AEAD seal operation failed.
    #[error("AEAD seal failed")]
    SealFailed,
    /// AEAD authentication or decryption failed (wrong key, tampered ciphertext, or AAD mismatch).
    #[error("AEAD open failed: authentication tag or AAD verification failed")]
    OpenFailed,
    /// Decrypted secret payload was not valid UTF-8.
    #[error("decrypted AEAD payload is not valid UTF-8")]
    InvalidUtf8,
}

impl From<AeadError> for ApplicationError {
    fn from(err: AeadError) -> Self {
        match err {
            AeadError::EmptyPlaintext => Self::new(
                ErrorKind::BadRequest,
                "AEAD_EMPTY_PLAINTEXT",
                err.to_string(),
            ),
            AeadError::InvalidNonceLength
            | AeadError::InvalidBase64
            | AeadError::SealFailed
            | AeadError::OpenFailed
            | AeadError::InvalidUtf8 => Self::new(
                ErrorKind::Internal,
                "AEAD_CRYPTO_ERROR",
                "Cryptographic envelope error",
            )
            .with_source(err),
        }
    }
}

/// Redacted, zeroizing 256-bit key for AES-256-GCM envelope encryption.
#[derive(Clone)]
pub struct AeadKey(Secret<[u8; AEAD_KEY_LEN]>);

impl AeadKey {
    /// Wraps a raw 32-byte key in a zeroizing secret container.
    #[must_use]
    pub fn from_bytes(bytes: [u8; AEAD_KEY_LEN]) -> Self {
        Self(Secret::new(bytes))
    }

    /// Derives a domain-separated 256-bit key as `SHA-256(domain_separator || master_secret)`
    /// without copying `master_secret` onto the heap.
    #[must_use]
    pub fn derive_domain(domain_separator: &[u8], master_secret: &[u8]) -> Self {
        Self::from_bytes(sha256_slices(&[domain_separator, master_secret]))
    }

    /// Exposes the raw 32-byte key material.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; AEAD_KEY_LEN] {
        self.0.expose()
    }

    /// Expands this key into a reusable [`AeadCipher`] so hot-path seal/open loops avoid
    /// repeating AES-256 key-schedule expansion on every call.
    pub fn into_cipher(&self) -> Result<AeadCipher, AeadError> {
        AeadCipher::new(self)
    }
}

impl fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AeadKey(\"[REDACTED]\")")
    }
}

/// Pre-expanded AES-256-GCM cipher handle avoiding per-call key-schedule setup.
pub struct AeadCipher {
    key: LessSafeKey,
}

impl AeadCipher {
    /// Expands `key` into a reusable AES-256-GCM cipher.
    pub fn new(key: &AeadKey) -> Result<Self, AeadError> {
        let unbound =
            UnboundKey::new(&AES_256_GCM, key.as_bytes()).map_err(|_| AeadError::SealFailed)?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
        })
    }

    /// Encrypts `plaintext` with AES-256-GCM using explicit `nonce` and `aad`, returning
    /// `ciphertext || tag`.
    pub fn seal(
        &self,
        nonce: [u8; AEAD_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, AeadError> {
        let mut in_out = Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN);
        in_out.extend_from_slice(plaintext);
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut in_out,
            )
            .map_err(|_| AeadError::SealFailed)?;
        Ok(in_out)
    }

    /// Decrypts and authenticates `ciphertext_with_tag` in place, reusing the single buffer.
    pub fn open(
        &self,
        nonce: [u8; AEAD_NONCE_LEN],
        aad: &[u8],
        ciphertext_with_tag: &[u8],
    ) -> Result<Vec<u8>, AeadError> {
        let mut buf = ciphertext_with_tag.to_vec();
        let plain_len = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut buf,
            )
            .map_err(|_| AeadError::OpenFailed)?
            .len();
        buf.truncate(plain_len);
        Ok(buf)
    }

    /// Seals `plaintext` into a standard-Base64 [`SealedEnvelope`].
    pub fn seal_base64(
        &self,
        nonce: [u8; AEAD_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<SealedEnvelope, AeadError> {
        if plaintext.is_empty() {
            return Err(AeadError::EmptyPlaintext);
        }
        let sealed = self.seal(nonce, aad, plaintext)?;
        Ok(SealedEnvelope {
            ciphertext_b64: base64_std_encode(&sealed),
            nonce_b64: base64_std_encode(&nonce),
        })
    }

    /// Opens standard-Base64 ciphertext and nonce strings verifying `aad` integrity.
    pub fn open_base64_parts(
        &self,
        aad: &[u8],
        ciphertext_b64: &str,
        nonce_b64: &str,
    ) -> Result<Vec<u8>, AeadError> {
        let nonce_vec = base64_std_decode(nonce_b64.trim()).ok_or(AeadError::InvalidBase64)?;
        let nonce: [u8; AEAD_NONCE_LEN] = nonce_vec
            .try_into()
            .map_err(|_| AeadError::InvalidNonceLength)?;
        let ciphertext =
            base64_std_decode(ciphertext_b64.trim()).ok_or(AeadError::InvalidBase64)?;
        self.open(nonce, aad, &ciphertext)
    }
}

impl fmt::Debug for AeadCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AeadCipher(\"[REDACTED]\")")
    }
}

/// Standard-Base64-encoded AES-256-GCM ciphertext (with appended 16-byte tag) and 12-byte nonce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedEnvelope {
    /// Standard Base64 ciphertext with appended 16-byte GCM authentication tag.
    pub ciphertext_b64: String,
    /// Standard Base64 12-byte unique nonce.
    pub nonce_b64: String,
}

/// Encrypts `plaintext` with AES-256-GCM using `key`, explicit `nonce`, and `aad`, returning
/// `ciphertext || tag`.
pub fn seal_aes256_gcm(
    key: &AeadKey,
    nonce: [u8; AEAD_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, AeadError> {
    AeadCipher::new(key)?.seal(nonce, aad, plaintext)
}

/// Decrypts and authenticates `ciphertext_with_tag` using AES-256-GCM with `key`, `nonce`, and
/// `aad`.
pub fn open_aes256_gcm(
    key: &AeadKey,
    nonce: [u8; AEAD_NONCE_LEN],
    aad: &[u8],
    ciphertext_with_tag: &[u8],
) -> Result<Vec<u8>, AeadError> {
    AeadCipher::new(key)
        .map_err(|_| AeadError::OpenFailed)?
        .open(nonce, aad, ciphertext_with_tag)
}

/// Seals `plaintext` into a standard-Base64 [`SealedEnvelope`].
pub fn seal_base64(
    key: &AeadKey,
    nonce: [u8; AEAD_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<SealedEnvelope, AeadError> {
    if plaintext.is_empty() {
        return Err(AeadError::EmptyPlaintext);
    }
    let sealed = seal_aes256_gcm(key, nonce, aad, plaintext)?;
    Ok(SealedEnvelope {
        ciphertext_b64: base64_std_encode(&sealed),
        nonce_b64: base64_std_encode(&nonce),
    })
}

/// Opens a standard-Base64 [`SealedEnvelope`] verifying `aad` integrity.
pub fn open_base64(
    key: &AeadKey,
    aad: &[u8],
    envelope: &SealedEnvelope,
) -> Result<Vec<u8>, AeadError> {
    open_base64_parts(key, aad, &envelope.ciphertext_b64, &envelope.nonce_b64)
}

/// Opens standard-Base64 ciphertext and nonce strings verifying `aad` integrity.
pub fn open_base64_parts(
    key: &AeadKey,
    aad: &[u8],
    ciphertext_b64: &str,
    nonce_b64: &str,
) -> Result<Vec<u8>, AeadError> {
    let nonce_vec = base64_std_decode(nonce_b64.trim()).ok_or(AeadError::InvalidBase64)?;
    let nonce: [u8; AEAD_NONCE_LEN] = nonce_vec
        .try_into()
        .map_err(|_| AeadError::InvalidNonceLength)?;
    let ciphertext = base64_std_decode(ciphertext_b64.trim()).ok_or(AeadError::InvalidBase64)?;
    open_aes256_gcm(key, nonce, aad, &ciphertext)
}

/// Opens standard-Base64 ciphertext and nonce strings into a UTF-8 [`String`].
pub fn open_base64_utf8(
    key: &AeadKey,
    aad: &[u8],
    ciphertext_b64: &str,
    nonce_b64: &str,
) -> Result<String, AeadError> {
    let bytes = open_base64_parts(key, aad, ciphertext_b64, nonce_b64)?;
    String::from_utf8(bytes).map_err(|_| AeadError::InvalidUtf8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_key_derivation_is_deterministic_and_redacted() {
        let key1 = AeadKey::derive_domain(b"app:kek:v1:", b"master-secret-0123456789");
        let key2 = AeadKey::derive_domain(b"app:kek:v1:", b"master-secret-0123456789");
        let other = AeadKey::derive_domain(b"app:kek:v2:", b"master-secret-0123456789");
        assert_eq!(key1.as_bytes(), key2.as_bytes());
        assert_ne!(key1.as_bytes(), other.as_bytes());
        assert!(!format!("{key1:?}").contains("master-secret"));
    }

    #[test]
    fn aes256_gcm_roundtrip_and_aad_isolation() {
        let key = AeadKey::derive_domain(b"test:session-key:v1:", b"0123456789abcdef");
        let nonce = [0x11_u8; AEAD_NONCE_LEN];
        let env = seal_base64(&key, nonce, b"u-alice|app-1", b"secret-session-value")
            .expect("seal succeeds");

        let plain = open_base64_utf8(&key, b"u-alice|app-1", &env.ciphertext_b64, &env.nonce_b64)
            .expect("open succeeds");
        assert_eq!(plain, "secret-session-value");

        // Wrong AAD fails closed.
        assert_eq!(
            open_base64(&key, b"u-bob|app-1", &env),
            Err(AeadError::OpenFailed)
        );
        // Wrong key fails closed.
        let wrong_key = AeadKey::derive_domain(b"test:session-key:v1:", b"fedcba9876543210");
        assert_eq!(
            open_base64(&wrong_key, b"u-alice|app-1", &env),
            Err(AeadError::OpenFailed)
        );
        // Empty plaintext rejected by seal_base64.
        assert_eq!(
            seal_base64(&key, nonce, b"aad", b""),
            Err(AeadError::EmptyPlaintext)
        );
        // Short nonce rejected.
        assert_eq!(
            open_base64_parts(
                &key,
                b"aad",
                &env.ciphertext_b64,
                &base64_std_encode(&[1, 2, 3])
            ),
            Err(AeadError::InvalidNonceLength)
        );
    }
}
