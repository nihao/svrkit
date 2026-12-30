//! Multi-key (`kid` keyring) versioned HMAC-SHA256 signed token codec with bounded decoding,
//! constant-time MAC verification, explicit `exp` / optional `nbf` (RFC 7519), and configurable
//! clock `leeway_secs`.
//!
//! Wire format:
//! `<prefix>.<kid>.<base64url(json_claims)>.<base64url(hmac_sha256(key[kid], "<prefix>.<kid>.<base64url(json_claims)>"))>`
//!
//! Decoding enforces strict bounds and authenticates both `prefix` and `kid` via HMAC-SHA256
//! **before** Base64URL-decoding or deserializing the JSON claims payload.

use std::collections::BTreeMap;
use std::fmt;

use serde::Serialize;
use serde::de::DeserializeOwned;
use svrkit_core::crypto::{
    base64url_decode, base64url_decode_slice, base64url_encode, constant_time_eq, hmac_sha256,
};
use svrkit_core::{EpochSecs, Secret};
use thiserror::Error;

/// Character length of an unpadded Base64URL-encoded 256-bit (32-byte) HMAC-SHA256 MAC.
const BASE64URL_256BIT_LEN: usize = 43;

/// Default key identifier (`kid`) assigned by [`SignedTokenCodec::try_new`].
pub const DEFAULT_TOKEN_KEY_ID: &str = "k1";

/// Default maximum decoded JSON claims payload size in bytes (`8 KiB`).
pub const DEFAULT_MAX_TOKEN_PAYLOAD_BYTES: usize = 8 * 1024;

/// Maximum permitted length in bytes for a signed token prefix.
pub const MAX_TOKEN_PREFIX_LEN: usize = 32;

/// Maximum permitted length in bytes for a key identifier (`kid`).
pub const MAX_TOKEN_KEY_ID_LEN: usize = 64;

/// Maximum permitted clock skew leeway in seconds (`300` seconds = 5 minutes).
pub const MAX_TOKEN_LEEWAY_SECS: u32 = 300;

const HMAC_SHA256_LEN: usize = 32;

/// Claims type that exposes an expiration timestamp (`exp`, RFC 7519 §4.1.4) and optional
/// not-before timestamp (`nbf`, RFC 7519 §4.1.5) in Unix epoch seconds.
pub trait ExpiringClaims {
    /// Returns the expiration timestamp (`exp`) in Unix epoch seconds.
    ///
    /// Without clock leeway, tokens are valid while `now_epoch_secs < exp_epoch_secs` and expired
    /// when `now_epoch_secs >= exp_epoch_secs`.
    fn exp_epoch_secs(&self) -> i64;

    /// Returns the optional not-before timestamp (`nbf`) in Unix epoch seconds.
    ///
    /// Without clock leeway, tokens are rejected with [`SignedTokenError::NotBefore`] when
    /// `now_epoch_secs < nbf_epoch_secs`.
    fn nbf_epoch_secs(&self) -> Option<i64> {
        None
    }
}

/// Configuration error returned when constructing or mutating a [`SignedTokenCodec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum SignedTokenCodecError {
    /// Prefix is empty, exceeds [`MAX_TOKEN_PREFIX_LEN`], or contains characters outside `[A-Za-z0-9_-]`.
    #[error("token prefix must be 1..=32 ASCII alphanumeric, '-' or '_' characters")]
    InvalidPrefix,
    /// Key ID (`kid`) is empty, exceeds [`MAX_TOKEN_KEY_ID_LEN`], or contains characters outside `[A-Za-z0-9_-]`.
    #[error("token key id (kid) must be 1..=64 ASCII alphanumeric, '-' or '_' characters")]
    InvalidKeyId,
    /// HMAC secret key is empty.
    #[error("token signing secret must not be empty")]
    EmptySecret,
    /// Keyring does not contain the declared active signing `kid`.
    #[error("active signing key id is missing from the token keyring")]
    MissingActiveKey,
    /// Configured maximum payload size is zero.
    #[error("maximum token payload size must be greater than zero")]
    InvalidMaxPayloadBytes,
    /// Configured clock leeway exceeds [`MAX_TOKEN_LEEWAY_SECS`].
    #[error("token clock leeway exceeds maximum allowed {max_secs} seconds")]
    LeewayTooLarge { max_secs: u32 },
}

impl From<SignedTokenCodecError> for svrkit_core::ApplicationError {
    fn from(err: SignedTokenCodecError) -> Self {
        Self::internal_with_source(err)
    }
}

/// Error returned when encoding or decoding a signed token.
///
/// Error variants and formatted messages never include signing secrets, raw token text, or
/// deserialized claim values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum SignedTokenError {
    /// Serializing claims to JSON failed.
    #[error("failed to serialize signed token claims")]
    Serialize,
    /// Serialized or decoded claims payload exceeds the configured byte bound.
    #[error("signed token payload exceeds maximum allowed size of {max_bytes} bytes")]
    PayloadTooLarge { max_bytes: usize },
    /// Raw encoded token exceeds the maximum possible length for the configured payload bound.
    #[error("signed token exceeds maximum allowed encoded length of {max_bytes} bytes")]
    TokenTooLarge { max_bytes: usize },
    /// Token does not consist of four non-empty dot-separated segments without whitespace/control chars.
    #[error("signed token does not match '<prefix>.<kid>.<payload>.<mac>' format")]
    MalformedFormat,
    /// Token prefix segment does not match this codec's configured prefix.
    #[error("signed token prefix does not match expected prefix")]
    PrefixMismatch,
    /// Token `kid` segment is invalid or not present in this codec's verification keyring.
    #[error("signed token key id is unrecognized")]
    UnknownKeyId,
    /// Token MAC segment is not a canonical 256-bit unpadded Base64URL digest.
    #[error("signed token MAC encoding is invalid")]
    InvalidMacEncoding,
    /// Token HMAC-SHA256 signature verification failed.
    #[error("signed token signature is invalid")]
    InvalidSignature,
    /// Token payload segment is not canonical unpadded Base64URL.
    #[error("signed token payload encoding is invalid")]
    InvalidPayloadEncoding,
    /// Authenticated payload bytes failed JSON deserialization into the target claims type.
    #[error("signed token claims JSON is invalid")]
    InvalidClaims,
    /// Token `nbf` timestamp has not yet been reached (accounting for `leeway_secs`).
    #[error("signed token is not yet valid")]
    NotBefore,
    /// Token `exp` timestamp has been reached (accounting for `leeway_secs`).
    #[error("signed token has expired")]
    Expired,
}

impl From<SignedTokenError> for svrkit_core::ApplicationError {
    fn from(err: SignedTokenError) -> Self {
        match err {
            SignedTokenError::Serialize => Self::internal_with_source(err),
            _ => {
                Self::unauthenticated("UNAUTHENTICATED", "Authentication required").with_source(err)
            }
        }
    }
}

/// Multi-key (`kid` keyring) versioned HMAC-SHA256 codec for stateless signed JSON tokens.
///
/// Supports zero-downtime key rotation by signing with `active_kid` while verifying against any
/// key registered in the keyring. All secret key material is redacted from [`fmt::Debug`] output
/// and zeroized on drop via [`Secret`].
#[derive(Clone)]
pub struct SignedTokenCodec {
    prefix: String,
    active_kid: String,
    keyring: BTreeMap<String, Secret<Vec<u8>>>,
    max_payload_bytes: usize,
    leeway_secs: u32,
}

impl SignedTokenCodec {
    /// Constructs a single-key codec with `prefix` (e.g. `"TOK1"`), default active key ID
    /// [`DEFAULT_TOKEN_KEY_ID`], non-empty HMAC `secret`, `leeway_secs = 0`, and
    /// [`DEFAULT_MAX_TOKEN_PAYLOAD_BYTES`] (`8 KiB`).
    pub fn try_new(
        prefix: impl Into<String>,
        secret: impl Into<Vec<u8>>,
    ) -> Result<Self, SignedTokenCodecError> {
        Self::with_active_key(prefix, DEFAULT_TOKEN_KEY_ID, secret)
    }

    /// Constructs a codec initialized with an explicit active signing `kid` and non-empty HMAC
    /// `secret`.
    pub fn with_active_key(
        prefix: impl Into<String>,
        active_kid: impl Into<String>,
        secret: impl Into<Vec<u8>>,
    ) -> Result<Self, SignedTokenCodecError> {
        let active_kid = validate_kid(active_kid.into())?;
        Self::from_keyring(prefix, active_kid.clone(), [(active_kid, secret.into())])
    }

    /// Constructs a multi-key codec from an explicit `(kid, secret)` keyring and `active_kid`.
    ///
    /// Rejects invalid prefixes, invalid `kid`s, empty secrets, or an `active_kid` not present in
    /// `keys`.
    pub fn from_keyring<K, S, I>(
        prefix: impl Into<String>,
        active_kid: impl Into<String>,
        keys: I,
    ) -> Result<Self, SignedTokenCodecError>
    where
        K: Into<String>,
        S: Into<Vec<u8>>,
        I: IntoIterator<Item = (K, S)>,
    {
        let prefix = validate_prefix(prefix.into())?;
        let active_kid = validate_kid(active_kid.into())?;
        let mut keyring = BTreeMap::new();
        for (raw_kid, raw_secret) in keys {
            let kid = validate_kid(raw_kid.into())?;
            let secret = Secret::new(raw_secret.into());
            if secret.expose().is_empty() {
                return Err(SignedTokenCodecError::EmptySecret);
            }
            keyring.insert(kid, secret);
        }
        if !keyring.contains_key(&active_kid) {
            return Err(SignedTokenCodecError::MissingActiveKey);
        }
        Ok(Self {
            prefix,
            active_kid,
            keyring,
            max_payload_bytes: DEFAULT_MAX_TOKEN_PAYLOAD_BYTES,
            leeway_secs: 0,
        })
    }

    /// Registers an additional verification key (for example a retired key retained during a
    /// zero-downtime key rotation window) without changing `active_kid`.
    pub fn with_verification_key(
        mut self,
        kid: impl Into<String>,
        secret: impl Into<Vec<u8>>,
    ) -> Result<Self, SignedTokenCodecError> {
        let kid = validate_kid(kid.into())?;
        let secret = Secret::new(secret.into());
        if secret.expose().is_empty() {
            return Err(SignedTokenCodecError::EmptySecret);
        }
        self.keyring.insert(kid, secret);
        Ok(self)
    }

    /// Rotates the active signing key to `(new_kid, new_secret)` while retaining all existing
    /// keys in the verification keyring for zero-downtime token continuity.
    pub fn rotate_active_key(
        mut self,
        new_kid: impl Into<String>,
        new_secret: impl Into<Vec<u8>>,
    ) -> Result<Self, SignedTokenCodecError> {
        let new_kid = validate_kid(new_kid.into())?;
        let secret = Secret::new(new_secret.into());
        if secret.expose().is_empty() {
            return Err(SignedTokenCodecError::EmptySecret);
        }
        self.keyring.insert(new_kid.clone(), secret);
        self.active_kid = new_kid;
        Ok(self)
    }

    /// Sets the maximum decoded JSON payload size in bytes enforced during both encoding and decoding.
    pub fn with_max_payload_bytes(
        mut self,
        max_payload_bytes: usize,
    ) -> Result<Self, SignedTokenCodecError> {
        if max_payload_bytes == 0 {
            return Err(SignedTokenCodecError::InvalidMaxPayloadBytes);
        }
        self.max_payload_bytes = max_payload_bytes;
        Ok(self)
    }

    /// Configures clock skew tolerance in seconds (`0..=300`) applied symmetrically to `exp` and
    /// `nbf` verification.
    pub fn with_leeway_secs(mut self, leeway_secs: u32) -> Result<Self, SignedTokenCodecError> {
        if leeway_secs > MAX_TOKEN_LEEWAY_SECS {
            return Err(SignedTokenCodecError::LeewayTooLarge {
                max_secs: MAX_TOKEN_LEEWAY_SECS,
            });
        }
        self.leeway_secs = leeway_secs;
        Ok(self)
    }

    /// Returns the configured token prefix.
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Returns the active signing key identifier (`kid`).
    #[must_use]
    pub fn active_kid(&self) -> &str {
        &self.active_kid
    }

    /// Returns an iterator over all registered key identifiers in the verification keyring.
    pub fn key_ids(&self) -> impl Iterator<Item = &str> {
        self.keyring.keys().map(String::as_str)
    }

    /// Returns the configured clock skew tolerance in seconds.
    #[must_use]
    pub const fn leeway_secs(&self) -> u32 {
        self.leeway_secs
    }

    /// Returns the configured maximum decoded JSON payload size in bytes.
    #[must_use]
    pub const fn max_payload_bytes(&self) -> usize {
        self.max_payload_bytes
    }

    /// Returns the maximum valid encoded token length in bytes for this codec's prefix,
    /// maximum `kid` length, and `max_payload_bytes` bound.
    #[must_use]
    pub fn max_encoded_token_len(&self) -> usize {
        let max_kid_len = self
            .keyring
            .keys()
            .map(String::len)
            .max()
            .unwrap_or(self.active_kid.len());
        self.prefix
            .len()
            .saturating_add(1)
            .saturating_add(max_kid_len)
            .saturating_add(1)
            .saturating_add(max_b64url_len(self.max_payload_bytes))
            .saturating_add(1)
            .saturating_add(BASE64URL_256BIT_LEN)
    }

    /// Serializes `claims` to JSON and signs `<prefix>.<active_kid>.<base64url(json)>` with
    /// HMAC-SHA256 using the active key.
    pub fn encode<T: Serialize>(&self, claims: &T) -> Result<String, SignedTokenError> {
        let payload_bytes = serde_json::to_vec(claims).map_err(|_| SignedTokenError::Serialize)?;
        if payload_bytes.len() > self.max_payload_bytes {
            return Err(SignedTokenError::PayloadTooLarge {
                max_bytes: self.max_payload_bytes,
            });
        }
        let secret = self
            .keyring
            .get(&self.active_kid)
            .ok_or(SignedTokenError::UnknownKeyId)?;
        let payload_b64 = base64url_encode(&payload_bytes);
        let signing_input_len =
            self.prefix.len() + 1 + self.active_kid.len() + 1 + payload_b64.len();
        let mut out = String::with_capacity(signing_input_len + 1 + BASE64URL_256BIT_LEN);
        out.push_str(&self.prefix);
        out.push('.');
        out.push_str(&self.active_kid);
        out.push('.');
        out.push_str(&payload_b64);

        let mac = hmac_sha256(secret.expose(), out.as_bytes());
        let mac_b64 = base64url_encode(&mac);
        out.push('.');
        out.push_str(&mac_b64);
        Ok(out)
    }

    /// Verifies and decodes a token whose claims implement [`ExpiringClaims`] at explicit
    /// typed [`EpochSecs`] `now` (enforcing both `nbf` and `exp` with `leeway_secs`).
    pub fn decode<T: DeserializeOwned + ExpiringClaims>(
        &self,
        token: &str,
        now: EpochSecs,
    ) -> Result<T, SignedTokenError> {
        self.decode_with_times(token, now, |c: &T| (c.exp_epoch_secs(), c.nbf_epoch_secs()))
    }

    /// Verifies and decodes a token using an explicit expiration accessor `exp_epoch_secs` and
    /// caller-supplied [`EpochSecs`] `now`.
    pub fn decode_with_exp<T: DeserializeOwned>(
        &self,
        token: &str,
        now: EpochSecs,
        exp_epoch_secs: impl FnOnce(&T) -> i64,
    ) -> Result<T, SignedTokenError> {
        self.decode_with_times(token, now, |c| (exp_epoch_secs(c), None))
    }

    /// Verifies and decodes a token using an explicit `(exp_epoch_secs, nbf_epoch_secs)` accessor
    /// and caller-supplied [`EpochSecs`] `now`.
    ///
    /// Verification order (fail-closed):
    /// 1. Encoded token byte bound (`max_encoded_token_len`)
    /// 2. Strict `<prefix>.<kid>.<payload>.<mac>` syntax and prefix match
    /// 3. Keyring lookup by `kid` (`UnknownKeyId` if absent)
    /// 4. Encoded payload byte bound and canonical 256-bit Base64URL MAC decoding
    /// 5. Constant-time HMAC-SHA256 verification over `<prefix>.<kid>.<payload>`
    /// 6. Canonical Base64URL payload decoding, decoded byte bound, and JSON deserialization
    /// 7. Explicit `nbf` (`NotBefore`) and `exp` (`Expired`) checks with `leeway_secs`
    pub fn decode_with_times<T: DeserializeOwned>(
        &self,
        token: &str,
        now: EpochSecs,
        times: impl FnOnce(&T) -> (i64, Option<i64>),
    ) -> Result<T, SignedTokenError> {
        let now_epoch_secs = now.as_secs();
        let max_token_len = self.max_encoded_token_len();
        if token.len() > max_token_len {
            return Err(SignedTokenError::TokenTooLarge {
                max_bytes: max_token_len,
            });
        }
        if token
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(SignedTokenError::MalformedFormat);
        }

        let mut parts = token.split('.');
        let (Some(prefix), Some(kid), Some(payload_b64), Some(mac_b64), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(SignedTokenError::MalformedFormat);
        };
        if prefix.is_empty() || kid.is_empty() || payload_b64.is_empty() || mac_b64.is_empty() {
            return Err(SignedTokenError::MalformedFormat);
        }
        if prefix != self.prefix {
            return Err(SignedTokenError::PrefixMismatch);
        }
        let secret = self
            .keyring
            .get(kid)
            .ok_or(SignedTokenError::UnknownKeyId)?;
        if payload_b64.len() > max_b64url_len(self.max_payload_bytes) {
            return Err(SignedTokenError::PayloadTooLarge {
                max_bytes: self.max_payload_bytes,
            });
        }
        if mac_b64.len() != BASE64URL_256BIT_LEN {
            return Err(SignedTokenError::InvalidMacEncoding);
        }
        let mut provided_mac = [0u8; HMAC_SHA256_LEN];
        if base64url_decode_slice(mac_b64, &mut provided_mac) != Some(HMAC_SHA256_LEN) {
            return Err(SignedTokenError::InvalidMacEncoding);
        }

        // Authenticate `<prefix>.<kid>.<payload_b64>` before decoding or parsing untrusted payload bytes.
        let signing_input_len = prefix.len() + 1 + kid.len() + 1 + payload_b64.len();
        let signing_input = token
            .get(..signing_input_len)
            .ok_or(SignedTokenError::MalformedFormat)?;
        let expected_mac = hmac_sha256(secret.expose(), signing_input.as_bytes());
        if !constant_time_eq(&provided_mac, &expected_mac) {
            return Err(SignedTokenError::InvalidSignature);
        }

        let payload_bytes =
            base64url_decode(payload_b64).ok_or(SignedTokenError::InvalidPayloadEncoding)?;
        if payload_bytes.len() > self.max_payload_bytes {
            return Err(SignedTokenError::PayloadTooLarge {
                max_bytes: self.max_payload_bytes,
            });
        }

        let claims: T =
            serde_json::from_slice(&payload_bytes).map_err(|_| SignedTokenError::InvalidClaims)?;
        let (exp_secs, nbf_secs) = times(&claims);
        let now_i128 = i128::from(now_epoch_secs);
        let leeway = i128::from(self.leeway_secs);

        if let Some(nbf) = nbf_secs
            && now_i128 + leeway < i128::from(nbf)
        {
            return Err(SignedTokenError::NotBefore);
        }
        if now_i128 - leeway >= i128::from(exp_secs) {
            return Err(SignedTokenError::Expired);
        }
        Ok(claims)
    }
}

impl fmt::Debug for SignedTokenCodec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kids: Vec<&str> = self.keyring.keys().map(String::as_str).collect();
        f.debug_struct("SignedTokenCodec")
            .field("prefix", &self.prefix)
            .field("active_kid", &self.active_kid)
            .field("key_ids", &kids)
            .field("max_payload_bytes", &self.max_payload_bytes)
            .field("leeway_secs", &self.leeway_secs)
            .field("secrets", &"<redacted>")
            .finish()
    }
}

fn validate_prefix(prefix: String) -> Result<String, SignedTokenCodecError> {
    if prefix.is_empty()
        || prefix.len() > MAX_TOKEN_PREFIX_LEN
        || !prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SignedTokenCodecError::InvalidPrefix);
    }
    Ok(prefix)
}

fn validate_kid(kid: String) -> Result<String, SignedTokenCodecError> {
    if kid.is_empty()
        || kid.len() > MAX_TOKEN_KEY_ID_LEN
        || !kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SignedTokenCodecError::InvalidKeyId);
    }
    Ok(kid)
}

const fn max_b64url_len(raw_bytes: usize) -> usize {
    let full_groups = raw_bytes / 3;
    let rem = raw_bytes % 3;
    let rem_chars = match rem {
        0 => 0,
        1 => 2,
        _ => 3,
    };
    full_groups.saturating_mul(4).saturating_add(rem_chars)
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SyntheticPrincipalClaims {
        sub: String,
        iss: String,
        aud: String,
        #[serde(default)]
        nbf: Option<i64>,
        exp: i64,
    }

    impl ExpiringClaims for SyntheticPrincipalClaims {
        fn exp_epoch_secs(&self) -> i64 {
            self.exp
        }

        fn nbf_epoch_secs(&self) -> Option<i64> {
            self.nbf
        }
    }

    #[test]
    fn kid_keyring_rotation_nbf_exp_and_leeway_work_seamlessly()
    -> Result<(), Box<dyn std::error::Error>> {
        let key_v1 = b"keyring-signing-secret-version-1-bytes".to_vec();
        let key_v2 = b"keyring-signing-secret-version-2-bytes".to_vec();

        let codec_v1 = SignedTokenCodec::with_active_key("TOK1", "key-2026-01", key_v1.clone())?;
        let claims = SyntheticPrincipalClaims {
            sub: "u-org-001".to_owned(),
            iss: "https://id.example".to_owned(),
            aud: "https://api.example".to_owned(),
            nbf: Some(1_000),
            exp: 2_000,
        };

        let token_v1 = codec_v1.encode(&claims)?;
        assert!(token_v1.starts_with("TOK1.key-2026-01."));

        // Rotate active key to v2 while retaining v1 for zero-downtime verification.
        let codec_v2 = codec_v1
            .rotate_active_key("key-2026-02", key_v2)?
            .with_leeway_secs(10)?;
        assert_eq!(codec_v2.active_kid(), "key-2026-02");
        let token_v2 = codec_v2.encode(&claims)?;
        assert!(token_v2.starts_with("TOK1.key-2026-02."));

        // Both v1 and v2 tokens verify under the rotated keyring.
        let s = EpochSecs::from_secs;
        assert_eq!(
            codec_v2.decode::<SyntheticPrincipalClaims>(&token_v1, s(1_500))?,
            claims
        );
        assert_eq!(
            codec_v2.decode::<SyntheticPrincipalClaims>(&token_v2, s(1_500))?,
            claims
        );

        // Leeway = 10s applies symmetrically to nbf (1000) and exp (2000).
        assert_eq!(
            codec_v2.decode::<SyntheticPrincipalClaims>(&token_v2, s(989)),
            Err(SignedTokenError::NotBefore)
        );
        assert_eq!(
            codec_v2.decode::<SyntheticPrincipalClaims>(&token_v2, s(990))?,
            claims
        );
        assert_eq!(
            codec_v2.decode::<SyntheticPrincipalClaims>(&token_v2, s(2_009))?,
            claims
        );
        assert_eq!(
            codec_v2.decode::<SyntheticPrincipalClaims>(&token_v2, s(2_010)),
            Err(SignedTokenError::Expired)
        );

        // Substituting `kid` without re-signing fails MAC verification.
        let swapped_kid = token_v1.replacen("key-2026-01", "key-2026-02", 1);
        assert_eq!(
            codec_v2.decode::<SyntheticPrincipalClaims>(&swapped_kid, s(1_500)),
            Err(SignedTokenError::InvalidSignature)
        );

        // Unknown kid is rejected before decoding payload.
        let unknown_kid = token_v1.replacen("key-2026-01", "key-retired", 1);
        assert_eq!(
            codec_v2.decode::<SyntheticPrincipalClaims>(&unknown_kid, s(1_500)),
            Err(SignedTokenError::UnknownKeyId)
        );

        // Single-key constructor remains backward compatible.
        let simple = SignedTokenCodec::try_new("TOK1", key_v1)?;
        let simple_tok = simple.encode(&claims)?;
        assert_eq!(
            simple.decode::<SyntheticPrincipalClaims>(&simple_tok, s(1_000))?,
            claims
        );
        assert_eq!(
            simple.decode::<SyntheticPrincipalClaims>(&simple_tok, s(999)),
            Err(SignedTokenError::NotBefore)
        );
        assert_eq!(
            simple.decode::<SyntheticPrincipalClaims>(&simple_tok, s(2_000)),
            Err(SignedTokenError::Expired)
        );
        assert_eq!(
            simple.decode::<SyntheticPrincipalClaims>(&simple_tok, s(1_999))?,
            claims
        );
        Ok(())
    }

    #[test]
    fn rejects_malformed_tampered_oversized_and_invalid_config()
    -> Result<(), Box<dyn std::error::Error>> {
        let secret = b"synthetic-secret-alpha-0123456789";
        let codec =
            SignedTokenCodec::try_new("TOK1", secret.to_vec())?.with_max_payload_bytes(160)?;
        let other_prefix = SignedTokenCodec::try_new("TOK2", secret.to_vec())?;
        let other_secret = SignedTokenCodec::try_new("TOK1", b"different-secret".to_vec())?;

        let claims = SyntheticPrincipalClaims {
            sub: "u-1".to_owned(),
            iss: "https://id.example".to_owned(),
            aud: "api".to_owned(),
            nbf: None,
            exp: 10_000,
        };
        let valid_token = codec.encode(&claims)?;

        // Tamper payload and MAC.
        let mut tampered_payload = valid_token.clone();
        let p_idx = "TOK1.k1.".len();
        let replacement = if valid_token.get(p_idx..p_idx + 1) == Some("A") {
            "B"
        } else {
            "A"
        };
        tampered_payload.replace_range(p_idx..p_idx + 1, replacement);

        let mut tampered_mac = valid_token.clone();
        let m_idx = tampered_mac.len() - 2;
        let mac_rep = if valid_token.get(m_idx..m_idx + 1) == Some("A") {
            "B"
        } else {
            "A"
        };
        tampered_mac.replace_range(m_idx..m_idx + 1, mac_rep);

        let bad_b64_input = "TOK1.k1.!!!not_base64!!!";
        let bad_b64_mac = base64url_encode(&hmac_sha256(secret, bad_b64_input.as_bytes()));
        let bad_b64_token = format!("{bad_b64_input}.{bad_b64_mac}");

        let bad_json_b64 = base64url_encode(b"not valid json");
        let bad_json_input = format!("TOK1.k1.{bad_json_b64}");
        let bad_json_mac = base64url_encode(&hmac_sha256(secret, bad_json_input.as_bytes()));
        let bad_json_token = format!("{bad_json_input}.{bad_json_mac}");

        let wrong_prefix_token = other_prefix.encode(&claims)?;
        let wrong_secret_token = other_secret.encode(&claims)?;
        let padded_whitespace = format!(" {valid_token}");
        let oversized_token = format!(
            "TOK1.k1.{}.{}",
            "A".repeat(codec.max_encoded_token_len()),
            "A".repeat(BASE64URL_256BIT_LEN)
        );

        let cases: &[(&str, SignedTokenError)] = &[
            ("", SignedTokenError::MalformedFormat),
            ("TOK1.k1.onlythree", SignedTokenError::MalformedFormat),
            ("TOK1.k1.a.b.c", SignedTokenError::MalformedFormat),
            ("TOK1..a.b", SignedTokenError::MalformedFormat),
            (&padded_whitespace, SignedTokenError::MalformedFormat),
            (&wrong_prefix_token, SignedTokenError::PrefixMismatch),
            ("TOK1.k1.e30.short", SignedTokenError::InvalidMacEncoding),
            (&tampered_payload, SignedTokenError::InvalidSignature),
            (&tampered_mac, SignedTokenError::InvalidSignature),
            (&wrong_secret_token, SignedTokenError::InvalidSignature),
            (&bad_b64_token, SignedTokenError::InvalidPayloadEncoding),
            (&bad_json_token, SignedTokenError::InvalidClaims),
            (
                &oversized_token,
                SignedTokenError::TokenTooLarge {
                    max_bytes: codec.max_encoded_token_len(),
                },
            ),
        ];

        for &(input, expected) in cases {
            let err = codec
                .decode::<SyntheticPrincipalClaims>(input, EpochSecs::from_secs(5_000))
                .err()
                .ok_or("expected decode error")?;
            assert_eq!(err, expected);
            let rendered = format!("{err} / {err:?}");
            assert!(!rendered.contains("synthetic-secret-alpha"));
            assert!(!rendered.contains(&valid_token));
        }

        // Config validation + Debug redaction.
        assert_eq!(
            SignedTokenCodec::try_new("A.B", b"secret".to_vec()).err(),
            Some(SignedTokenCodecError::InvalidPrefix)
        );
        assert_eq!(
            SignedTokenCodec::with_active_key("TOK1", "bad.kid", b"secret".to_vec()).err(),
            Some(SignedTokenCodecError::InvalidKeyId)
        );
        assert_eq!(
            SignedTokenCodec::from_keyring("TOK1", "missing", [("k1", b"sec".to_vec())]).err(),
            Some(SignedTokenCodecError::MissingActiveKey)
        );
        assert_eq!(
            codec
                .clone()
                .with_leeway_secs(MAX_TOKEN_LEEWAY_SECS + 1)
                .err(),
            Some(SignedTokenCodecError::LeewayTooLarge {
                max_secs: MAX_TOKEN_LEEWAY_SECS
            })
        );
        let debug = format!("{codec:?}");
        assert!(debug.contains("TOK1"));
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("synthetic-secret-alpha"));

        // Verify ApplicationError mapping: Serialize -> Internal (500), decode/client errors -> Unauthenticated (401).
        let ser_err: svrkit_core::ApplicationError = SignedTokenError::Serialize.into();
        assert_eq!(ser_err.kind(), svrkit_core::ErrorKind::Internal);
        assert!(ser_err.is_internal());

        for client_err in [
            SignedTokenError::Expired,
            SignedTokenError::NotBefore,
            SignedTokenError::UnknownKeyId,
            SignedTokenError::InvalidSignature,
            SignedTokenError::PayloadTooLarge { max_bytes: 160 },
        ] {
            let app_err: svrkit_core::ApplicationError = client_err.into();
            assert_eq!(app_err.kind(), svrkit_core::ErrorKind::Unauthenticated);
        }
        Ok(())
    }
}
