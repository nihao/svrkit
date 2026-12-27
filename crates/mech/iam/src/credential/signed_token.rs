//! Stateless HMAC-SHA256 signed token codec with configurable prefix, bounded decoding,
//! constant-time MAC verification, and explicit epoch-second expiration checks.
//!
//! Wire format:
//! `<prefix>.<base64url(json_claims)>.<base64url(hmac_sha256(secret, "<prefix>.<base64url(json_claims)>"))>`
//!
//! Decoding enforces strict bounds and authenticates the MAC **before** Base64URL-decoding or
//! deserializing the JSON claims payload.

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

/// Default maximum decoded JSON claims payload size in bytes (`8 KiB`).
pub const DEFAULT_MAX_TOKEN_PAYLOAD_BYTES: usize = 8 * 1024;

/// Maximum permitted length in bytes for a signed token prefix.
pub const MAX_TOKEN_PREFIX_LEN: usize = 32;

const HMAC_SHA256_LEN: usize = 32;

/// Claims type that exposes an expiration timestamp in Unix epoch seconds.
pub trait ExpiringClaims {
    /// Returns the expiration timestamp (`exp`) in Unix epoch seconds.
    ///
    /// Tokens are valid while `now_epoch_secs < exp_epoch_secs` and expired when
    /// `now_epoch_secs >= exp_epoch_secs`.
    fn exp_epoch_secs(&self) -> i64;
}

/// Configuration error returned when constructing a [`SignedTokenCodec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum SignedTokenConfigError {
    /// Prefix is empty, exceeds [`MAX_TOKEN_PREFIX_LEN`], or contains characters outside `[A-Za-z0-9_-]`.
    #[error("token prefix must be 1..=32 ASCII alphanumeric, '-' or '_' characters")]
    InvalidPrefix,
    /// HMAC secret key is empty.
    #[error("token signing secret must not be empty")]
    EmptySecret,
    /// Configured maximum payload size is zero.
    #[error("maximum token payload size must be greater than zero")]
    InvalidMaxPayloadBytes,
}

impl From<SignedTokenConfigError> for svrkit_core::ApplicationError {
    fn from(err: SignedTokenConfigError) -> Self {
        Self::internal_with_source(err)
    }
}

/// Error returned when encoding or decoding a signed token.
///
/// Error variants and formatted messages never include the signing secret, raw token text, or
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
    /// Token does not consist of three non-empty dot-separated segments without whitespace/control chars.
    #[error("signed token does not match '<prefix>.<payload>.<mac>' format")]
    MalformedFormat,
    /// Token prefix segment does not match this codec's configured prefix.
    #[error("signed token prefix does not match expected prefix")]
    PrefixMismatch,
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
    /// Token expiration timestamp has been reached (`now_epoch_secs >= exp_epoch_secs`).
    #[error("signed token has expired")]
    Expired,
}

impl From<SignedTokenError> for svrkit_core::ApplicationError {
    fn from(err: SignedTokenError) -> Self {
        Self::unauthenticated("UNAUTHENTICATED", "Authentication required").with_source(err)
    }
}

/// Configurable-prefix HMAC-SHA256 codec for stateless signed JSON tokens.
///
/// The signing secret is redacted from [`fmt::Debug`] output and zeroized on drop.
#[derive(Clone)]
pub struct SignedTokenCodec {
    prefix: String,
    secret: Secret<Vec<u8>>,
    max_payload_bytes: usize,
}

impl SignedTokenCodec {
    /// Constructs a new codec with `prefix` (e.g. `"TOK1"`, `"SPT1"`) and non-empty HMAC `secret`.
    ///
    /// Uses [`DEFAULT_MAX_TOKEN_PAYLOAD_BYTES`] (`8 KiB`) as the initial payload bound.
    pub fn new(
        prefix: impl Into<String>,
        secret: impl Into<Vec<u8>>,
    ) -> Result<Self, SignedTokenConfigError> {
        let secret = Secret::new(secret.into());
        let prefix = validate_prefix(prefix.into())?;
        if secret.expose().is_empty() {
            return Err(SignedTokenConfigError::EmptySecret);
        }
        Ok(Self {
            prefix,
            secret,
            max_payload_bytes: DEFAULT_MAX_TOKEN_PAYLOAD_BYTES,
        })
    }

    /// Sets the maximum decoded JSON payload size in bytes enforced during both encoding and decoding.
    pub fn with_max_payload_bytes(
        mut self,
        max_payload_bytes: usize,
    ) -> Result<Self, SignedTokenConfigError> {
        if max_payload_bytes == 0 {
            return Err(SignedTokenConfigError::InvalidMaxPayloadBytes);
        }
        self.max_payload_bytes = max_payload_bytes;
        Ok(self)
    }

    /// Returns the configured token prefix.
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Returns the configured maximum decoded JSON payload size in bytes.
    #[must_use]
    pub const fn max_payload_bytes(&self) -> usize {
        self.max_payload_bytes
    }

    /// Returns the maximum valid encoded token length in bytes for this codec's prefix and
    /// `max_payload_bytes` bound.
    #[must_use]
    pub fn max_encoded_token_len(&self) -> usize {
        self.prefix
            .len()
            .saturating_add(1)
            .saturating_add(max_b64url_len(self.max_payload_bytes))
            .saturating_add(1)
            .saturating_add(BASE64URL_256BIT_LEN)
    }

    /// Serializes `claims` to JSON and signs `<prefix>.<base64url(json)>` with HMAC-SHA256.
    pub fn encode<T: Serialize>(&self, claims: &T) -> Result<String, SignedTokenError> {
        let payload_bytes = serde_json::to_vec(claims).map_err(|_| SignedTokenError::Serialize)?;
        if payload_bytes.len() > self.max_payload_bytes {
            return Err(SignedTokenError::PayloadTooLarge {
                max_bytes: self.max_payload_bytes,
            });
        }
        let payload_b64 = base64url_encode(&payload_bytes);
        let signing_input_len = self.prefix.len() + 1 + payload_b64.len();
        let mut out = String::with_capacity(signing_input_len + 1 + BASE64URL_256BIT_LEN);
        out.push_str(&self.prefix);
        out.push('.');
        out.push_str(&payload_b64);

        let mac = hmac_sha256(self.secret.expose(), out.as_bytes());
        let mac_b64 = base64url_encode(&mac);
        out.push('.');
        out.push_str(&mac_b64);
        Ok(out)
    }

    /// Verifies and decodes a token whose claims implement [`ExpiringClaims`] at explicit
    /// `now_epoch_secs`.
    pub fn decode<T: DeserializeOwned + ExpiringClaims>(
        &self,
        token: &str,
        now_epoch_secs: i64,
    ) -> Result<T, SignedTokenError> {
        self.decode_with_exp(token, now_epoch_secs, ExpiringClaims::exp_epoch_secs)
    }

    /// Verifies and decodes a token whose claims implement [`ExpiringClaims`] at an explicit
    /// typed [`EpochSecs`] timestamp.
    pub fn decode_at<T: DeserializeOwned + ExpiringClaims>(
        &self,
        token: &str,
        now: EpochSecs,
    ) -> Result<T, SignedTokenError> {
        self.decode(token, now.as_secs())
    }

    /// Verifies and decodes a token using an explicit expiration accessor `exp_epoch_secs` and
    /// caller-supplied `now_epoch_secs`.
    ///
    /// Verification order (fail-closed):
    /// 1. Encoded token byte bound (`max_encoded_token_len`)
    /// 2. Strict `<prefix>.<payload>.<mac>` syntax and prefix match
    /// 3. Encoded payload byte bound and canonical 256-bit Base64URL MAC decoding
    /// 4. Constant-time HMAC-SHA256 verification over `<prefix>.<payload>`
    /// 5. Canonical Base64URL payload decoding, decoded byte bound, and JSON deserialization
    /// 6. Explicit expiration check (`now_epoch_secs >= exp_epoch_secs` -> `Expired`)
    pub fn decode_with_exp<T: DeserializeOwned>(
        &self,
        token: &str,
        now_epoch_secs: i64,
        exp_epoch_secs: impl FnOnce(&T) -> i64,
    ) -> Result<T, SignedTokenError> {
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
        let (Some(prefix), Some(payload_b64), Some(mac_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(SignedTokenError::MalformedFormat);
        };
        if prefix.is_empty() || payload_b64.is_empty() || mac_b64.is_empty() {
            return Err(SignedTokenError::MalformedFormat);
        }
        if prefix != self.prefix {
            return Err(SignedTokenError::PrefixMismatch);
        }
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

        // Authenticate `<prefix>.<payload_b64>` before decoding or parsing untrusted payload bytes.
        let signing_input = token
            .get(..prefix.len() + 1 + payload_b64.len())
            .ok_or(SignedTokenError::MalformedFormat)?;
        let expected_mac = hmac_sha256(self.secret.expose(), signing_input.as_bytes());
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
        if now_epoch_secs >= exp_epoch_secs(&claims) {
            return Err(SignedTokenError::Expired);
        }
        Ok(claims)
    }
}

impl fmt::Debug for SignedTokenCodec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedTokenCodec")
            .field("prefix", &self.prefix)
            .field("max_payload_bytes", &self.max_payload_bytes)
            .field("secret", &"<redacted>")
            .finish()
    }
}

fn validate_prefix(prefix: String) -> Result<String, SignedTokenConfigError> {
    if prefix.is_empty()
        || prefix.len() > MAX_TOKEN_PREFIX_LEN
        || !prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SignedTokenConfigError::InvalidPrefix);
    }
    Ok(prefix)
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
        user_id: String,
        certified_club_ids: Vec<String>,
        managed_venue_ids: Vec<String>,
        exp_epoch_s: i64,
    }

    impl ExpiringClaims for SyntheticPrincipalClaims {
        fn exp_epoch_secs(&self) -> i64 {
            self.exp_epoch_s
        }
    }

    #[test]
    fn spt1_wire_format_interop_roundtrip_and_expiration_boundaries() {
        let secret = b"synthetic-spt1-signing-secret-key";
        let codec = SignedTokenCodec::new("SPT1", secret.to_vec()).unwrap();
        let claims = SyntheticPrincipalClaims {
            user_id: "u-org-001".to_owned(),
            certified_club_ids: vec!["club-0001".to_owned()],
            managed_venue_ids: vec!["venue-0001".to_owned()],
            exp_epoch_s: 2_000_000_000,
        };

        let token = codec.encode(&claims).unwrap();

        // Verify byte-for-byte wire compatibility with `SPT1.<b64url(json)>.<b64url(hmac)>`.
        let payload_b64 = base64url_encode(&serde_json::to_vec(&claims).unwrap());
        let signing_input = format!("SPT1.{payload_b64}");
        let expected_mac_b64 = base64url_encode(&hmac_sha256(secret, signing_input.as_bytes()));
        assert_eq!(token, format!("{signing_input}.{expected_mac_b64}"));

        // Half-open expiration boundary: valid at `exp - 1`, expired at `exp` and `exp + 1`.
        assert_eq!(
            codec
                .decode::<SyntheticPrincipalClaims>(&token, 1_999_999_999)
                .unwrap(),
            claims
        );
        assert_eq!(
            codec.decode::<SyntheticPrincipalClaims>(&token, 2_000_000_000),
            Err(SignedTokenError::Expired)
        );
        assert_eq!(
            codec.decode::<SyntheticPrincipalClaims>(&token, 2_000_000_001),
            Err(SignedTokenError::Expired)
        );
        assert_eq!(
            codec
                .decode_at::<SyntheticPrincipalClaims>(&token, EpochSecs::from_secs(1_999_999_999))
                .unwrap(),
            claims
        );
        assert_eq!(
            codec
                .decode_at::<SyntheticPrincipalClaims>(&token, EpochSecs::from_secs(2_000_000_000)),
            Err(SignedTokenError::Expired)
        );

        // Closure-based `decode_with_exp` works identically without trait bounds.
        let decoded = codec
            .decode_with_exp::<SyntheticPrincipalClaims>(&token, 1_900_000_000, |c| c.exp_epoch_s)
            .unwrap();
        assert_eq!(decoded, claims);

        // Extreme `i64::MAX` timestamp boundary remains half-open without overflow.
        let max_exp_claims = SyntheticPrincipalClaims {
            exp_epoch_s: i64::MAX,
            ..claims
        };
        let max_token = codec.encode(&max_exp_claims).unwrap();
        assert_eq!(
            codec
                .decode::<SyntheticPrincipalClaims>(&max_token, i64::MAX - 1)
                .unwrap(),
            max_exp_claims
        );
        assert_eq!(
            codec.decode::<SyntheticPrincipalClaims>(&max_token, i64::MAX),
            Err(SignedTokenError::Expired)
        );
    }

    #[test]
    fn prefix_is_bound_into_mac_and_payload_limit_is_enforced_strictly() {
        let secret = b"shared-signing-secret-material";
        let spt1 = SignedTokenCodec::new("SPT1", secret.to_vec()).unwrap();
        let spt2 = SignedTokenCodec::new("SPT2", secret.to_vec()).unwrap();

        let claims = SyntheticPrincipalClaims {
            user_id: "u-bound".to_owned(),
            certified_club_ids: Vec::new(),
            managed_venue_ids: Vec::new(),
            exp_epoch_s: 50_000,
        };
        let token = spt1.encode(&claims).unwrap();

        // Rewriting the prefix segment without re-signing must fail MAC verification under `SPT2`.
        let re_prefixed = format!("SPT2{}", &token[4..]);
        assert_eq!(
            spt2.decode::<SyntheticPrincipalClaims>(&re_prefixed, 1_000),
            Err(SignedTokenError::InvalidSignature)
        );

        // Exact payload byte bound: `exact_len` succeeds, `exact_len - 1` rejects on encode & decode.
        let serialized_len = serde_json::to_vec(&claims).unwrap().len();
        let exact_codec = SignedTokenCodec::new("SPT1", secret.to_vec())
            .unwrap()
            .with_max_payload_bytes(serialized_len)
            .unwrap();
        let strict_codec = SignedTokenCodec::new("SPT1", secret.to_vec())
            .unwrap()
            .with_max_payload_bytes(serialized_len - 1)
            .unwrap();

        let exact_tok = exact_codec.encode(&claims).unwrap();
        assert_eq!(
            exact_codec
                .decode::<SyntheticPrincipalClaims>(&exact_tok, 1_000)
                .unwrap(),
            claims
        );
        assert_eq!(
            strict_codec.encode(&claims),
            Err(SignedTokenError::PayloadTooLarge {
                max_bytes: serialized_len - 1,
            })
        );
        assert!(matches!(
            strict_codec.decode::<SyntheticPrincipalClaims>(&exact_tok, 1_000),
            Err(SignedTokenError::PayloadTooLarge { .. } | SignedTokenError::TokenTooLarge { .. })
        ));
    }

    #[test]
    fn rejects_malformed_mismatched_tampered_and_oversized_tokens_table() {
        let secret = b"synthetic-secret-alpha-0123456789";
        let codec = SignedTokenCodec::new("TOK1", secret.to_vec())
            .unwrap()
            .with_max_payload_bytes(128)
            .unwrap();
        let other_prefix = SignedTokenCodec::new("TOK2", secret.to_vec()).unwrap();
        let other_secret = SignedTokenCodec::new("TOK1", b"different-secret".to_vec()).unwrap();

        let claims = SyntheticPrincipalClaims {
            user_id: "u-1".to_owned(),
            certified_club_ids: Vec::new(),
            managed_venue_ids: Vec::new(),
            exp_epoch_s: 10_000,
        };
        let valid_token = codec.encode(&claims).unwrap();

        // Tamper one character in the payload segment.
        let mut tampered_payload = valid_token.clone();
        tampered_payload.replace_range(5..6, if &valid_token[5..6] == "A" { "B" } else { "A" });

        // Tamper one character in the MAC segment.
        let mut tampered_mac = valid_token.clone();
        let last_idx = tampered_mac.len() - 2;
        tampered_mac.replace_range(
            last_idx..last_idx + 1,
            if &valid_token[last_idx..last_idx + 1] == "A" {
                "B"
            } else {
                "A"
            },
        );

        // Validly sign non-Base64URL payload bytes to prove invalid payload encoding is caught.
        let bad_b64_signing_input = "TOK1.!!!not_base64!!!";
        let bad_b64_mac = base64url_encode(&hmac_sha256(secret, bad_b64_signing_input.as_bytes()));
        let bad_b64_token = format!("{bad_b64_signing_input}.{bad_b64_mac}");

        // Validly sign non-JSON payload bytes to prove invalid claims JSON is caught.
        let bad_json_b64 = base64url_encode(b"not valid json");
        let bad_json_input = format!("TOK1.{bad_json_b64}");
        let bad_json_mac = base64url_encode(&hmac_sha256(secret, bad_json_input.as_bytes()));
        let bad_json_token = format!("{bad_json_input}.{bad_json_mac}");

        // Validly sign a padded Base64 MAC of length 43 (non-canonical trailing bits: last char `_`).
        let non_canonical_mac = format!("{}___", "A".repeat(40));
        let non_canonical_mac_token = format!("TOK1.e30.{non_canonical_mac}");

        let wrong_prefix_token = other_prefix.encode(&claims).unwrap();
        let wrong_secret_token = other_secret.encode(&claims).unwrap();
        let padded_whitespace = format!(" {valid_token}");
        let oversized_token = format!(
            "TOK1.{}.{}",
            "A".repeat(codec.max_encoded_token_len()),
            "A".repeat(BASE64URL_256BIT_LEN)
        );

        let cases: &[(&str, SignedTokenError)] = &[
            ("", SignedTokenError::MalformedFormat),
            ("TOK1.onlytwo", SignedTokenError::MalformedFormat),
            ("TOK1.a.b.c", SignedTokenError::MalformedFormat),
            ("TOK1..AAAA", SignedTokenError::MalformedFormat),
            (".abc.def", SignedTokenError::MalformedFormat),
            (&padded_whitespace, SignedTokenError::MalformedFormat),
            (&wrong_prefix_token, SignedTokenError::PrefixMismatch),
            ("TOK1.e30.short", SignedTokenError::InvalidMacEncoding),
            (
                &non_canonical_mac_token,
                SignedTokenError::InvalidMacEncoding,
            ),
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
                .decode::<SyntheticPrincipalClaims>(input, 5_000)
                .unwrap_err();
            assert_eq!(
                err,
                expected,
                "unexpected error for input len {}",
                input.len()
            );

            // Errors must never leak the secret or raw token content.
            let rendered = format!("{err} / {err:?}");
            assert!(!rendered.contains("synthetic-secret-alpha"));
            assert!(!rendered.contains(&valid_token));
        }

        // Oversized payload is rejected during encoding as well.
        let huge_claims = SyntheticPrincipalClaims {
            user_id: "u".repeat(200),
            certified_club_ids: Vec::new(),
            managed_venue_ids: Vec::new(),
            exp_epoch_s: 10_000,
        };
        assert_eq!(
            codec.encode(&huge_claims),
            Err(SignedTokenError::PayloadTooLarge { max_bytes: 128 })
        );
    }

    #[test]
    fn config_validation_and_debug_redaction() {
        for bad_prefix in ["", "A.B", "A B", "A\nB", "A:B", &"P".repeat(33)] {
            assert_eq!(
                SignedTokenCodec::new(bad_prefix, b"secret".to_vec()).unwrap_err(),
                SignedTokenConfigError::InvalidPrefix
            );
        }
        assert_eq!(
            SignedTokenCodec::new("TOK1", Vec::new()).unwrap_err(),
            SignedTokenConfigError::EmptySecret
        );
        assert_eq!(
            SignedTokenCodec::new("TOK1", b"secret".to_vec())
                .unwrap()
                .with_max_payload_bytes(0)
                .unwrap_err(),
            SignedTokenConfigError::InvalidMaxPayloadBytes
        );

        let codec = SignedTokenCodec::new("TOK1", b"top-secret-hmac-key-value".to_vec()).unwrap();
        let debug = format!("{codec:?}");
        assert!(debug.contains("TOK1"));
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("top-secret-hmac-key-value"));
    }
}
