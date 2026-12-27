//! Pure session-bound CSRF token derivation and constant-time verification.
//!
//! Supports two deterministic, zero-I/O derivation schemes:
//! - [`CsrfPolicy::sha256_domain`]: unkeyed domain-separated SHA-256 over a high-entropy
//!   256-bit (43-character unpadded Base64URL) session binding cookie, producing
//!   `base64url(SHA-256("{domain}:{session_binding}"))`.
//! - [`CsrfPolicy::hmac_sha256`]: keyed HMAC-SHA256 bound to an arbitrary non-empty session
//!   identifier, producing `base64url(HMAC-SHA256(secret, "{domain}:{session_binding}"))`.

use std::fmt;

use svrkit_core::Secret;
use svrkit_core::crypto::{base64url_encode, constant_time_eq, hmac_sha256_slices, sha256_slices};
use thiserror::Error;

/// Character length of an unpadded Base64URL-encoded 256-bit (32-byte) token or digest.
pub const BASE64URL_256BIT_LEN: usize = 43;

/// Maximum permitted length in bytes for a CSRF domain separator.
pub const MAX_CSRF_DOMAIN_LEN: usize = 128;

/// Maximum permitted length in bytes for a generic non-empty session binding value.
pub const MAX_CSRF_BINDING_LEN: usize = 1_024;

/// Validation rule applied to the session binding value before deriving or verifying a CSRF token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CsrfBindingFormat {
    /// Requires a 43-character unpadded Base64URL token (`[A-Za-z0-9_-]{43}`), suitable for
    /// 256-bit opaque session cookies.
    Base64Url256Bit,
    /// Requires a non-empty, trimmed string without ASCII control characters (up to
    /// [`MAX_CSRF_BINDING_LEN`] bytes), suitable for keyed HMAC binding to session IDs.
    NonEmpty,
}

/// Configuration error returned when constructing a [`CsrfPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum CsrfConfigError {
    /// Domain separator is empty, too long, ends with `:`, or contains whitespace/control/non-ASCII bytes.
    #[error(
        "CSRF domain separator must be 1..=128 printable ASCII bytes without whitespace, control characters, or trailing ':'"
    )]
    InvalidDomain,
    /// HMAC secret key is empty.
    #[error("CSRF HMAC secret must not be empty")]
    EmptySecret,
}

/// Verification or derivation failure for session-bound CSRF tokens.
///
/// Error messages never include secrets, session cookies, or raw CSRF tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum CsrfError {
    /// Session cookie or binding identifier is missing or violates the configured format.
    #[error("session binding is missing or malformed")]
    InvalidSessionBinding,
    /// Presented CSRF token is missing, malformed, or does not match the derived token.
    #[error("CSRF token is missing or mismatched")]
    InvalidToken,
}

#[derive(Clone)]
enum CsrfScheme {
    Sha256Domain,
    HmacSha256 { secret: Secret<Vec<u8>> },
}

impl PartialEq for CsrfScheme {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Sha256Domain, Self::Sha256Domain) => true,
            (Self::HmacSha256 { secret: a }, Self::HmacSha256 { secret: b }) => {
                constant_time_eq(a.expose(), b.expose())
            }
            _ => false,
        }
    }
}

impl Eq for CsrfScheme {}

/// Data policy defining how session-bound CSRF tokens are derived and verified.
///
/// The secret (when using [`CsrfPolicy::hmac_sha256`]) is redacted from [`fmt::Debug`] output
/// and zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct CsrfPolicy {
    domain: String,
    scheme: CsrfScheme,
    binding_format: CsrfBindingFormat,
}

impl CsrfPolicy {
    /// Creates a domain-separated SHA-256 policy computing
    /// `base64url(SHA-256("{domain}:{session_binding}"))`.
    ///
    /// Defaults to [`CsrfBindingFormat::Base64Url256Bit`] because unkeyed hashing is only
    /// secure when the session binding itself carries high cryptographic entropy (256 bits).
    pub fn sha256_domain(domain: impl Into<String>) -> Result<Self, CsrfConfigError> {
        let domain = validate_domain(domain.into())?;
        Ok(Self {
            domain,
            scheme: CsrfScheme::Sha256Domain,
            binding_format: CsrfBindingFormat::Base64Url256Bit,
        })
    }

    /// Creates a keyed HMAC-SHA256 policy computing
    /// `base64url(HMAC-SHA256(secret, "{domain}:{session_binding}"))`.
    ///
    /// Defaults to [`CsrfBindingFormat::NonEmpty`]; callers should supply at least 32 bytes of
    /// secret key entropy in production.
    pub fn hmac_sha256(
        domain: impl Into<String>,
        secret: impl Into<Vec<u8>>,
    ) -> Result<Self, CsrfConfigError> {
        let secret = Secret::new(secret.into());
        let domain = validate_domain(domain.into())?;
        if secret.expose().is_empty() {
            return Err(CsrfConfigError::EmptySecret);
        }
        Ok(Self {
            domain,
            scheme: CsrfScheme::HmacSha256 { secret },
            binding_format: CsrfBindingFormat::NonEmpty,
        })
    }

    /// Overrides the session-binding validation format enforced prior to derivation/verification.
    #[must_use]
    pub const fn with_binding_format(mut self, format: CsrfBindingFormat) -> Self {
        self.binding_format = format;
        self
    }

    /// Returns the configured domain separator string.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Returns the configured session-binding validation format.
    #[must_use]
    pub const fn binding_format(&self) -> CsrfBindingFormat {
        self.binding_format
    }

    /// Convenience wrapper calling [`derive_csrf_token`].
    pub fn derive(&self, session_binding: &str) -> Result<String, CsrfError> {
        derive_csrf_token(self, session_binding)
    }

    /// Convenience wrapper calling [`verify_csrf_token`].
    pub fn verify(&self, session_binding: &str, presented_token: &str) -> Result<(), CsrfError> {
        verify_csrf_token(self, session_binding, presented_token)
    }
}

impl fmt::Debug for CsrfPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("CsrfPolicy");
        s.field("domain", &self.domain)
            .field("binding_format", &self.binding_format);
        match &self.scheme {
            CsrfScheme::Sha256Domain => s.field("scheme", &"sha256_domain"),
            CsrfScheme::HmacSha256 { .. } => s
                .field("scheme", &"hmac_sha256")
                .field("secret", &"<redacted>"),
        };
        s.finish()
    }
}

/// Returns `true` when `value` is a 43-character unpadded Base64URL string (`[A-Za-z0-9_-]{43}`),
/// matching the encoded representation of a 256-bit random session cookie or digest.
#[must_use]
pub fn is_base64url_256bit_token(value: &str) -> bool {
    value.len() == BASE64URL_256BIT_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Derives a 43-character unpadded Base64URL CSRF token deterministically bound to
/// `session_binding` under `policy`.
pub fn derive_csrf_token(policy: &CsrfPolicy, session_binding: &str) -> Result<String, CsrfError> {
    validate_session_binding(policy.binding_format, session_binding)?;

    let parts: [&[u8]; 3] = [policy.domain.as_bytes(), b":", session_binding.as_bytes()];
    let digest = match &policy.scheme {
        CsrfScheme::Sha256Domain => sha256_slices(&parts),
        CsrfScheme::HmacSha256 { secret } => hmac_sha256_slices(secret.expose(), &parts),
    };
    Ok(base64url_encode(&digest))
}

/// Verifies `presented_token` against the CSRF token derived for `session_binding` under `policy`
/// using constant-time byte comparison.
pub fn verify_csrf_token(
    policy: &CsrfPolicy,
    session_binding: &str,
    presented_token: &str,
) -> Result<(), CsrfError> {
    let expected = derive_csrf_token(policy, session_binding)?;
    if presented_token.len() != BASE64URL_256BIT_LEN {
        return Err(CsrfError::InvalidToken);
    }
    if !constant_time_eq(expected.as_bytes(), presented_token.as_bytes()) {
        return Err(CsrfError::InvalidToken);
    }
    Ok(())
}

fn validate_domain(domain: String) -> Result<String, CsrfConfigError> {
    if domain.is_empty()
        || domain.len() > MAX_CSRF_DOMAIN_LEN
        || domain.ends_with(':')
        || !domain.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(CsrfConfigError::InvalidDomain);
    }
    Ok(domain)
}

fn validate_session_binding(
    format: CsrfBindingFormat,
    session_binding: &str,
) -> Result<(), CsrfError> {
    let valid = match format {
        CsrfBindingFormat::Base64Url256Bit => is_base64url_256bit_token(session_binding),
        CsrfBindingFormat::NonEmpty => {
            !session_binding.is_empty()
                && session_binding.len() <= MAX_CSRF_BINDING_LEN
                && session_binding.trim() == session_binding
                && !session_binding.bytes().any(|b| b.is_ascii_control())
        }
    };
    if !valid {
        return Err(CsrfError::InvalidSessionBinding);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use svrkit_core::crypto::sha256;

    use super::*;

    const SYNTHETIC_COOKIE_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const SYNTHETIC_COOKIE_B: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

    #[test]
    fn sha256_domain_derivation_matches_expected_protocol_and_verifies() {
        let policy = CsrfPolicy::sha256_domain("tplatform:web:csrf:v1").unwrap();
        let token = derive_csrf_token(&policy, SYNTHETIC_COOKIE_A).unwrap();
        assert_eq!(token.len(), BASE64URL_256BIT_LEN);
        assert!(is_base64url_256bit_token(&token));

        // Independent reference calculation of `base64url(sha256("tplatform:web:csrf:v1:<cookie>"))`.
        let expected_raw = sha256(format!("tplatform:web:csrf:v1:{SYNTHETIC_COOKIE_A}").as_bytes());
        assert_eq!(token, base64url_encode(&expected_raw));

        assert_eq!(
            verify_csrf_token(&policy, SYNTHETIC_COOKIE_A, &token),
            Ok(())
        );
        assert_eq!(policy.verify(SYNTHETIC_COOKIE_A, &token), Ok(()));
    }

    #[test]
    fn hmac_sha256_scheme_binds_session_id_and_domain_and_redacts_secret() {
        let secret = b"synthetic-csrf-hmac-secret-32-bytes!!";
        let policy = CsrfPolicy::hmac_sha256("app:web:csrf:v1", secret.to_vec()).unwrap();
        let other_domain = CsrfPolicy::hmac_sha256("app:admin:csrf:v1", secret.to_vec()).unwrap();
        let other_secret =
            CsrfPolicy::hmac_sha256("app:web:csrf:v1", b"different-secret-value".to_vec()).unwrap();

        let token =
            derive_csrf_token(&policy, "sess-01950000-0000-7000-8000-000000000001").unwrap();
        assert_eq!(token.len(), BASE64URL_256BIT_LEN);
        assert_eq!(
            verify_csrf_token(&policy, "sess-01950000-0000-7000-8000-000000000001", &token),
            Ok(())
        );

        // Cross-session, cross-domain, and cross-secret verification must fail.
        assert_eq!(
            verify_csrf_token(&policy, "sess-01950000-0000-7000-8000-000000000002", &token),
            Err(CsrfError::InvalidToken)
        );
        assert_eq!(
            verify_csrf_token(
                &other_domain,
                "sess-01950000-0000-7000-8000-000000000001",
                &token
            ),
            Err(CsrfError::InvalidToken)
        );
        assert_eq!(
            verify_csrf_token(
                &other_secret,
                "sess-01950000-0000-7000-8000-000000000001",
                &token
            ),
            Err(CsrfError::InvalidToken)
        );

        let debug_text = format!("{policy:?}");
        assert!(debug_text.contains("<redacted>"));
        assert!(!debug_text.contains("synthetic-csrf-hmac-secret"));
    }

    #[test]
    fn rejects_invalid_config_bindings_and_tampered_tokens_table() {
        for bad_domain in [
            "",
            " ",
            "app:csrf:v1:",
            "app csrf",
            "app\ncsr",
            &"a".repeat(129),
        ] {
            assert_eq!(
                CsrfPolicy::sha256_domain(bad_domain),
                Err(CsrfConfigError::InvalidDomain),
                "domain {bad_domain:?} must be rejected"
            );
        }
        assert_eq!(
            CsrfPolicy::hmac_sha256("app:csrf:v1", Vec::new()),
            Err(CsrfConfigError::EmptySecret)
        );

        let sha_policy = CsrfPolicy::sha256_domain("app:web:csrf:v1").unwrap();
        let valid_token = derive_csrf_token(&sha_policy, SYNTHETIC_COOKIE_A).unwrap();

        let mut flipped = valid_token.clone();
        flipped.replace_range(
            0..1,
            if valid_token.starts_with('a') {
                "b"
            } else {
                "a"
            },
        );

        let cases: &[(&str, &str, CsrfError)] = &[
            ("", &valid_token, CsrfError::InvalidSessionBinding),
            ("short", &valid_token, CsrfError::InvalidSessionBinding),
            (
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA+",
                &valid_token,
                CsrfError::InvalidSessionBinding,
            ),
            (SYNTHETIC_COOKIE_A, "", CsrfError::InvalidToken),
            (SYNTHETIC_COOKIE_A, "short-token", CsrfError::InvalidToken),
            (SYNTHETIC_COOKIE_A, &flipped, CsrfError::InvalidToken),
            (SYNTHETIC_COOKIE_B, &valid_token, CsrfError::InvalidToken),
        ];

        for &(binding, token, expected_err) in cases {
            let err = verify_csrf_token(&sha_policy, binding, token).unwrap_err();
            assert_eq!(err, expected_err);
            let msg = format!("{err} / {err:?}");
            assert!(!msg.contains(SYNTHETIC_COOKIE_A));
            assert!(!msg.contains(&valid_token));
        }
    }

    #[test]
    fn non_empty_binding_rejects_whitespace_padding_controls_and_oversized() {
        let policy = CsrfPolicy::hmac_sha256("app:web:csrf:v1", b"key-material".to_vec()).unwrap();
        let oversized = "s".repeat(MAX_CSRF_BINDING_LEN + 1);
        for bad in [
            "", " ", " sess", "sess ", "sess\nid", "sess\0id", &oversized,
        ] {
            assert_eq!(
                derive_csrf_token(&policy, bad),
                Err(CsrfError::InvalidSessionBinding),
                "binding {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn base64url_256bit_token_validator_and_hmac_format_override() {
        assert!(is_base64url_256bit_token(SYNTHETIC_COOKIE_A));
        assert!(!is_base64url_256bit_token(&SYNTHETIC_COOKIE_A[..42]));
        assert!(!is_base64url_256bit_token(&format!(
            "{SYNTHETIC_COOKIE_A}A"
        )));
        assert!(!is_base64url_256bit_token(&format!(
            "{}=",
            &SYNTHETIC_COOKIE_A[..42]
        )));

        let strict_hmac = CsrfPolicy::hmac_sha256("app:web:csrf:v1", b"key-bytes".to_vec())
            .unwrap()
            .with_binding_format(CsrfBindingFormat::Base64Url256Bit);
        assert_eq!(
            strict_hmac.derive("short-session-id"),
            Err(CsrfError::InvalidSessionBinding)
        );
        let tok = strict_hmac.derive(SYNTHETIC_COOKIE_A).unwrap();
        assert_eq!(strict_hmac.verify(SYNTHETIC_COOKIE_A, &tok), Ok(()));
    }
}
