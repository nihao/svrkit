//! Strongly-typed actor identifier and upstream authentication provenance.

use core::borrow::Borrow;
use core::fmt;
use core::str::FromStr;

use thiserror::Error;

use crate::is_valid_token;

/// Maximum UTF-8 byte length permitted for a [`PrincipalId`].
pub const MAX_PRINCIPAL_ID_LEN: usize = 128;

/// Validation error returned when parsing a [`PrincipalId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum PrincipalIdError {
    /// Identifier is empty.
    #[error("principal identifier must not be empty")]
    Empty,
    /// Identifier exceeds [`MAX_PRINCIPAL_ID_LEN`] bytes.
    #[error("principal identifier length {len} exceeds maximum {max} bytes")]
    TooLong { len: usize, max: usize },
    /// Identifier contains leading/trailing whitespace or control characters.
    #[error("principal identifier contains disallowed whitespace or control characters")]
    InvalidCharacters,
}

/// Exact validated principal identifier (rejects surrounding whitespace rather than trimming).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrincipalId(String);

impl PrincipalId {
    /// Validates `raw` strictly without trimming.
    pub fn parse(raw: &str) -> Result<Self, PrincipalIdError> {
        if raw.is_empty() {
            return Err(PrincipalIdError::Empty);
        }
        if raw.len() > MAX_PRINCIPAL_ID_LEN {
            return Err(PrincipalIdError::TooLong {
                len: raw.len(),
                max: MAX_PRINCIPAL_ID_LEN,
            });
        }
        if !is_valid_token(raw) {
            return Err(PrincipalIdError::InvalidCharacters);
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrows the underlying identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PrincipalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for PrincipalId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for PrincipalId {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl FromStr for PrincipalId {
    type Err = PrincipalIdError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for PrincipalId {
    type Error = PrincipalIdError;
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

/// Actor classification recorded by the identity store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PrincipalKind {
    User,
    Service,
    Client,
}

/// Upstream verification mechanism that established a [`Principal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PrincipalSource {
    OpaqueSession,
    SignedToken,
    OAuthToken,
    PasswordExchange,
    ServiceAssertion,
}

/// Authenticated actor identity and provenance (intentionally non-deserializable).
///
/// # Trust Boundary
///
/// Construct a [`Principal`] only from upstream-verified credentials or authoritative server-side
/// session/account state — never directly from untrusted client input.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Principal {
    pub id: PrincipalId,
    pub kind: PrincipalKind,
    pub source: PrincipalSource,
}

impl Principal {
    /// Constructs a [`Principal`] from already-verified identity facts.
    #[must_use]
    pub const fn new(id: PrincipalId, kind: PrincipalKind, source: PrincipalSource) -> Self {
        Self { id, kind, source }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principal_id_rejects_trimming_control_and_overlong() {
        let id = PrincipalId::parse("acct-100").expect("valid");
        let p = Principal::new(
            id.clone(),
            PrincipalKind::User,
            PrincipalSource::OpaqueSession,
        );
        assert_eq!(p.id, id);
        let bad = [
            ("", PrincipalIdError::Empty),
            (" acct-100", PrincipalIdError::InvalidCharacters),
            ("acct-100 ", PrincipalIdError::InvalidCharacters),
            ("acct\n100", PrincipalIdError::InvalidCharacters),
        ];
        for (raw, err) in bad {
            assert_eq!(PrincipalId::parse(raw), Err(err));
        }
        assert!(matches!(
            PrincipalId::parse(&"x".repeat(MAX_PRINCIPAL_ID_LEN + 1)),
            Err(PrincipalIdError::TooLong { .. })
        ));
    }
}
