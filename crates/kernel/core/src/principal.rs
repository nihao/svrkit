//! Strongly-typed actor identifier ([`PrincipalId`]) and actor classification ([`PrincipalKind`]).

use core::borrow::Borrow;
use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::error::ApplicationError;
use crate::id::is_valid_visible_token;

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
    /// Identifier contains leading/trailing whitespace, control characters, or non-ASCII bytes.
    #[error("principal identifier contains disallowed whitespace or control characters")]
    InvalidCharacters,
}

impl From<PrincipalIdError> for ApplicationError {
    fn from(err: PrincipalIdError) -> Self {
        Self::bad_request("INVALID_PRINCIPAL_ID", "Invalid principal identifier")
            .with_detail(err.to_string())
    }
}

/// Exact validated principal identifier (rejects surrounding whitespace and control characters).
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
        if !is_valid_visible_token(raw) {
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

impl TryFrom<String> for PrincipalId {
    type Error = PrincipalIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)?;
        Ok(Self(value))
    }
}

impl Serialize for PrincipalId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for PrincipalId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::try_from(raw).map_err(serde::de::Error::custom)
    }
}

/// Actor classification recorded by identity and audit boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PrincipalKind {
    User,
    Service,
    Client,
}

impl PrincipalKind {
    /// Returns the stable canonical lowercase representation of this principal kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Service => "service",
            Self::Client => "client",
        }
    }

    /// Parses a canonical lowercase principal kind string.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "user" => Some(Self::User),
            "service" => Some(Self::Service),
            "client" => Some(Self::Client),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principal_id_and_kind_enforce_strict_invariants() {
        let id = PrincipalId::parse("acct-100").expect("valid");
        assert_eq!(id.as_str(), "acct-100");
        assert_eq!(PrincipalId::parse(""), Err(PrincipalIdError::Empty));
        assert_eq!(
            PrincipalId::parse(" acct-100"),
            Err(PrincipalIdError::InvalidCharacters)
        );
        assert_eq!(
            PrincipalId::parse("acct\n100"),
            Err(PrincipalIdError::InvalidCharacters)
        );
        assert!(matches!(
            PrincipalId::parse(&"x".repeat(MAX_PRINCIPAL_ID_LEN + 1)),
            Err(PrincipalIdError::TooLong { .. })
        ));
        assert_eq!(PrincipalKind::parse("user"), Some(PrincipalKind::User));
        assert_eq!(PrincipalKind::parse("USER"), None);
    }
}
