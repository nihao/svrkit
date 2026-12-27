//! Strongly-typed actor identifier and upstream authentication provenance.
//!
//! [`PrincipalId`], [`PrincipalIdError`], [`MAX_PRINCIPAL_ID_LEN`], and [`PrincipalKind`] are
//! defined in [`svrkit_core::principal`] and re-exported here.

use serde::{Deserialize, Serialize};

#[cfg(any(feature = "access", feature = "identity"))]
pub(crate) use svrkit_core::is_valid_visible_token as is_valid_token;
pub use svrkit_core::principal::{
    MAX_PRINCIPAL_ID_LEN, PrincipalId, PrincipalIdError, PrincipalKind,
};

/// Upstream verification mechanism that established a [`Principal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PrincipalSource {
    OpaqueSession,
    SignedToken,
    #[serde(rename = "oauth_token")]
    OAuthToken,
    PasswordExchange,
    ServiceAssertion,
}

impl PrincipalSource {
    /// Returns the stable canonical `snake_case` representation of this authentication source.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpaqueSession => "opaque_session",
            Self::SignedToken => "signed_token",
            Self::OAuthToken => "oauth_token",
            Self::PasswordExchange => "password_exchange",
            Self::ServiceAssertion => "service_assertion",
        }
    }

    /// Parses a canonical `snake_case` authentication source string.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "opaque_session" => Some(Self::OpaqueSession),
            "signed_token" => Some(Self::SignedToken),
            "oauth_token" => Some(Self::OAuthToken),
            "password_exchange" => Some(Self::PasswordExchange),
            "service_assertion" => Some(Self::ServiceAssertion),
            _ => None,
        }
    }
}

/// Authenticated actor identity and provenance (intentionally non-deserializable).
///
/// # Trust Boundary
///
/// Construct a [`Principal`] only from upstream-verified credentials or authoritative server-side
/// session/account state — never directly from untrusted client input.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Principal {
    id: PrincipalId,
    kind: PrincipalKind,
    source: PrincipalSource,
}

impl Principal {
    /// Constructs a [`Principal`] from already-verified identity facts.
    #[must_use]
    pub const fn new(id: PrincipalId, kind: PrincipalKind, source: PrincipalSource) -> Self {
        Self { id, kind, source }
    }

    /// Borrows the strongly typed [`PrincipalId`].
    #[must_use]
    pub const fn id(&self) -> &PrincipalId {
        &self.id
    }

    /// Returns the [`PrincipalKind`].
    #[must_use]
    pub const fn kind(&self) -> PrincipalKind {
        self.kind
    }

    /// Returns the upstream [`PrincipalSource`].
    #[must_use]
    pub const fn source(&self) -> PrincipalSource {
        self.source
    }

    /// Consumes this [`Principal`] and returns its [`PrincipalId`].
    #[must_use]
    pub fn into_id(self) -> PrincipalId {
        self.id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principal_id_and_source_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
        let id = PrincipalId::parse("acct-100")?;
        let p = Principal::new(
            id.clone(),
            PrincipalKind::User,
            PrincipalSource::OpaqueSession,
        );
        assert_eq!(p.id(), &id);
        assert_eq!(p.kind(), PrincipalKind::User);
        assert_eq!(p.source(), PrincipalSource::OpaqueSession);

        for source in [
            PrincipalSource::OpaqueSession,
            PrincipalSource::SignedToken,
            PrincipalSource::OAuthToken,
            PrincipalSource::PasswordExchange,
            PrincipalSource::ServiceAssertion,
        ] {
            assert_eq!(PrincipalSource::parse(source.as_str()), Some(source));
            let json = serde_json::to_string(&source)?;
            assert_eq!(json, format!("\"{}\"", source.as_str()));
            assert_eq!(serde_json::from_str::<PrincipalSource>(&json)?, source);
        }
        assert_eq!(PrincipalSource::parse("OpaqueSession"), None);
        Ok(())
    }
}
