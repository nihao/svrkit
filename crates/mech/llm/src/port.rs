//! Pure, zero-I/O LLM wire-protocol codec port ([`LlmWireCodec`], [`LlmStreamDecoder`]) and
//! credential acquisition port ([`TokenProvider`], [`StaticBearerToken`]).

use std::fmt;

use svrkit_core::{ApplicationError, BoxFuture, ErrorKind, SecretString};

pub use crate::codec::{
    LlmStreamDecoder, LlmWireCodec, PreparedProviderRequest, ProviderAuthScheme,
};

/// Sanitized error returned by [`TokenProvider`] implementations.
///
/// Never echoes credentials, OAuth refresh tokens, or raw upstream response bodies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TokenProviderError {
    #[error("failed to acquire upstream access token: {reason}")]
    AcquisitionFailed { reason: &'static str },
    #[error("upstream access token acquisition cancelled")]
    Cancelled,
}

impl TokenProviderError {
    /// Constructs an [`Self::AcquisitionFailed`] error with a static, non-secret diagnostic reason.
    #[must_use]
    pub const fn acquisition_failed(reason: &'static str) -> Self {
        Self::AcquisitionFailed { reason }
    }
}

impl From<TokenProviderError> for ApplicationError {
    fn from(err: TokenProviderError) -> Self {
        match &err {
            TokenProviderError::Cancelled => Self::new(
                ErrorKind::Unavailable,
                "LLM_TOKEN_CANCELLED",
                "Upstream LLM token acquisition cancelled",
            )
            .with_source(err),
            TokenProviderError::AcquisitionFailed { .. } => Self::new(
                ErrorKind::BadGateway,
                "LLM_TOKEN_ERROR",
                "Failed to acquire upstream LLM access token",
            )
            .with_source(err),
        }
    }
}

/// Asynchronous upstream credential/access-token provider for [`crate::LlmClient`].
///
/// Allows Vertex AI, OAuth 2.0 client-credentials gateways, and workload-identity federations to
/// refresh short-lived bearer tokens dynamically without recreating [`crate::LlmClient`].
pub trait TokenProvider: fmt::Debug + Send + Sync {
    /// Returns a currently valid [`SecretString`] credential for the next outbound request.
    fn get_token(&self) -> BoxFuture<'_, Result<SecretString, TokenProviderError>>;

    /// Hints that `stale` was rejected by upstream (e.g. `401 Unauthorized`) so dynamic caches
    /// can evict it via compare-and-swap before the next request or pre-first-token retry.
    fn invalidate(&self, _stale: &SecretString) -> BoxFuture<'_, ()> {
        Box::pin(std::future::ready(()))
    }
}

/// Static API-key or bearer-token [`TokenProvider`] wrapping a redacted [`SecretString`].
#[derive(Clone)]
pub struct StaticBearerToken {
    token: SecretString,
}

impl StaticBearerToken {
    /// Creates a [`StaticBearerToken`] from a redacted [`SecretString`].
    #[must_use]
    pub const fn new(token: SecretString) -> Self {
        Self { token }
    }
}

impl From<SecretString> for StaticBearerToken {
    fn from(token: SecretString) -> Self {
        Self::new(token)
    }
}

impl fmt::Debug for StaticBearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticBearerToken")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl TokenProvider for StaticBearerToken {
    fn get_token(&self) -> BoxFuture<'_, Result<SecretString, TokenProviderError>> {
        let token = self.token.clone();
        Box::pin(std::future::ready(Ok(token)))
    }
}
