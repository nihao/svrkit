//! Adapter bridging any [`svrkit_axum::auth::Authenticator`] into MCP gateway's
//! [`BearerVerifier`] so HTTP routes and MCP endpoints share a single authentication backend.

use std::fmt;

use axum::http::{HeaderValue, Request, StatusCode, header};
use svrkit_axum::auth::Authenticator;

use crate::gateway::{
    BearerAuthError, BearerVerificationRequest, BearerVerifier, VerifiedBearerPrincipal,
};

/// Adapter bridging any [`svrkit_axum::auth::Authenticator`] into MCP gateway's
/// [`BearerVerifier`].
pub struct AuthenticatorBearerVerifier<A, F> {
    authenticator: A,
    map_claims: F,
}

impl<A, F> fmt::Debug for AuthenticatorBearerVerifier<A, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticatorBearerVerifier")
            .finish_non_exhaustive()
    }
}

impl<A, F> AuthenticatorBearerVerifier<A, F>
where
    A: Authenticator,
    F: Fn(A::Claims) -> VerifiedBearerPrincipal + Send + Sync + 'static,
{
    /// Wraps `authenticator` and maps verified `A::Claims` into a [`VerifiedBearerPrincipal`].
    #[must_use]
    pub const fn new(authenticator: A, map_claims: F) -> Self {
        Self {
            authenticator,
            map_claims,
        }
    }
}

impl<A, F> BearerVerifier for AuthenticatorBearerVerifier<A, F>
where
    A: Authenticator,
    F: Fn(A::Claims) -> VerifiedBearerPrincipal + Send + Sync + 'static,
{
    async fn verify<'a>(
        &'a self,
        request: BearerVerificationRequest<'a>,
    ) -> Result<VerifiedBearerPrincipal, BearerAuthError> {
        let Ok(auth_val) = HeaderValue::from_str(&format!("Bearer {}", request.token())) else {
            return Err(BearerAuthError::invalid_token("invalid bearer header"));
        };
        let Ok(req) = Request::builder()
            .method(request.method().clone())
            .uri(request.path())
            .header(header::AUTHORIZATION, auth_val)
            .body(())
        else {
            return Err(BearerAuthError::Internal);
        };
        let (parts, ()) = req.into_parts();
        match self.authenticator.authenticate(&parts).await {
            Ok(claims) => Ok((self.map_claims)(claims)),
            Err(api_err) => match api_err.status() {
                StatusCode::FORBIDDEN => Err(BearerAuthError::forbidden("access denied")),
                StatusCode::SERVICE_UNAVAILABLE => Err(BearerAuthError::ServiceUnavailable),
                status if status.is_server_error() => Err(BearerAuthError::Internal),
                _ => Err(BearerAuthError::invalid_token("invalid bearer token")),
            },
        }
    }
}
