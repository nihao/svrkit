//! Framework-agnostic, static-generic Tower authentication middleware for `svrkit-iam`.
//!
//! [`AuthenticateLayer<A, F>`] authenticates incoming `http::Request`s using a statically
//! dispatched [`IdentityAuthenticator`] `A` (zero per-request heap allocation or vtable
//! dispatch for the authenticator), evaluates the returned fact via
//! [`crate::identity::evaluate_identity`], injects
//! [`crate::identity::VerifiedIdentity`] into request
//! extensions on success, and delegates rejections to `F` without depending on Axum.

#[cfg(feature = "identity")]
use std::borrow::Cow;
#[cfg(feature = "identity")]
use std::fmt;
#[cfg(feature = "identity")]
use std::future::Future;
#[cfg(feature = "identity")]
use std::pin::Pin;
#[cfg(feature = "identity")]
use std::sync::Arc;
#[cfg(feature = "identity")]
use std::task::{Context, Poll};

#[cfg(feature = "identity")]
use http::{Extensions, HeaderMap, Request};
#[cfg(feature = "identity")]
use svrkit_core::EpochMs;
#[cfg(feature = "identity")]
use svrkit_runtime::clock::EpochClock;
#[cfg(feature = "identity")]
use tower::{Layer, Service};

#[cfg(feature = "identity")]
use crate::credential::{ExpiringClaims, SignedTokenCodec, hash_opaque_token};
#[cfg(feature = "identity")]
use crate::identity::{
    AccessSessionRecord, IdentityBinding, IdentityFact, IdentityRejectReason, evaluate_identity,
};
#[cfg(feature = "identity")]
use crate::port::{IamStoreError, SessionStore};
#[cfg(feature = "identity")]
use crate::principal::{PrincipalKind, PrincipalSource};

/// Owned deployment context binding `(issuer, application, environment)` for middleware
/// configuration and async authenticator outputs.
#[cfg(feature = "identity")]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OwnedIdentityBinding {
    pub issuer: String,
    pub application: String,
    pub environment: String,
}

#[cfg(feature = "identity")]
impl OwnedIdentityBinding {
    /// Creates a new [`OwnedIdentityBinding`].
    #[must_use]
    pub fn new(
        issuer: impl Into<String>,
        application: impl Into<String>,
        environment: impl Into<String>,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            application: application.into(),
            environment: environment.into(),
        }
    }

    /// Borrows this binding as an [`IdentityBinding`].
    #[must_use]
    pub fn as_binding(&self) -> IdentityBinding<'_> {
        IdentityBinding::new(&self.issuer, &self.application, &self.environment)
    }
}

/// Owned upstream-verified identity and session snapshot returned by an
/// [`IdentityAuthenticator`] and evaluated by [`evaluate_identity`].
#[cfg(feature = "identity")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedIdentityFact {
    pub session: Option<AccessSessionRecord>,
    pub binding: OwnedIdentityBinding,
    pub principal_kind: PrincipalKind,
    pub source: PrincipalSource,
    pub revocation_watermark: Option<EpochMs>,
}

#[cfg(feature = "identity")]
impl OwnedIdentityFact {
    /// Borrows this owned snapshot as an [`IdentityFact`].
    #[must_use]
    pub fn as_fact(&self) -> IdentityFact<'_> {
        IdentityFact::new(
            self.session.as_ref(),
            self.binding.as_binding(),
            self.principal_kind,
            self.source,
        )
        .with_revocation_watermark(self.revocation_watermark)
    }
}

/// Outcome returned by [`IdentityAuthenticator::authenticate`].
#[cfg(feature = "identity")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthLookupOutcome {
    /// Authoritative upstream credential/session snapshot to evaluate against expected binding
    /// and current time via [`evaluate_identity`].
    Verified(OwnedIdentityFact),
    /// Request lacks credentials or presented an unrecognized credential (`401` fail-closed).
    Unauthenticated,
    /// Identity store or backing dependency is unavailable (`503` fail-closed).
    ServiceUnavailable,
    /// Unexpected internal error or corrupt upstream state (`500` fail-closed).
    Internal,
}

/// Fail-closed authentication failure classification passed to rejection responders.
#[cfg(feature = "identity")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRejection {
    /// Pure identity or session evaluation rejected the presented fact (`401`).
    IdentityRejected(IdentityRejectReason),
    /// Request lacked credentials or presented an unrecognized credential (`401`).
    Unauthenticated,
    /// Backing identity store is temporarily unavailable (`503`).
    ServiceUnavailable,
    /// Unexpected internal error or corrupt upstream state (`500`).
    Internal,
}

/// Primary zero-allocation RPITIT authenticator trait for static dispatch in
/// [`AuthenticateLayer<A, F>`].
#[cfg(feature = "identity")]
pub trait IdentityAuthenticator: Send + Sync + 'static {
    /// Inspects `headers` and loads the authoritative identity/session fact from upstream stores
    /// or cryptographic verification.
    fn authenticate<'a>(
        &'a self,
        headers: &'a HeaderMap,
    ) -> impl Future<Output = AuthLookupOutcome> + Send + 'a;
}

/// Object-safe dynamic-dispatch wrapper for [`IdentityAuthenticator`]
/// (`Arc<dyn DynIdentityAuthenticator>`).
#[cfg(feature = "identity")]
pub trait DynIdentityAuthenticator: Send + Sync + 'static {
    /// Inspects `headers` and loads the authoritative identity/session fact from upstream stores
    /// or cryptographic verification.
    fn authenticate<'a>(
        &'a self,
        headers: &'a HeaderMap,
    ) -> Pin<Box<dyn Future<Output = AuthLookupOutcome> + Send + 'a>>;
}

#[cfg(feature = "identity")]
impl<T: IdentityAuthenticator> DynIdentityAuthenticator for T {
    fn authenticate<'a>(
        &'a self,
        headers: &'a HeaderMap,
    ) -> Pin<Box<dyn Future<Output = AuthLookupOutcome> + Send + 'a>> {
        Box::pin(IdentityAuthenticator::authenticate(self, headers))
    }
}

/// Wrapper letting an `Arc<dyn DynIdentityAuthenticator>` satisfy [`IdentityAuthenticator`] for
/// callers who opt into type erasure.
#[cfg(feature = "identity")]
#[derive(Clone)]
pub struct ErasedAuthenticator(pub Arc<dyn DynIdentityAuthenticator>);

#[cfg(feature = "identity")]
impl fmt::Debug for ErasedAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ErasedAuthenticator")
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "identity")]
impl IdentityAuthenticator for ErasedAuthenticator {
    fn authenticate<'a>(
        &'a self,
        headers: &'a HeaderMap,
    ) -> impl Future<Output = AuthLookupOutcome> + Send + 'a {
        self.0.authenticate(headers)
    }
}

/// Explicit credential extraction strategy for [`OpaqueSessionAuthenticator`] and
/// [`SignedTokenAuthenticator`].
///
/// # CSRF Security Notice
///
/// When using [`Self::CookieOnly`] or [`Self::BearerOrCookie`] on state-changing HTTP routes,
/// you **MUST** also enable CSRF / Origin protection (such as `svrkit_http::csrf` or
/// `svrkit_axum::csrf`) because browsers attach cookies automatically on cross-site requests.
#[cfg(feature = "identity")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenExtractionStrategy {
    /// Extract strictly from `Authorization: Bearer <token>` (CSRF-safe for API clients).
    BearerOnly,
    /// Extract strictly from the named cookie (e.g. `"__Host-session"`). Pair with CSRF guards on
    /// state-changing endpoints.
    CookieOnly { cookie_name: Cow<'static, str> },
    /// Check `Authorization: Bearer <token>` first; if absent, fall back to the named cookie.
    /// Pair with CSRF guards on state-changing endpoints.
    BearerOrCookie { cookie_name: Cow<'static, str> },
}

#[cfg(feature = "identity")]
impl TokenExtractionStrategy {
    /// Extracts credentials only from `Authorization: Bearer <token>`.
    #[must_use]
    pub const fn bearer_only() -> Self {
        Self::BearerOnly
    }

    /// Extracts credentials only from cookie `cookie_name`.
    #[must_use]
    pub fn cookie_only(cookie_name: impl Into<Cow<'static, str>>) -> Self {
        Self::CookieOnly {
            cookie_name: cookie_name.into(),
        }
    }

    /// Checks `Authorization: Bearer <token>` first, falling back to cookie `cookie_name`.
    #[must_use]
    pub fn bearer_or_cookie(cookie_name: impl Into<Cow<'static, str>>) -> Self {
        Self::BearerOrCookie {
            cookie_name: cookie_name.into(),
        }
    }
}

#[cfg(feature = "identity")]
fn extract_cookie_token(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    let mut found: Option<&str> = None;
    for value in headers.get_all(http::header::COOKIE) {
        let Ok(raw) = value.to_str() else {
            return None;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            let Some((name, val)) = trimmed.split_once('=') else {
                continue;
            };
            if name.trim() == cookie_name {
                // Fail closed on duplicate cookies with the same name.
                if found.is_some() {
                    return None;
                }
                let token = val.trim();
                if token.is_empty() {
                    return None;
                }
                found = Some(token);
            }
        }
    }
    found.map(str::to_owned)
}

#[cfg(feature = "identity")]
fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let mut values = headers.get_all(http::header::AUTHORIZATION).iter();
    let first = values.next()?;
    // Reject duplicate Authorization headers fail-closed.
    if values.next().is_some() {
        return None;
    }
    let raw = first.to_str().ok()?;
    svrkit_http::parse_bearer_authorization(raw)
        .ok()
        .map(str::to_owned)
}

#[cfg(feature = "identity")]
fn extract_token(headers: &HeaderMap, strategy: &TokenExtractionStrategy) -> Option<String> {
    match strategy {
        TokenExtractionStrategy::BearerOnly => extract_bearer_token(headers),
        TokenExtractionStrategy::CookieOnly { cookie_name } => {
            extract_cookie_token(headers, cookie_name)
        }
        TokenExtractionStrategy::BearerOrCookie { cookie_name } => {
            if headers.contains_key(http::header::AUTHORIZATION) {
                extract_bearer_token(headers)
            } else {
                extract_cookie_token(headers, cookie_name)
            }
        }
    }
}

/// Built-in [`IdentityAuthenticator`] bridging any [`SessionStore`] (such as `SqlIamPoolStore` or
/// `MemoryIamStore`) with [`AuthenticateLayer`] / `IdentityAuthLayer`.
#[cfg(feature = "identity")]
#[derive(Clone)]
pub struct OpaqueSessionAuthenticator<S> {
    store: S,
    expected_binding: Arc<OwnedIdentityBinding>,
    clock: EpochClock,
    strategy: TokenExtractionStrategy,
}

#[cfg(feature = "identity")]
impl<S> fmt::Debug for OpaqueSessionAuthenticator<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpaqueSessionAuthenticator")
            .field("expected_binding", &self.expected_binding)
            .field("strategy", &self.strategy)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "identity")]
impl<S> OpaqueSessionAuthenticator<S> {
    /// Creates an [`OpaqueSessionAuthenticator`] backed by `store`.
    #[must_use]
    pub fn new(
        store: S,
        expected_binding: OwnedIdentityBinding,
        clock: EpochClock,
        strategy: TokenExtractionStrategy,
    ) -> Self {
        Self {
            store,
            expected_binding: Arc::new(expected_binding),
            clock,
            strategy,
        }
    }
}

#[cfg(feature = "identity")]
impl<S> IdentityAuthenticator for OpaqueSessionAuthenticator<S>
where
    S: SessionStore + Send + Sync + 'static,
{
    async fn authenticate(&self, headers: &HeaderMap) -> AuthLookupOutcome {
        let Some(raw_token) = extract_token(headers, &self.strategy) else {
            return AuthLookupOutcome::Unauthenticated;
        };
        let digest = hash_opaque_token(&raw_token);
        let now = EpochMs::from_millis(self.clock.now_millis());
        match self
            .store
            .verify_access_token_hash(
                &digest,
                self.expected_binding.as_binding(),
                PrincipalSource::OpaqueSession,
                now,
            )
            .await
        {
            Ok(verified) => {
                let issued_at = now.min(verified.effective_expires_at());
                let Ok(session) = AccessSessionRecord::try_new(
                    verified.session_id(),
                    verified.principal().id.as_str(),
                    issued_at,
                    verified.effective_expires_at(),
                ) else {
                    return AuthLookupOutcome::Internal;
                };
                let b = verified.binding();
                AuthLookupOutcome::Verified(OwnedIdentityFact {
                    session: Some(session),
                    binding: OwnedIdentityBinding::new(b.issuer, b.application, b.environment),
                    principal_kind: verified.principal().kind,
                    source: verified.principal().source,
                    revocation_watermark: None,
                })
            }
            Err(
                IamStoreError::Identity(_)
                | IamStoreError::Session(_)
                | IamStoreError::NotFound { .. }
                | IamStoreError::InvalidInput { .. },
            ) => AuthLookupOutcome::Unauthenticated,
            Err(IamStoreError::Unavailable { .. }) => AuthLookupOutcome::ServiceUnavailable,
            Err(
                IamStoreError::Account(_)
                | IamStoreError::AlreadyExists { .. }
                | IamStoreError::Corrupt(_)
                | IamStoreError::Internal { .. },
            ) => AuthLookupOutcome::Internal,
        }
    }
}

/// Standard JSON claims payload verified by [`SignedTokenAuthenticator`].
#[cfg(feature = "identity")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SignedTokenClaims {
    pub sub: String,
    pub sid: String,
    pub kind: PrincipalKind,
    pub iss: String,
    pub app: String,
    pub env: String,
    pub iat_ms: i64,
    pub exp_secs: i64,
}

#[cfg(feature = "identity")]
impl ExpiringClaims for SignedTokenClaims {
    fn exp_epoch_secs(&self) -> i64 {
        self.exp_secs
    }
}

/// Built-in stateless [`IdentityAuthenticator`] verifying HMAC-SHA256 tokens via
/// [`SignedTokenCodec`].
#[cfg(feature = "identity")]
#[derive(Clone)]
pub struct SignedTokenAuthenticator {
    codec: Arc<SignedTokenCodec>,
    clock: EpochClock,
    strategy: TokenExtractionStrategy,
}

#[cfg(feature = "identity")]
impl fmt::Debug for SignedTokenAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedTokenAuthenticator")
            .field("prefix", &self.codec.prefix())
            .field("strategy", &self.strategy)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "identity")]
impl SignedTokenAuthenticator {
    /// Creates a [`SignedTokenAuthenticator`] verifying [`SignedTokenClaims`] via `codec`.
    #[must_use]
    pub fn new(
        codec: SignedTokenCodec,
        clock: EpochClock,
        strategy: TokenExtractionStrategy,
    ) -> Self {
        Self {
            codec: Arc::new(codec),
            clock,
            strategy,
        }
    }
}

#[cfg(feature = "identity")]
impl IdentityAuthenticator for SignedTokenAuthenticator {
    async fn authenticate(&self, headers: &HeaderMap) -> AuthLookupOutcome {
        let Some(raw_token) = extract_token(headers, &self.strategy) else {
            return AuthLookupOutcome::Unauthenticated;
        };
        let now_secs = svrkit_core::EpochSecs::from_secs(self.clock.now_secs());
        let Ok(claims) = self
            .codec
            .decode_at::<SignedTokenClaims>(&raw_token, now_secs)
        else {
            return AuthLookupOutcome::Unauthenticated;
        };
        let issued_at = EpochMs::from_millis(claims.iat_ms);
        let expires_at = svrkit_core::EpochSecs::from_secs(claims.exp_secs).to_ms();
        let Ok(session) =
            AccessSessionRecord::try_new(claims.sid, claims.sub, issued_at, expires_at)
        else {
            return AuthLookupOutcome::Unauthenticated;
        };
        AuthLookupOutcome::Verified(OwnedIdentityFact {
            session: Some(session),
            binding: OwnedIdentityBinding::new(claims.iss, claims.app, claims.env),
            principal_kind: claims.kind,
            source: PrincipalSource::SignedToken,
            revocation_watermark: None,
        })
    }
}

/// Static-generic Tower [`Layer`] authenticating requests via `A: IdentityAuthenticator`,
/// evaluating [`evaluate_identity`] against `expected_binding` + `clock`, inserting
/// [`crate::identity::VerifiedIdentity`] into request extensions, and rendering failures
/// via `on_reject`.
#[cfg(feature = "identity")]
#[derive(Clone)]
pub struct AuthenticateLayer<A, F> {
    authenticator: A,
    expected_binding: Arc<OwnedIdentityBinding>,
    clock: EpochClock,
    on_reject: F,
}

#[cfg(feature = "identity")]
impl<A, F> fmt::Debug for AuthenticateLayer<A, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticateLayer")
            .field("expected_binding", &self.expected_binding)
            .field("clock", &self.clock)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "identity")]
impl<A, F> AuthenticateLayer<A, F> {
    /// Creates a new static-generic [`AuthenticateLayer`].
    #[must_use]
    pub fn new(
        authenticator: A,
        expected_binding: OwnedIdentityBinding,
        clock: EpochClock,
        on_reject: F,
    ) -> Self {
        Self {
            authenticator,
            expected_binding: Arc::new(expected_binding),
            clock,
            on_reject,
        }
    }
}

#[cfg(feature = "identity")]
impl<S, A, F> Layer<S> for AuthenticateLayer<A, F>
where
    A: Clone,
    F: Clone,
{
    type Service = AuthenticateService<S, A, F>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthenticateService {
            inner,
            authenticator: self.authenticator.clone(),
            expected_binding: Arc::clone(&self.expected_binding),
            clock: self.clock.clone(),
            on_reject: self.on_reject.clone(),
        }
    }
}

/// Static-generic Tower [`Service`] produced by [`AuthenticateLayer`].
#[cfg(feature = "identity")]
#[derive(Clone)]
pub struct AuthenticateService<S, A, F> {
    inner: S,
    authenticator: A,
    expected_binding: Arc<OwnedIdentityBinding>,
    clock: EpochClock,
    on_reject: F,
}

#[cfg(feature = "identity")]
impl<S: fmt::Debug, A, F> fmt::Debug for AuthenticateService<S, A, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticateService")
            .field("inner", &self.inner)
            .field("expected_binding", &self.expected_binding)
            .field("clock", &self.clock)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "identity")]
impl<S, A, F, ReqBody, Resp> Service<Request<ReqBody>> for AuthenticateService<S, A, F>
where
    S: Service<Request<ReqBody>, Response = Resp> + Clone + Send + 'static,
    S::Future: Send + 'static,
    A: IdentityAuthenticator + Clone,
    F: Fn(AuthRejection, &Extensions) -> Resp + Clone + Send + Sync + 'static,
    ReqBody: Send + 'static,
    Resp: Send + 'static,
{
    type Response = Resp;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
        let authenticator = self.authenticator.clone();
        let expected_binding = Arc::clone(&self.expected_binding);
        let clock = self.clock.clone();
        let on_reject = self.on_reject.clone();
        let mut inner = self.inner.clone();
        std::mem::swap(&mut self.inner, &mut inner);

        Box::pin(async move {
            match authenticator.authenticate(req.headers()).await {
                AuthLookupOutcome::Verified(fact) => {
                    let now = EpochMs::from_millis(clock.now_millis());
                    match evaluate_identity(&fact.as_fact(), expected_binding.as_binding(), now) {
                        Ok(verified) => {
                            req.extensions_mut().insert(verified);
                            inner.call(req).await
                        }
                        Err(reason) => {
                            let extensions = req.into_parts().0.extensions;
                            Ok(on_reject(
                                AuthRejection::IdentityRejected(reason),
                                &extensions,
                            ))
                        }
                    }
                }
                AuthLookupOutcome::Unauthenticated => {
                    let extensions = req.into_parts().0.extensions;
                    Ok(on_reject(AuthRejection::Unauthenticated, &extensions))
                }
                AuthLookupOutcome::ServiceUnavailable => {
                    let extensions = req.into_parts().0.extensions;
                    Ok(on_reject(AuthRejection::ServiceUnavailable, &extensions))
                }
                AuthLookupOutcome::Internal => {
                    let extensions = req.into_parts().0.extensions;
                    Ok(on_reject(AuthRejection::Internal, &extensions))
                }
            }
        })
    }
}

#[cfg(all(test, feature = "identity"))]
#[expect(clippy::expect_used, reason = "test suite helper")]
mod tests {
    use std::convert::Infallible;

    use http::StatusCode;
    use tower::ServiceExt as _;

    use crate::identity::VerifiedIdentity;

    use super::*;

    #[derive(Clone)]
    struct StaticTestAuth;

    impl IdentityAuthenticator for StaticTestAuth {
        async fn authenticate(&self, headers: &HeaderMap) -> AuthLookupOutcome {
            if headers.get("x-token").and_then(|v| v.to_str().ok()) == Some("ok") {
                let session = AccessSessionRecord::try_new(
                    "sess-tower-1",
                    "u-tower-1",
                    EpochMs::from_millis(100),
                    EpochMs::from_millis(1_000),
                )
                .expect("valid session");
                AuthLookupOutcome::Verified(OwnedIdentityFact {
                    session: Some(session),
                    binding: OwnedIdentityBinding::new("https://idp.test", "api", "prod"),
                    principal_kind: PrincipalKind::User,
                    source: PrincipalSource::OpaqueSession,
                    revocation_watermark: None,
                })
            } else {
                AuthLookupOutcome::Unauthenticated
            }
        }
    }

    #[tokio::test]
    async fn static_generic_authenticate_layer_works_without_axum() {
        let layer = AuthenticateLayer::new(
            StaticTestAuth,
            OwnedIdentityBinding::new("https://idp.test", "api", "prod"),
            EpochClock::fixed_millis(200),
            |rej: AuthRejection, _ext: &Extensions| match rej {
                AuthRejection::Unauthenticated | AuthRejection::IdentityRejected(_) => {
                    StatusCode::UNAUTHORIZED
                }
                AuthRejection::ServiceUnavailable => StatusCode::SERVICE_UNAVAILABLE,
                AuthRejection::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            },
        );

        let svc = layer.layer(tower::service_fn(|req: Request<()>| async move {
            let verified = req
                .extensions()
                .get::<VerifiedIdentity>()
                .expect("verified identity inserted");
            assert_eq!(verified.principal().id.as_str(), "u-tower-1");
            Ok::<_, Infallible>(StatusCode::OK)
        }));

        let ok_req = Request::builder()
            .header("x-token", "ok")
            .body(())
            .expect("req");
        assert_eq!(
            svc.clone().oneshot(ok_req).await.expect("ok"),
            StatusCode::OK
        );

        let bad_req = Request::builder().body(()).expect("req");
        assert_eq!(
            svc.oneshot(bad_req).await.expect("ok"),
            StatusCode::UNAUTHORIZED
        );
    }
}
