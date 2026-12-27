//! Framework-agnostic, static-generic Tower authentication middleware for `svrkit-authn`.
//!
//! [`AuthenticateLayer<A, R>`] is the single unified authentication layer for both pure Tower and
//! Axum stacks:
//! - Statically dispatches `A: IdentityAuthenticator` (with [`ErasedAuthenticator`] for opt-in
//!   `Arc<dyn DynIdentityAuthenticator>` type erasure).
//! - Evaluates [`crate::identity::evaluate_identity`] **exactly once** per request.
//! - Preserves granular [`IdentityRejectReason`]s in [`AuthRejection::IdentityRejected`] so
//!   detailed error policies never lose rejection specificity.
//! - Injects [`crate::identity::VerifiedIdentity`] into request extensions on success and
//!   delegates rejections to `R: AuthRejectionResponder<Resp>` without depending on Axum.

use std::borrow::Cow;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::{Extensions, HeaderMap, Request};
use svrkit_core::runtime::clock::EpochClock;
use svrkit_core::{Clock as _, EpochMs, EpochSecs};
use svrkit_tower::RequestContext;
use tower::{Layer, Service};

use crate::credential::{ExpiringClaims, SignedTokenCodec, SignedTokenError, hash_opaque_token};
use crate::identity::{
    AccessSessionRecord, IdentityFact, IdentityRejectReason, OwnedIdentityBinding,
    SessionRejectReason, evaluate_identity,
};
use crate::principal::{PrincipalKind, PrincipalSource};

/// Extracts the sanitized request correlation ID from [`svrkit_tower::RequestContext`] in
/// request `extensions`, if observation middleware ran upstream.
#[must_use]
pub fn correlation_id_from_extensions(extensions: &Extensions) -> Option<&str> {
    extensions
        .get::<RequestContext>()
        .map(RequestContext::correlation_id)
}

/// Owned upstream-verified identity and session snapshot returned by an
/// [`IdentityAuthenticator`] and evaluated **once** by [`AuthenticateService`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedIdentityFact {
    session: Option<AccessSessionRecord>,
    binding: OwnedIdentityBinding,
    principal_kind: PrincipalKind,
    source: PrincipalSource,
    revocation_watermark: Option<EpochMs>,
}

impl OwnedIdentityFact {
    /// Constructs an [`OwnedIdentityFact`] from authoritative upstream facts.
    #[must_use]
    pub const fn new(
        session: Option<AccessSessionRecord>,
        binding: OwnedIdentityBinding,
        principal_kind: PrincipalKind,
        source: PrincipalSource,
    ) -> Self {
        Self {
            session,
            binding,
            principal_kind,
            source,
            revocation_watermark: None,
        }
    }

    /// Attaches an optional subject-wide revocation watermark.
    #[must_use]
    pub const fn with_revocation_watermark(
        mut self,
        revocation_watermark: Option<EpochMs>,
    ) -> Self {
        self.revocation_watermark = revocation_watermark;
        self
    }

    /// Borrows the optional [`AccessSessionRecord`].
    #[must_use]
    pub const fn session(&self) -> Option<&AccessSessionRecord> {
        self.session.as_ref()
    }

    /// Borrows the presented [`OwnedIdentityBinding`].
    #[must_use]
    pub const fn binding(&self) -> &OwnedIdentityBinding {
        &self.binding
    }

    /// Returns the authenticated [`PrincipalKind`].
    #[must_use]
    pub const fn principal_kind(&self) -> PrincipalKind {
        self.principal_kind
    }

    /// Returns the authentication provenance [`PrincipalSource`].
    #[must_use]
    pub const fn source(&self) -> PrincipalSource {
        self.source
    }

    /// Returns the optional subject-wide revocation watermark.
    #[must_use]
    pub const fn revocation_watermark(&self) -> Option<EpochMs> {
        self.revocation_watermark
    }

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthLookupOutcome {
    /// Authoritative upstream credential/session snapshot to evaluate against expected
    /// `(issuer, audience)` binding and current time via [`evaluate_identity`].
    Verified(OwnedIdentityFact),
    /// Upstream authenticator detected a specific pure identity/session rejection (`401`).
    Rejected(IdentityRejectReason),
    /// Request lacks credentials or presented an unrecognized credential (`401` fail-closed).
    Unauthenticated,
    /// Identity store or backing dependency is unavailable (`503` fail-closed).
    ServiceUnavailable,
    /// Unexpected internal error or corrupt upstream state (`500` fail-closed).
    Internal,
}

/// Infrastructure error returned by [`OpaqueSessionLoader::load_access_session`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthLookupError {
    /// Backing store is temporarily unavailable (`503`).
    ServiceUnavailable,
    /// Unexpected internal or data integrity failure (`500`).
    Internal,
}

/// Fail-closed authentication failure classification passed to [`AuthRejectionResponder`].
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

/// Rejection responder converting an [`AuthRejection`] + request [`Extensions`] into `Resp`.
///
/// Implemented automatically for any closure `Fn(AuthRejection, &Extensions) -> Resp + Clone + Send + Sync + 'static`.
pub trait AuthRejectionResponder<Resp>: Clone + Send + Sync + 'static {
    /// Renders `rejection` into an HTTP response.
    fn respond(&self, rejection: AuthRejection, extensions: &Extensions) -> Resp;
}

impl<F, Resp> AuthRejectionResponder<Resp> for F
where
    F: Fn(AuthRejection, &Extensions) -> Resp + Clone + Send + Sync + 'static,
{
    fn respond(&self, rejection: AuthRejection, extensions: &Extensions) -> Resp {
        (self)(rejection, extensions)
    }
}

/// Primary zero-allocation RPITIT authenticator trait for static dispatch in
/// [`AuthenticateLayer<A, R>`].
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
pub trait DynIdentityAuthenticator: Send + Sync + 'static {
    /// Inspects `headers` and loads the authoritative identity/session fact.
    fn authenticate<'a>(
        &'a self,
        headers: &'a HeaderMap,
    ) -> Pin<Box<dyn Future<Output = AuthLookupOutcome> + Send + 'a>>;
}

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
#[derive(Clone)]
pub struct ErasedAuthenticator(Arc<dyn DynIdentityAuthenticator>);

impl ErasedAuthenticator {
    /// Wraps a dynamically dispatched [`DynIdentityAuthenticator`].
    #[must_use]
    pub fn new(inner: Arc<dyn DynIdentityAuthenticator>) -> Self {
        Self(inner)
    }
}

impl fmt::Debug for ErasedAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ErasedAuthenticator")
            .finish_non_exhaustive()
    }
}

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
/// you **MUST** also enable CSRF / Origin protection (`svrkit_tower::CsrfOriginGuardLayer`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenExtractionStrategy {
    /// Extract strictly from `Authorization: Bearer <token>` (CSRF-safe for API clients).
    BearerOnly,
    /// Extract strictly from the named cookie (e.g. `"__Host-session"`).
    CookieOnly { cookie_name: Cow<'static, str> },
    /// Check `Authorization: Bearer <token>` first; if absent, fall back to the named cookie.
    BearerOrCookie { cookie_name: Cow<'static, str> },
}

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

fn extract_cookie_token<'a>(headers: &'a HeaderMap, cookie_name: &str) -> Option<&'a str> {
    let mut found: Option<&'a str> = None;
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
    found
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(http::header::AUTHORIZATION).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let raw = first.to_str().ok()?;
    svrkit_http::parse_bearer_authorization(raw).ok()
}

fn extract_token<'a>(
    headers: &'a HeaderMap,
    strategy: &TokenExtractionStrategy,
) -> Option<&'a str> {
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

/// Read-only session lookup port used by [`OpaqueSessionAuthenticator`].
///
/// Implementations load the raw [`OwnedIdentityFact`] by SHA-256 `access_token_hash` **without**
/// calling [`evaluate_identity`], so [`AuthenticateService`] evaluates identity exactly once and
/// preserves specific [`IdentityRejectReason`]s under `IamErrorPolicy::detailed()`.
pub trait OpaqueSessionLoader: Send + Sync + 'static {
    /// Loads the authoritative [`OwnedIdentityFact`] for `access_token_hash`, or `Ok(None)` if
    /// unrecognized.
    fn load_access_session<'a>(
        &'a self,
        access_token_hash: &'a str,
    ) -> impl Future<Output = Result<Option<OwnedIdentityFact>, AuthLookupError>> + Send + 'a;
}

/// Built-in [`IdentityAuthenticator`] extracting an opaque bearer/cookie token, hashing it via
/// SHA-256, and delegating lookup to `L: OpaqueSessionLoader`.
#[derive(Clone)]
pub struct OpaqueSessionAuthenticator<L> {
    loader: L,
    strategy: TokenExtractionStrategy,
}

impl<L> fmt::Debug for OpaqueSessionAuthenticator<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpaqueSessionAuthenticator")
            .field("strategy", &self.strategy)
            .finish_non_exhaustive()
    }
}

impl<L> OpaqueSessionAuthenticator<L> {
    /// Creates an [`OpaqueSessionAuthenticator`] backed by `loader`.
    #[must_use]
    pub const fn new(loader: L, strategy: TokenExtractionStrategy) -> Self {
        Self { loader, strategy }
    }
}

impl<L> IdentityAuthenticator for OpaqueSessionAuthenticator<L>
where
    L: OpaqueSessionLoader,
{
    async fn authenticate(&self, headers: &HeaderMap) -> AuthLookupOutcome {
        let Some(raw_token) = extract_token(headers, &self.strategy) else {
            return AuthLookupOutcome::Unauthenticated;
        };
        let digest = hash_opaque_token(raw_token);
        match self.loader.load_access_session(&digest).await {
            Ok(Some(fact)) => AuthLookupOutcome::Verified(fact),
            Ok(None) => AuthLookupOutcome::Rejected(IdentityRejectReason::Session(
                SessionRejectReason::Unrecognized,
            )),
            Err(AuthLookupError::ServiceUnavailable) => AuthLookupOutcome::ServiceUnavailable,
            Err(AuthLookupError::Internal) => AuthLookupOutcome::Internal,
        }
    }
}

/// Standard RFC 7519 JSON claims payload verified by [`SignedTokenAuthenticator`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SignedTokenClaims {
    sub: String,
    sid: String,
    kind: PrincipalKind,
    iss: String,
    aud: String,
    iat_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nbf_secs: Option<i64>,
    exp_secs: i64,
}

impl SignedTokenClaims {
    /// Constructs [`SignedTokenClaims`] bound to RFC 7519 `(iss, aud)`.
    #[must_use]
    pub fn new(
        sub: impl Into<String>,
        sid: impl Into<String>,
        kind: PrincipalKind,
        iss: impl Into<String>,
        aud: impl Into<String>,
        iat_ms: EpochMs,
        exp_secs: EpochSecs,
    ) -> Self {
        Self {
            sub: sub.into(),
            sid: sid.into(),
            kind,
            iss: iss.into(),
            aud: aud.into(),
            iat_ms: iat_ms.as_millis(),
            nbf_secs: None,
            exp_secs: exp_secs.as_secs(),
        }
    }

    /// Sets the optional `nbf` (not-before) timestamp in Unix epoch seconds.
    #[must_use]
    pub const fn with_not_before(mut self, nbf_secs: Option<EpochSecs>) -> Self {
        self.nbf_secs = match nbf_secs {
            Some(secs) => Some(secs.as_secs()),
            None => None,
        };
        self
    }

    /// Returns the subject (`sub`).
    #[must_use]
    pub fn sub(&self) -> &str {
        &self.sub
    }

    /// Returns the session identifier (`sid`).
    #[must_use]
    pub fn sid(&self) -> &str {
        &self.sid
    }

    /// Returns the [`PrincipalKind`].
    #[must_use]
    pub const fn kind(&self) -> PrincipalKind {
        self.kind
    }

    /// Returns the issuer (`iss`).
    #[must_use]
    pub fn iss(&self) -> &str {
        &self.iss
    }

    /// Returns the audience (`aud`).
    #[must_use]
    pub fn aud(&self) -> &str {
        &self.aud
    }

    /// Returns the issuance timestamp in milliseconds.
    #[must_use]
    pub const fn issued_at(&self) -> EpochMs {
        EpochMs::from_millis(self.iat_ms)
    }

    /// Returns the optional `nbf` timestamp in epoch seconds.
    #[must_use]
    pub const fn not_before(&self) -> Option<EpochSecs> {
        match self.nbf_secs {
            Some(s) => Some(EpochSecs::from_secs(s)),
            None => None,
        }
    }

    /// Returns the expiration timestamp in epoch seconds.
    #[must_use]
    pub const fn expires_at(&self) -> EpochSecs {
        EpochSecs::from_secs(self.exp_secs)
    }
}

impl ExpiringClaims for SignedTokenClaims {
    fn exp_epoch_secs(&self) -> i64 {
        self.exp_secs
    }

    fn nbf_epoch_secs(&self) -> Option<i64> {
        self.nbf_secs
    }
}

/// Built-in stateless [`IdentityAuthenticator`] verifying multi-key HMAC-SHA256 tokens via
/// [`SignedTokenCodec`].
#[derive(Clone)]
pub struct SignedTokenAuthenticator {
    codec: Arc<SignedTokenCodec>,
    clock: EpochClock,
    strategy: TokenExtractionStrategy,
}

impl fmt::Debug for SignedTokenAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedTokenAuthenticator")
            .field("prefix", &self.codec.prefix())
            .field("active_kid", &self.codec.active_kid())
            .field("strategy", &self.strategy)
            .finish_non_exhaustive()
    }
}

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

impl IdentityAuthenticator for SignedTokenAuthenticator {
    async fn authenticate(&self, headers: &HeaderMap) -> AuthLookupOutcome {
        let Some(raw_token) = extract_token(headers, &self.strategy) else {
            return AuthLookupOutcome::Unauthenticated;
        };
        let now_secs = self.clock.now_secs();
        let claims = match self
            .codec
            .decode_at::<SignedTokenClaims>(raw_token, now_secs)
        {
            Ok(claims) => claims,
            Err(SignedTokenError::Expired) => {
                return AuthLookupOutcome::Rejected(IdentityRejectReason::Session(
                    SessionRejectReason::Expired,
                ));
            }
            Err(_) => return AuthLookupOutcome::Unauthenticated,
        };
        let issued_at = claims.issued_at();
        let expires_at = claims.expires_at().to_ms();
        let Ok(session) =
            AccessSessionRecord::try_new(claims.sid, claims.sub, issued_at, expires_at)
        else {
            return AuthLookupOutcome::Rejected(IdentityRejectReason::Session(
                SessionRejectReason::InvalidSessionState,
            ));
        };
        AuthLookupOutcome::Verified(OwnedIdentityFact::new(
            Some(session),
            OwnedIdentityBinding::new(claims.iss, claims.aud),
            claims.kind,
            PrincipalSource::SignedToken,
        ))
    }
}

/// Static-generic Tower [`Layer`] authenticating requests via `A: IdentityAuthenticator`,
/// evaluating [`evaluate_identity`] **once** against `expected_binding` + `clock`, inserting
/// [`crate::identity::VerifiedIdentity`] into request extensions, and rendering failures
/// via `R: AuthRejectionResponder`.
#[derive(Clone)]
pub struct AuthenticateLayer<A, R> {
    authenticator: A,
    expected_binding: Arc<OwnedIdentityBinding>,
    clock: EpochClock,
    on_reject: R,
}

impl<A, R> fmt::Debug for AuthenticateLayer<A, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticateLayer")
            .field("expected_binding", &self.expected_binding)
            .field("clock", &self.clock)
            .finish_non_exhaustive()
    }
}

impl<A, R> AuthenticateLayer<A, R> {
    /// Creates a new static-generic [`AuthenticateLayer`].
    #[must_use]
    pub fn new(
        authenticator: A,
        expected_binding: OwnedIdentityBinding,
        clock: EpochClock,
        on_reject: R,
    ) -> Self {
        Self {
            authenticator,
            expected_binding: Arc::new(expected_binding),
            clock,
            on_reject,
        }
    }
}

impl<S, A, R> Layer<S> for AuthenticateLayer<A, R>
where
    A: Clone,
    R: Clone,
{
    type Service = AuthenticateService<S, A, R>;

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
#[derive(Clone)]
pub struct AuthenticateService<S, A, R> {
    inner: S,
    authenticator: A,
    expected_binding: Arc<OwnedIdentityBinding>,
    clock: EpochClock,
    on_reject: R,
}

impl<S: fmt::Debug, A, R> fmt::Debug for AuthenticateService<S, A, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticateService")
            .field("inner", &self.inner)
            .field("expected_binding", &self.expected_binding)
            .field("clock", &self.clock)
            .finish_non_exhaustive()
    }
}

impl<S, A, R, ReqBody, Resp> Service<Request<ReqBody>> for AuthenticateService<S, A, R>
where
    S: Service<Request<ReqBody>, Response = Resp> + Clone + Send + 'static,
    S::Future: Send + 'static,
    A: IdentityAuthenticator + Clone,
    R: AuthRejectionResponder<Resp>,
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
                    let now = clock.now_ms();
                    match evaluate_identity(&fact.as_fact(), expected_binding.as_binding(), now) {
                        Ok(verified) => {
                            req.extensions_mut().insert(verified);
                            inner.call(req).await
                        }
                        Err(reason) => {
                            let extensions = req.into_parts().0.extensions;
                            Ok(on_reject
                                .respond(AuthRejection::IdentityRejected(reason), &extensions))
                        }
                    }
                }
                AuthLookupOutcome::Rejected(reason) => {
                    let extensions = req.into_parts().0.extensions;
                    Ok(on_reject.respond(AuthRejection::IdentityRejected(reason), &extensions))
                }
                AuthLookupOutcome::Unauthenticated => {
                    let extensions = req.into_parts().0.extensions;
                    Ok(on_reject.respond(AuthRejection::Unauthenticated, &extensions))
                }
                AuthLookupOutcome::ServiceUnavailable => {
                    let extensions = req.into_parts().0.extensions;
                    Ok(on_reject.respond(AuthRejection::ServiceUnavailable, &extensions))
                }
                AuthLookupOutcome::Internal => {
                    let extensions = req.into_parts().0.extensions;
                    Ok(on_reject.respond(AuthRejection::Internal, &extensions))
                }
            }
        })
    }
}

#[cfg(test)]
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
                let Ok(session) = AccessSessionRecord::try_new(
                    "sess-tower-1",
                    "u-tower-1",
                    EpochMs::from_millis(100),
                    EpochMs::from_millis(1_000),
                ) else {
                    return AuthLookupOutcome::Internal;
                };
                AuthLookupOutcome::Verified(OwnedIdentityFact::new(
                    Some(session),
                    OwnedIdentityBinding::new("https://idp.test", "https://api.test"),
                    PrincipalKind::User,
                    PrincipalSource::OpaqueSession,
                ))
            } else {
                AuthLookupOutcome::Unauthenticated
            }
        }
    }

    #[tokio::test]
    async fn static_generic_authenticate_layer_works_without_axum()
    -> Result<(), Box<dyn std::error::Error>> {
        let layer = AuthenticateLayer::new(
            StaticTestAuth,
            OwnedIdentityBinding::new("https://idp.test", "https://api.test"),
            EpochClock::fixed(EpochMs::from_millis(200)),
            |rej: AuthRejection, _ext: &Extensions| match rej {
                AuthRejection::Unauthenticated | AuthRejection::IdentityRejected(_) => {
                    StatusCode::UNAUTHORIZED
                }
                AuthRejection::ServiceUnavailable => StatusCode::SERVICE_UNAVAILABLE,
                AuthRejection::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            },
        );

        let svc = layer.layer(tower::service_fn(|req: Request<()>| async move {
            let Some(verified) = req.extensions().get::<VerifiedIdentity>() else {
                return Ok::<_, Infallible>(StatusCode::INTERNAL_SERVER_ERROR);
            };
            assert_eq!(verified.principal().id().as_str(), "u-tower-1");
            Ok::<_, Infallible>(StatusCode::OK)
        }));

        let ok_req = Request::builder().header("x-token", "ok").body(())?;
        assert_eq!(svc.clone().oneshot(ok_req).await?, StatusCode::OK);

        let bad_req = Request::builder().body(())?;
        assert_eq!(svc.oneshot(bad_req).await?, StatusCode::UNAUTHORIZED);
        Ok(())
    }
}
