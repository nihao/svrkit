//! Framework-agnostic, static-generic Tower authentication middleware for `svrkit-iam`.
//!
//! [`AuthenticateLayer<A, F>`] authenticates incoming `http::Request`s using a statically
//! dispatched [`AsyncIdentityAuthenticator`] `A` (zero per-request heap allocation or vtable
//! dispatch for the authenticator), evaluates the returned fact via
//! [`crate::proto::identity::evaluate_identity`], injects
//! [`crate::proto::identity::VerifiedIdentity`] into request
//! extensions on success, and delegates rejections to `F` without depending on Axum.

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
use crate::proto::identity::{
    AccessSessionRecord, IdentityBinding, IdentityFact, IdentityRejectReason, evaluate_identity,
};
#[cfg(feature = "identity")]
use crate::proto::principal::{PrincipalKind, PrincipalSource};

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
/// [`AsyncIdentityAuthenticator`] and evaluated by [`evaluate_identity`].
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

/// Outcome returned by [`AsyncIdentityAuthenticator::authenticate`].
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

/// Rust 2024 native RPITIT authenticator trait for zero-allocation static dispatch in
/// [`AuthenticateLayer<A, F>`].
#[cfg(feature = "identity")]
pub trait AsyncIdentityAuthenticator: Send + Sync + 'static {
    /// Inspects `headers` and loads the authoritative identity/session fact from upstream stores
    /// or cryptographic verification.
    fn authenticate<'a>(
        &'a self,
        headers: &'a HeaderMap,
    ) -> impl Future<Output = AuthLookupOutcome> + Send + 'a;
}

/// Dyn-compatible object-safe counterpart to [`AsyncIdentityAuthenticator`].
#[cfg(feature = "identity")]
pub trait IdentityAuthenticator: Send + Sync + 'static {
    /// Inspects `headers` and loads the authoritative identity/session fact from upstream stores
    /// or cryptographic verification.
    fn authenticate<'a>(
        &'a self,
        headers: &'a HeaderMap,
    ) -> Pin<Box<dyn Future<Output = AuthLookupOutcome> + Send + 'a>>;
}

#[cfg(feature = "identity")]
impl<T: AsyncIdentityAuthenticator> IdentityAuthenticator for T {
    fn authenticate<'a>(
        &'a self,
        headers: &'a HeaderMap,
    ) -> Pin<Box<dyn Future<Output = AuthLookupOutcome> + Send + 'a>> {
        Box::pin(AsyncIdentityAuthenticator::authenticate(self, headers))
    }
}

/// Wrapper letting an `Arc<dyn IdentityAuthenticator>` satisfy [`AsyncIdentityAuthenticator`] for
/// callers who opt into type erasure.
#[cfg(feature = "identity")]
#[derive(Clone)]
pub struct ErasedAuthenticator(pub Arc<dyn IdentityAuthenticator>);

#[cfg(feature = "identity")]
impl fmt::Debug for ErasedAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ErasedAuthenticator")
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "identity")]
impl AsyncIdentityAuthenticator for ErasedAuthenticator {
    fn authenticate<'a>(
        &'a self,
        headers: &'a HeaderMap,
    ) -> impl Future<Output = AuthLookupOutcome> + Send + 'a {
        self.0.authenticate(headers)
    }
}

/// Static-generic Tower [`Layer`] authenticating requests via `A: AsyncIdentityAuthenticator`,
/// evaluating [`evaluate_identity`] against `expected_binding` + `clock`, inserting
/// [`crate::proto::identity::VerifiedIdentity`] into request extensions, and rendering failures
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
    A: AsyncIdentityAuthenticator + Clone,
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

    impl AsyncIdentityAuthenticator for StaticTestAuth {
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
