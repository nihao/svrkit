//! Unified, fail-closed, zero-`Box::pin` authentication layer and extractors for `svrkit-web`.
//!
//! - [`Authenticator`]: single canonical static-generic authentication trait returning a `'static`
//!   future (e.g. `std::future::Ready` for stateless token codecs or an async lookup future).
//! - [`BearerAuth`]: ergonomic zero-`Box::pin` closure adapter extracting `Authorization: Bearer`.
//! - [`AuthClaims<T>`] & [`OptionalAuthClaims<T>`]: Axum `FromRequestParts` extractors (missing
//!   middleware on [`AuthClaims<T>`] fails closed with `401 UNAUTHENTICATED + Cache-Control: no-store`).
//! - [`AuthLayer<A>`] / [`crate::RouterPolicyExt::with_auth`]: zero-`Box::pin` `pin_project!`
//!   Tower middleware verifying requests and attaching [`AuthClaims<A::Claims>`] to extensions.

use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::extract::FromRequestParts;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::http::{Request, Response};
use pin_project_lite::pin_project;
use tower::{Layer, Service};

use crate::protocol::auth_header::parse_bearer_authorization;
use crate::protocol::headers::{SingleHeaderError, single_header_value};
use crate::response::ApiError;

/// Single canonical request authenticator mounted via [`AuthLayer`] or
/// [`crate::RouterPolicyExt::with_auth`].
///
/// Implementations inspect `parts` synchronously to extract credentials and return a `'static`
/// [`Self::Future`] (such as `std::future::Ready` for stateless cryptographic codecs or an async
/// store lookup future), enabling zero-`Box::pin` `pin_project!` execution in [`AuthService`].
pub trait Authenticator: Send + Sync + 'static {
    /// Authenticated caller claims attached to request extensions and extracted via
    /// [`AuthClaims<Self::Claims>`].
    type Claims: Clone + Send + Sync + 'static;

    /// Concrete `'static` future resolving to authenticated claims or a fail-closed [`ApiError`].
    type Future: Future<Output = Result<Self::Claims, ApiError>> + Send + 'static;

    /// Inspects request headers/parts and returns a future resolving to authenticated claims or a
    /// fail-closed [`ApiError`] (automatically tagged with `Cache-Control: no-store`).
    fn authenticate(&self, parts: &Parts) -> Self::Future;

    /// Returns `true` when `parts` carries credentials matching this authenticator's extraction
    /// strategy (used by [`AuthLayer::optional`] to distinguish anonymous requests from presented
    /// credentials that must be verified fail-closed).
    fn has_credentials(&self, parts: &Parts) -> bool {
        parts.headers.contains_key(AUTHORIZATION)
    }

    /// Optional subject identifier logged onto the active `http.request` tracing span.
    fn subject_id(_claims: &Self::Claims) -> Option<&str> {
        None
    }
}

pin_project! {
    /// Zero-`Box::pin` future returned by [`BearerAuth`].
    #[project = BearerAuthFutureProj]
    pub enum BearerAuthFuture<Claims, Fut> {
        Immediate {
            res: Option<Result<Claims, ApiError>>,
        },
        Pending {
            #[pin]
            fut: Fut,
        },
    }
}

impl<Claims, Fut> Future for BearerAuthFuture<Claims, Fut>
where
    Fut: Future<Output = Result<Claims, ApiError>>,
{
    type Output = Result<Claims, ApiError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project() {
            BearerAuthFutureProj::Immediate { res } => {
                Poll::Ready(res.take().unwrap_or_else(|| {
                    Err(ApiError::unauthenticated(
                        "UNAUTHENTICATED",
                        "Authentication required",
                    ))
                }))
            }
            BearerAuthFutureProj::Pending { fut } => fut.poll(cx),
        }
    }
}

/// Closure-backed `Authorization: Bearer <token>` [`Authenticator`] adapter for lightweight
/// services (zero `Box::pin`).
pub struct BearerAuth<F, Claims, Fut> {
    verify: F,
    _marker: PhantomData<fn(String) -> (Claims, Fut)>,
}

impl<F, Claims, Fut> fmt::Debug for BearerAuth<F, Claims, Fut> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BearerAuth").finish_non_exhaustive()
    }
}

impl<F, Claims, Fut> BearerAuth<F, Claims, Fut>
where
    F: Fn(String) -> Fut + Send + Sync + 'static,
    Claims: Clone + Send + Sync + 'static,
    Fut: Future<Output = Result<Claims, ApiError>> + Send + 'static,
{
    /// Wraps an async token-verification closure into an [`Authenticator`].
    #[must_use]
    pub const fn verify(verify: F) -> Self {
        Self {
            verify,
            _marker: PhantomData,
        }
    }
}

impl<F, Claims, Fut> Authenticator for BearerAuth<F, Claims, Fut>
where
    F: Fn(String) -> Fut + Send + Sync + 'static,
    Claims: Clone + Send + Sync + 'static,
    Fut: Future<Output = Result<Claims, ApiError>> + Send + 'static,
{
    type Claims = Claims;
    type Future = BearerAuthFuture<Claims, Fut>;

    fn authenticate(&self, parts: &Parts) -> Self::Future {
        match extract_bearer_token(parts) {
            Ok(tok) => BearerAuthFuture::Pending {
                fut: (self.verify)(tok),
            },
            Err(err) => BearerAuthFuture::Immediate {
                res: Some(Err(err)),
            },
        }
    }
}

fn extract_bearer_token(parts: &Parts) -> Result<String, ApiError> {
    let raw = match single_header_value(&parts.headers, AUTHORIZATION) {
        Ok(Some(val)) => val,
        Ok(None) => {
            return Err(ApiError::unauthenticated(
                "UNAUTHENTICATED",
                "Authentication required",
            ));
        }
        Err(SingleHeaderError::Duplicate) => {
            return Err(ApiError::unauthenticated(
                "UNAUTHENTICATED",
                "Duplicate Authorization header",
            ));
        }
        Err(SingleHeaderError::InvalidText) => {
            return Err(ApiError::unauthenticated(
                "UNAUTHENTICATED",
                "Invalid Authorization header",
            ));
        }
    };
    let token = parse_bearer_authorization(raw)
        .map_err(|_| ApiError::unauthenticated("UNAUTHENTICATED", "Invalid Bearer credentials"))?;
    Ok(token.to_owned())
}

/// Authenticated claims extractor populated by [`AuthLayer`].
///
/// **Fail-Closed Guarantee**: if a handler extracts [`AuthClaims<T>`] on a route where
/// [`AuthLayer`] was not mounted (or did not populate `T`), extraction fails closed with
/// `401 UNAUTHENTICATED` + `Cache-Control: no-store`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthClaims<T>(pub T);

impl<T> AuthClaims<T> {
    /// Unwraps the inner authenticated claims value.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for AuthClaims<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for AuthClaims<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<S, T> FromRequestParts<S> for AuthClaims<T>
where
    S: Send + Sync,
    T: Clone + Send + Sync + 'static,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Self>()
            .cloned()
            .ok_or_else(|| ApiError::unauthenticated("UNAUTHENTICATED", "Authentication required"))
    }
}

/// Optional authenticated claims extractor returning `OptionalAuthClaims(None)` when no
/// credentials were supplied (typically paired with [`AuthLayer::optional`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionalAuthClaims<T>(pub Option<T>);

impl<T> OptionalAuthClaims<T> {
    /// Unwraps the optional claims value.
    #[must_use]
    pub fn into_inner(self) -> Option<T> {
        self.0
    }
}

impl<S, T> FromRequestParts<S> for OptionalAuthClaims<T>
where
    S: Send + Sync,
    T: Clone + Send + Sync + 'static,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts.extensions.get::<AuthClaims<T>>().map(|c| c.0.clone()),
        ))
    }
}

/// Tower [`Layer`] enforcing authentication via an [`Authenticator`] and attaching
/// [`AuthClaims<A::Claims>`] to request extensions.
pub struct AuthLayer<A> {
    authenticator: Arc<A>,
    optional: bool,
}

impl<A> Clone for AuthLayer<A> {
    fn clone(&self) -> Self {
        Self {
            authenticator: Arc::clone(&self.authenticator),
            optional: self.optional,
        }
    }
}

impl<A> fmt::Debug for AuthLayer<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthLayer")
            .field("optional", &self.optional)
            .finish_non_exhaustive()
    }
}

impl<A: Authenticator> AuthLayer<A> {
    /// Creates a required authentication layer rejecting unauthenticated requests fail-closed
    /// with `401` + `Cache-Control: no-store`.
    #[must_use]
    pub fn new(authenticator: A) -> Self {
        Self {
            authenticator: Arc::new(authenticator),
            optional: false,
        }
    }

    /// Creates an optional authentication layer that allows requests for which
    /// [`Authenticator::has_credentials`] returns `false` to pass through as anonymous while still
    /// rejecting invalid credentials fail-closed with `401` + `Cache-Control: no-store`.
    #[must_use]
    pub fn optional(authenticator: A) -> Self {
        Self {
            authenticator: Arc::new(authenticator),
            optional: true,
        }
    }
}

impl<S, A: Authenticator> Layer<S> for AuthLayer<A> {
    type Service = AuthService<S, A>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthService {
            inner,
            authenticator: Arc::clone(&self.authenticator),
            optional: self.optional,
        }
    }
}

/// Tower [`Service`] produced by [`AuthLayer`].
pub struct AuthService<S, A> {
    inner: S,
    authenticator: Arc<A>,
    optional: bool,
}

impl<S: Clone, A> Clone for AuthService<S, A> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            authenticator: Arc::clone(&self.authenticator),
            optional: self.optional,
        }
    }
}

impl<S: fmt::Debug, A> fmt::Debug for AuthService<S, A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthService")
            .field("inner", &self.inner)
            .field("optional", &self.optional)
            .finish_non_exhaustive()
    }
}

pin_project! {
    /// Zero-`Box::pin` state-machine future returned by [`AuthService`].
    #[project = AuthFutureProj]
    pub enum AuthFuture<A, S, ReqBody>
    where
        A: Authenticator,
        S: Service<Request<ReqBody>, Response = Response<Body>>,
    {
        Authenticating {
            #[pin]
            auth_fut: A::Future,
            parts: Option<Parts>,
            body: Option<ReqBody>,
            inner: Option<S>,
        },
        Calling {
            #[pin]
            inner_fut: S::Future,
        },
    }
}

impl<A, S, ReqBody> Future for AuthFuture<A, S, ReqBody>
where
    A: Authenticator,
    S: Service<Request<ReqBody>, Response = Response<Body>>,
{
    type Output = Result<Response<Body>, S::Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        loop {
            let next_fut = match self.as_mut().project() {
                AuthFutureProj::Calling { inner_fut } => return inner_fut.poll(cx),
                AuthFutureProj::Authenticating {
                    auth_fut,
                    parts,
                    body,
                    inner,
                } => {
                    let outcome = match auth_fut.poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(res) => res,
                    };
                    let Some(mut req_parts) = parts.take() else {
                        return Poll::Ready(Ok(ApiError::internal(
                            "AUTH_STATE_ERROR",
                            "Internal Server Error",
                        )
                        .with_no_store()
                        .into_response_for_extensions(&axum::http::Extensions::new())));
                    };
                    match outcome {
                        Ok(claims) => {
                            if let Some(sub) = A::subject_id(&claims) {
                                tracing::Span::current().record("enduser.id", sub);
                            }
                            req_parts.extensions.insert(AuthClaims(claims));
                            let Some(req_body) = body.take() else {
                                return Poll::Ready(Ok(ApiError::internal(
                                    "AUTH_STATE_ERROR",
                                    "Internal Server Error",
                                )
                                .with_no_store()
                                .into_response_for_extensions(&req_parts.extensions)));
                            };
                            let Some(mut svc) = inner.take() else {
                                return Poll::Ready(Ok(ApiError::internal(
                                    "AUTH_STATE_ERROR",
                                    "Internal Server Error",
                                )
                                .with_no_store()
                                .into_response_for_extensions(&req_parts.extensions)));
                            };
                            svc.call(Request::from_parts(req_parts, req_body))
                        }
                        Err(api_err) => {
                            return Poll::Ready(Ok(api_err
                                .with_no_store()
                                .into_response_for_extensions(&req_parts.extensions)));
                        }
                    }
                }
            };
            self.set(AuthFuture::Calling {
                inner_fut: next_fut,
            });
        }
    }
}

impl<S, A, ReqBody> Service<Request<ReqBody>> for AuthService<S, A>
where
    S: Service<Request<ReqBody>, Response = Response<Body>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    A: Authenticator,
    ReqBody: Send + 'static,
{
    type Response = Response<Body>;
    type Error = S::Error;
    type Future = AuthFuture<A, S, ReqBody>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let ready_clone = self.inner.clone();
        let mut ready_inner = std::mem::replace(&mut self.inner, ready_clone);

        let (parts, body) = req.into_parts();
        if self.optional && !self.authenticator.has_credentials(&parts) {
            return AuthFuture::Calling {
                inner_fut: ready_inner.call(Request::from_parts(parts, body)),
            };
        }

        let auth_fut = self.authenticator.authenticate(&parts);
        AuthFuture::Authenticating {
            auth_fut,
            parts: Some(parts),
            body: Some(body),
            inner: Some(ready_inner),
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::to_bytes;
    use axum::http::{HeaderValue, StatusCode, header};
    use axum::routing::get;
    use tower::ServiceExt as _;

    use crate::routing::{HttpPolicyConfig, RouterPolicyExt as _};

    use super::*;

    #[tokio::test]
    async fn auth_claims_fail_closed_without_middleware_and_bearer_auth_verifies_tokens()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Missing middleware -> AuthClaims fails closed with 401 + Cache-Control: no-store.
        let unguarded = Router::new().route(
            "/secret",
            get(|AuthClaims(user): AuthClaims<String>| async move { user }),
        );
        let resp = unguarded
            .oneshot(Request::builder().uri("/secret").body(Body::empty())?)
            .await?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );

        // 2. BearerAuth verifies valid tokens and rejects missing/invalid tokens.
        let auth = BearerAuth::verify(|token: String| async move {
            if token == "valid-token" {
                Ok("alice".to_owned())
            } else {
                Err(ApiError::unauthenticated("INVALID_TOKEN", "Invalid token"))
            }
        });

        let app = Router::new()
            .route(
                "/me",
                get(|AuthClaims(user): AuthClaims<String>| async move { user }),
            )
            .with_auth(auth)
            .with_http_policy({
                let mut p = HttpPolicyConfig::default();
                if let Some(ctx) = p.request_context.as_mut() {
                    ctx.http_trace = false;
                }
                p
            });

        let unauth = app
            .clone()
            .oneshot(Request::builder().uri("/me").body(Body::empty())?)
            .await?;
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            unauth.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );

        let bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header(header::AUTHORIZATION, "Bearer wrong")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

        let ok = app
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header(header::AUTHORIZATION, "Bearer valid-token")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(ok.status(), StatusCode::OK);
        let body = to_bytes(ok.into_body(), 1024).await?;
        assert_eq!(&body[..], b"alice");
        Ok(())
    }

    #[tokio::test]
    async fn optional_auth_allows_anonymous_but_rejects_invalid_credentials()
    -> Result<(), Box<dyn std::error::Error>> {
        let auth = BearerAuth::verify(|token: String| async move {
            if token == "good" {
                Ok("bob".to_owned())
            } else {
                Err(ApiError::unauthenticated("INVALID_TOKEN", "Bad token"))
            }
        });

        let app = Router::new()
            .route(
                "/feed",
                get(
                    |OptionalAuthClaims(user): OptionalAuthClaims<String>| async move {
                        user.unwrap_or_else(|| "anon".to_owned())
                    },
                ),
            )
            .with_optional_auth(auth)
            .with_http_policy({
                let mut p = HttpPolicyConfig::default();
                if let Some(ctx) = p.request_context.as_mut() {
                    ctx.http_trace = false;
                }
                p
            });

        let anon = app
            .clone()
            .oneshot(Request::builder().uri("/feed").body(Body::empty())?)
            .await?;
        assert_eq!(anon.status(), StatusCode::OK);
        assert_eq!(&to_bytes(anon.into_body(), 1024).await?[..], b"anon");

        let authed = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/feed")
                    .header(header::AUTHORIZATION, "Bearer good")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(authed.status(), StatusCode::OK);
        assert_eq!(&to_bytes(authed.into_body(), 1024).await?[..], b"bob");

        let invalid = app
            .oneshot(
                Request::builder()
                    .uri("/feed")
                    .header(header::AUTHORIZATION, "Bearer nope")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(invalid.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    }
}
