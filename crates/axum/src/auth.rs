//! Lightweight, fail-closed authentication slot for `svrkit-axum` (zero `tokio::task_local!`).
//!
//! - [`Authenticator`]: async RPITIT authentication trait for custom, closure, or `svrkit-authn`
//!   authenticators.
//! - [`BearerAuth`]: ergonomic closure adapter extracting `Authorization: Bearer <token>` via
//!   `svrkit-http` and failing closed with `401 UNAUTHENTICATED + Cache-Control: no-store`.
//! - [`AuthClaims<T>`] & [`OptionalAuthClaims<T>`]: Axum `FromRequestParts` extractors (missing
//!   middleware on [`AuthClaims<T>`] fails closed with `401 UNAUTHENTICATED + no-store`).
//! - [`AuthLayer<A>`] / [`crate::RouterPolicyExt::with_auth`]: Tower middleware verifying requests
//!   and attaching claims into request extensions.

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
use svrkit_http::auth_header::parse_bearer_authorization;
use tower::{Layer, Service};

use crate::response::ApiError;

/// Protocol-agnostic request authenticator mounted via [`AuthLayer`] or
/// [`crate::RouterPolicyExt::with_auth`].
pub trait Authenticator: Send + Sync + 'static {
    /// Authenticated caller claims attached to request extensions and extracted via
    /// [`AuthClaims<Self::Claims>`].
    type Claims: Clone + Send + Sync + 'static;

    /// Verifies request headers/parts and returns authenticated claims or a fail-closed
    /// [`ApiError`] (automatically tagged with `Cache-Control: no-store`).
    fn authenticate<'a>(
        &'a self,
        parts: &'a Parts,
    ) -> impl Future<Output = Result<Self::Claims, ApiError>> + Send + 'a;

    /// Optional subject identifier logged onto the active `http.request` tracing span.
    fn subject_id(_claims: &Self::Claims) -> Option<&str> {
        None
    }
}

/// Closure-backed `Authorization: Bearer <token>` [`Authenticator`] adapter for lightweight
/// services.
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

    fn authenticate<'a>(
        &'a self,
        parts: &'a Parts,
    ) -> impl Future<Output = Result<Self::Claims, ApiError>> + Send + 'a {
        let token_res = extract_bearer_token(parts);
        let fut = token_res.map(|tok| (self.verify)(tok));
        async move {
            match fut {
                Ok(inner) => inner.await,
                Err(err) => Err(err),
            }
        }
    }
}

fn extract_bearer_token(parts: &Parts) -> Result<String, ApiError> {
    let mut iter = parts.headers.get_all(AUTHORIZATION).iter();
    let Some(first) = iter.next() else {
        return Err(ApiError::unauthenticated(
            "UNAUTHENTICATED",
            "Authentication required",
        ));
    };
    if iter.next().is_some() {
        return Err(ApiError::unauthenticated(
            "UNAUTHENTICATED",
            "Duplicate Authorization header",
        ));
    }
    let raw = first.to_str().map_err(|_| {
        ApiError::unauthenticated("UNAUTHENTICATED", "Invalid Authorization header")
    })?;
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

    /// Creates an optional authentication layer that allows requests **without** an
    /// `Authorization` header to pass through as anonymous while still rejecting invalid
    /// credentials fail-closed with `401` + `Cache-Control: no-store`.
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

impl<S, A, ReqBody> Service<Request<ReqBody>> for AuthService<S, A>
where
    S: Service<Request<ReqBody>, Response = Response<Body>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    A: Authenticator,
    ReqBody: Send + 'static,
{
    type Response = Response<Body>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let authenticator = Arc::clone(&self.authenticator);
        let optional = self.optional;
        let ready_clone = self.inner.clone();
        let mut ready_inner = std::mem::replace(&mut self.inner, ready_clone);

        Box::pin(async move {
            let (mut parts, body) = req.into_parts();
            if optional && !parts.headers.contains_key(AUTHORIZATION) {
                return ready_inner.call(Request::from_parts(parts, body)).await;
            }

            match authenticator.authenticate(&parts).await {
                Ok(claims) => {
                    if let Some(sub) = A::subject_id(&claims) {
                        tracing::Span::current().record("enduser.id", sub);
                    }
                    parts.extensions.insert(AuthClaims(claims));
                    ready_inner.call(Request::from_parts(parts, body)).await
                }
                Err(api_err) => Ok(api_err
                    .with_no_store()
                    .into_response_for_extensions(&parts.extensions)),
            }
        })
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

        // 2. Guarded with BearerAuth::verify closure via RouterPolicyExt::with_auth.
        let auth = BearerAuth::verify(|token: String| async move {
            if token == "good-token" {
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
            .with_http_policy(HttpPolicyConfig::default().with_trace(false));

        let missing = app
            .clone()
            .oneshot(Request::builder().uri("/me").body(Body::empty())?)
            .await?;
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            missing.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );

        let bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header(AUTHORIZATION, "Bearer wrong")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

        let ok = app
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header(AUTHORIZATION, "Bearer good-token")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(ok.status(), StatusCode::OK);
        let body = to_bytes(ok.into_body(), 1024).await?;
        assert_eq!(body.as_ref(), b"alice");
        Ok(())
    }

    #[tokio::test]
    async fn optional_auth_allows_anonymous_but_rejects_invalid_credentials()
    -> Result<(), Box<dyn std::error::Error>> {
        let auth = BearerAuth::verify(|token: String| async move {
            if token == "valid" {
                Ok("bob".to_owned())
            } else {
                Err(ApiError::unauthenticated("INVALID_TOKEN", "Invalid token"))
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
            .with_optional_auth(auth);

        let anon = app
            .clone()
            .oneshot(Request::builder().uri("/feed").body(Body::empty())?)
            .await?;
        assert_eq!(anon.status(), StatusCode::OK);
        assert_eq!(to_bytes(anon.into_body(), 64).await?.as_ref(), b"anon");

        let authed = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/feed")
                    .header(AUTHORIZATION, "Bearer valid")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(authed.status(), StatusCode::OK);
        assert_eq!(to_bytes(authed.into_body(), 64).await?.as_ref(), b"bob");

        let bad = app
            .oneshot(
                Request::builder()
                    .uri("/feed")
                    .header(AUTHORIZATION, "Bearer bad")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            bad.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        Ok(())
    }
}
