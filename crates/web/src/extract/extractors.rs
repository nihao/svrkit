//! Sanitized Problem-JSON Axum 0.8 extractors: [`Json`], [`Query`], [`Path`], and [`ParsedJson`].
//!
//! Raw `serde` / Axum rejection messages are NEVER reflected verbatim in client-facing RFC 9457
//! `detail` strings (preventing internal Rust struct/field/variant disclosure and input reflection),
//! while raw rejection errors are preserved as `.source()` on [`ApplicationError`] for server-side
//! redacted diagnostics.

use core::fmt;
use core::marker::PhantomData;
use core::net::{IpAddr, SocketAddr};
use core::ops::{Deref, DerefMut};
use std::task::{Context, Poll};

use crate::layer::{PeerIp, TrustedProxyPolicy};
use axum::body::Body;
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde::de::DeserializeOwned;
use svrkit_core::ApplicationError;
use tower::{Layer, Service};

use crate::extract::body::is_length_limit_error;
use crate::response::ApiError;

/// Self-contained Problem-JSON [`axum::Json`] extractor AND responder:
/// - On extraction: maps invalid media type -> `415`, oversized body -> `413`, and
///   malformed/incompatible JSON -> sanitized `400 INVALID_JSON`.
/// - On response: serializes `T` as `application/json` and fails closed with `500` Problem JSON
///   (`Cache-Control: no-store`) if serialization fails.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Json<T>(pub T);

impl<T> Json<T> {
    /// Unwraps the inner deserialized value.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for Json<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for Json<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<S, T> FromRequest<S> for Json<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        axum::Json::<T>::from_request(req, state)
            .await
            .map(|axum::Json(value)| Self(value))
            .map_err(map_json_rejection)
    }
}

impl<T: Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        match serde_json::to_vec(&self.0) {
            Ok(bytes) => {
                let mut resp = Response::new(Body::from(bytes));
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                resp
            }
            Err(err) => ApiError::new(ApplicationError::internal_with_source(err))
                .with_no_store()
                .into_response(),
        }
    }
}

fn map_json_rejection(rejection: JsonRejection) -> ApiError {
    match rejection {
        JsonRejection::MissingJsonContentType(err) => ApiError::new(
            ApplicationError::unsupported_media_type(
                "UNSUPPORTED_MEDIA_TYPE",
                "Unsupported Media Type",
            )
            .with_detail("Expected Content-Type: application/json")
            .with_source(err),
        ),
        JsonRejection::BytesRejection(bytes_rej) => {
            if bytes_rej.status() == StatusCode::PAYLOAD_TOO_LARGE
                || is_length_limit_error(&bytes_rej)
            {
                ApiError::new(
                    ApplicationError::payload_too_large("PAYLOAD_TOO_LARGE", "Payload Too Large")
                        .with_detail("Request body exceeds configured byte limit")
                        .with_source(bytes_rej),
                )
            } else {
                ApiError::new(
                    ApplicationError::bad_request("INVALID_JSON", "Invalid JSON request body")
                        .with_detail("Failed to read request body")
                        .with_source(bytes_rej),
                )
            }
        }
        JsonRejection::JsonSyntaxError(err) => ApiError::new(
            ApplicationError::bad_request("INVALID_JSON", "Invalid JSON request body")
                .with_detail("Request body is not valid JSON")
                .with_source(err),
        ),
        JsonRejection::JsonDataError(err) => ApiError::new(
            ApplicationError::bad_request("INVALID_JSON", "Invalid JSON request body")
                .with_detail("Request body does not match expected JSON schema")
                .with_source(err),
        ),
        other => ApiError::new(
            ApplicationError::bad_request("INVALID_JSON", "Invalid JSON request body")
                .with_detail("Request body could not be parsed as JSON")
                .with_source(other),
        ),
    }
}

/// Local Problem-JSON [`axum::extract::Query`] extractor mapping query errors to sanitized
/// `400 INVALID_QUERY`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Query<T>(pub T);

impl<T> Query<T> {
    /// Unwraps the inner deserialized query struct.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for Query<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for Query<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<S, T> FromRequestParts<S> for Query<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        axum::extract::Query::<T>::from_request_parts(parts, state)
            .await
            .map(|axum::extract::Query(value)| Self(value))
            .map_err(map_query_rejection)
    }
}

fn map_query_rejection(rejection: QueryRejection) -> ApiError {
    ApiError::new(
        ApplicationError::bad_request("INVALID_QUERY", "Invalid query parameters")
            .with_detail("Query parameters are malformed or invalid")
            .with_source(rejection),
    )
}

/// Local Problem-JSON [`axum::extract::Path`] extractor mapping path deserialization errors to
/// sanitized `400 INVALID_PATH` and route-definition mismatches to fail-closed `500`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Path<T>(pub T);

impl<T> Path<T> {
    /// Unwraps the inner deserialized path parameters.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for Path<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for Path<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<S, T> FromRequestParts<S> for Path<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        axum::extract::Path::<T>::from_request_parts(parts, state)
            .await
            .map(|axum::extract::Path(value)| Self(value))
            .map_err(map_path_rejection)
    }
}

fn map_path_rejection(rejection: PathRejection) -> ApiError {
    match rejection {
        PathRejection::FailedToDeserializePathParams(err) => ApiError::new(
            ApplicationError::bad_request("INVALID_PATH", "Invalid path parameter")
                .with_detail("Path parameter format is invalid")
                .with_source(err),
        ),
        PathRejection::MissingPathParams(err) => {
            ApiError::new(ApplicationError::internal_with_source(err))
        }
        other => ApiError::new(
            ApplicationError::bad_request("INVALID_PATH", "Invalid path parameter")
                .with_detail("Path parameter format is invalid")
                .with_source(other),
        ),
    }
}

/// Parse-don't-validate JSON extractor: deserializes `Raw` via [`Json`] (`400`/`413`/`415`), then
/// converts `Raw -> Domain` via [`TryFrom`].
pub struct ParsedJson<Raw, Domain> {
    value: Domain,
    _raw: PhantomData<fn() -> Raw>,
}

impl<Raw, Domain: fmt::Debug> fmt::Debug for ParsedJson<Raw, Domain> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ParsedJson").field(&self.value).finish()
    }
}

impl<Raw, Domain> ParsedJson<Raw, Domain> {
    /// Unwraps the validated `Domain` value.
    #[must_use]
    pub fn into_inner(self) -> Domain {
        self.value
    }

    /// Borrows the validated `Domain` value.
    #[must_use]
    pub const fn get(&self) -> &Domain {
        &self.value
    }
}

impl<Raw, Domain> Deref for ParsedJson<Raw, Domain> {
    type Target = Domain;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl<Raw, Domain> DerefMut for ParsedJson<Raw, Domain> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.value
    }
}

impl<S, Raw, Domain> FromRequest<S> for ParsedJson<Raw, Domain>
where
    S: Send + Sync,
    Raw: DeserializeOwned,
    Domain: TryFrom<Raw>,
    Domain::Error: Into<ApplicationError>,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let Json(raw) = Json::<Raw>::from_request(req, state).await?;
        let domain = Domain::try_from(raw).map_err(|err| ApiError::new(err.into()))?;
        Ok(Self {
            value: domain,
            _raw: PhantomData,
        })
    }
}

fn resolve_client_ip(parts: &Parts) -> Option<IpAddr> {
    let policy = parts
        .extensions
        .get::<TrustedProxyPolicy>()
        .cloned()
        .unwrap_or_else(TrustedProxyPolicy::direct);
    let peer_ip = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .or_else(|| parts.extensions.get::<PeerIp>().map(|p| p.0));
    policy.extract_client_ip(&parts.headers, peer_ip)
}

/// Client IP extractor honoring the route's layered [`TrustedProxyPolicy`] (defaulting fail-closed
/// to [`TrustedProxyPolicy::direct`], which ignores spoofed `X-Forwarded-For` headers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientIp(pub IpAddr);

impl ClientIp {
    /// Returns the resolved client [`IpAddr`].
    #[must_use]
    pub const fn ip(self) -> IpAddr {
        self.0
    }
}

impl Deref for ClientIp {
    type Target = IpAddr;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        resolve_client_ip(parts)
            .map(Self)
            .ok_or_else(|| ApiError::internal("MISSING_PEER_IP", "Peer socket IP unavailable"))
    }
}

/// Optional variant of [`ClientIp`] returning `OptionalClientIp(None)` when neither
/// `ConnectInfo<SocketAddr>` nor [`PeerIp`] is present on the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OptionalClientIp(pub Option<IpAddr>);

impl OptionalClientIp {
    /// Unwraps the optional resolved [`IpAddr`].
    #[must_use]
    pub const fn into_inner(self) -> Option<IpAddr> {
        self.0
    }
}

impl<S: Send + Sync> FromRequestParts<S> for OptionalClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(resolve_client_ip(parts)))
    }
}

/// Zero-allocation Tower [`Layer`] attaching a [`TrustedProxyPolicy`] to request extensions for
/// downstream [`ClientIp`] and [`OptionalClientIp`] extractors.
#[derive(Debug, Clone)]
pub struct TrustedProxyPolicyLayer {
    policy: TrustedProxyPolicy,
}

impl TrustedProxyPolicyLayer {
    /// Creates a [`TrustedProxyPolicyLayer`] with `policy`.
    #[must_use]
    pub const fn new(policy: TrustedProxyPolicy) -> Self {
        Self { policy }
    }
}

impl<S> Layer<S> for TrustedProxyPolicyLayer {
    type Service = TrustedProxyPolicyService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        TrustedProxyPolicyService {
            inner,
            policy: self.policy.clone(),
        }
    }
}

/// Tower [`Service`] produced by [`TrustedProxyPolicyLayer`].
#[derive(Debug, Clone)]
pub struct TrustedProxyPolicyService<S> {
    inner: S,
    policy: TrustedProxyPolicy,
}

impl<S, ReqBody> Service<axum::http::Request<ReqBody>> for TrustedProxyPolicyService<S>
where
    S: Service<axum::http::Request<ReqBody>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: axum::http::Request<ReqBody>) -> Self::Future {
        req.extensions_mut().insert(self.policy.clone());
        self.inner.call(req)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use crate::protocol::IdempotencyMismatchPolicy;
    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use axum::routing::{get, post};
    use serde::{Deserialize, Serialize};
    use svrkit_core::IdempotencyPolicy;
    use tower::ServiceExt as _;

    use svrkit_core::RequestDigest;

    use crate::extract::RequiredIdempotencyKey;
    use crate::response::Reply;
    use crate::routing::{HttpPolicyConfig, RouterPolicyExt as _};

    use super::*;

    #[tokio::test]
    async fn client_ip_rejects_spoofed_xff_by_default_and_extracts_under_loopback_preset()
    -> Result<(), Box<dyn std::error::Error>> {
        let handler = get(|ClientIp(ip): ClientIp| async move { ip.to_string() });

        // 1. Default HttpPolicyConfig uses TrustedProxyPolicy::direct() -> ignores X-Forwarded-For!
        let mut no_trace = HttpPolicyConfig::default();
        if let Some(ctx) = no_trace.request_context.as_mut() {
            ctx.http_trace = false;
        }
        let direct_app = Router::new()
            .route("/ip", handler.clone())
            .with_http_policy(no_trace.clone());

        let mut req = Request::builder()
            .uri("/ip")
            .header("x-forwarded-for", "203.0.113.50")
            .body(Body::empty())?;
        req.extensions_mut()
            .insert(PeerIp(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let resp = direct_app.oneshot(req).await?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(to_bytes(resp.into_body(), 64).await?.as_ref(), b"127.0.0.1");

        // 2. Opt-in TrustedProxyPolicy::loopback() trusts 127.0.0.1 and reads rightmost XFF!
        let mut loopback_policy = no_trace;
        loopback_policy.trusted_proxies = TrustedProxyPolicy::loopback();
        let loopback_app = Router::new()
            .route("/ip", handler)
            .with_http_policy(loopback_policy);

        let mut req2 = Request::builder()
            .uri("/ip")
            .header("x-forwarded-for", "198.51.100.1, 203.0.113.50")
            .body(Body::empty())?;
        req2.extensions_mut()
            .insert(PeerIp(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let resp2 = loopback_app.clone().oneshot(req2).await?;
        assert_eq!(resp2.status(), StatusCode::OK);
        assert_eq!(
            to_bytes(resp2.into_body(), 64).await?.as_ref(),
            b"203.0.113.50"
        );

        // 3. Direct non-loopback peer STILL cannot spoof X-Forwarded-For even under loopback()!
        let mut req3 = Request::builder()
            .uri("/ip")
            .header("x-forwarded-for", "10.0.0.1")
            .body(Body::empty())?;
        req3.extensions_mut()
            .insert(PeerIp(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))));
        let resp3 = loopback_app.oneshot(req3).await?;
        assert_eq!(resp3.status(), StatusCode::OK);
        assert_eq!(
            to_bytes(resp3.into_body(), 64).await?.as_ref(),
            b"198.51.100.99"
        );
        Ok(())
    }

    #[tokio::test]
    async fn json_responder_and_idempotent_extractor_work_end_to_end()
    -> Result<(), Box<dyn std::error::Error>> {
        #[derive(Debug, Serialize, Deserialize)]
        struct CreateItem {
            name: String,
        }

        let app = Router::new()
            .route(
                "/items",
                post(
                    |RequiredIdempotencyKey(key): RequiredIdempotencyKey,
                     Json(item): Json<CreateItem>| async move {
                        let sha = RequestDigest::from_canonical_json(&item)
                            .expect("canonical digest")
                            .as_str()
                            .to_owned();
                        Reply::created(serde_json::json!({
                            "op": "items.create",
                            "key": key.as_str(),
                            "sha": sha,
                            "name": item.name,
                        }))
                        .with_etag_version(1)
                        .with_location("/items/1")
                    },
                ),
            )
            .route(
                "/echo",
                post(|Json(item): Json<CreateItem>| async move { Json(item) }),
            )
            .with_http_policy({
                let mut p = HttpPolicyConfig::default();
                if let Some(ctx) = p.request_context.as_mut() {
                    ctx.http_trace = false;
                }
                p.idempotency_policy = Some(IdempotencyPolicy::REQUIRED_160_SAFE);
                p.idempotency_mismatch_policy = Some(IdempotencyMismatchPolicy::Rejected422);
                p
            });

        // Missing required Idempotency-Key -> 400
        let missing_key = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/items")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"name":"widget"}"#))?,
            )
            .await?;
        assert_eq!(missing_key.status(), StatusCode::BAD_REQUEST);

        // Valid idempotent request extracts operation, key, sha256, and body
        let created = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/items")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("idempotency-key", "idem-123")
                    .body(Body::from(r#"{"name":"widget"}"#))?,
            )
            .await?;
        assert_eq!(created.status(), StatusCode::CREATED);
        assert_eq!(
            created.headers().get(header::ETAG),
            Some(&HeaderValue::from_static("\"v1\""))
        );
        assert_eq!(
            created.headers().get(header::LOCATION),
            Some(&HeaderValue::from_static("/items/1"))
        );
        let parsed: serde_json::Value =
            serde_json::from_slice(&to_bytes(created.into_body(), 4096).await?)?;
        assert_eq!(
            parsed.get("op").and_then(serde_json::Value::as_str),
            Some("items.create")
        );
        assert_eq!(
            parsed.get("key").and_then(serde_json::Value::as_str),
            Some("idem-123")
        );
        assert_eq!(
            parsed
                .get("sha")
                .and_then(serde_json::Value::as_str)
                .map(str::len),
            Some(64)
        );

        // Self-contained svrkit_web::Json works as BOTH extractor and responder
        let echo = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/echo")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"name":"pong"}"#))?,
            )
            .await?;
        assert_eq!(echo.status(), StatusCode::OK);
        assert_eq!(
            echo.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static("application/json"))
        );
        let echo_val: CreateItem =
            serde_json::from_slice(&to_bytes(echo.into_body(), 1024).await?)?;
        assert_eq!(echo_val.name, "pong");
        Ok(())
    }
}
