//! Bounded, fail-closed inbound webhook verification layer and [`VerifiedWebhook`] extractor.
//!
//! Reads raw request bytes up to a strict byte ceiling, verifies authenticity and replay window
//! against a synchronous [`crate::protocol::WebhookVerifier`] using an injectable [`EpochClock`],
//! and yields [`VerifiedWebhook`] without writing idempotency state outside the handler's
//! database transaction.

use std::fmt;
use std::sync::Arc;
use std::task::{Context, Poll};

use crate::protocol::{
    VerifiedWebhookMeta, WebhookHeaders, WebhookVerificationError, WebhookVerifier,
};
use axum::body::Bytes;
use axum::extract::{FromRequest, Request};
use axum::http::header;
use serde::de::DeserializeOwned;
use svrkit_core::runtime::clock::EpochClock;
use svrkit_core::{ApplicationError, Clock as _};
use tower::{Layer, Service};

use crate::extract::body::is_length_limit_error;
use crate::response::ApiError;

/// Default maximum inbound webhook body size (`256 KiB`).
pub const DEFAULT_MAX_WEBHOOK_BODY_BYTES: usize = 256 * 1024;

/// Configuration attached to webhook routes by [`WebhookVerifyLayer`].
#[derive(Clone)]
pub struct WebhookVerifyPolicy {
    verifier: Arc<dyn WebhookVerifier>,
    clock: EpochClock,
    max_body_bytes: usize,
}

impl fmt::Debug for WebhookVerifyPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookVerifyPolicy")
            .field("provider", &self.verifier.provider_name())
            .field("max_body_bytes", &self.max_body_bytes)
            .finish()
    }
}

impl WebhookVerifyPolicy {
    /// Creates a webhook verification configuration using the system clock and
    /// [`DEFAULT_MAX_WEBHOOK_BODY_BYTES`].
    #[must_use]
    pub fn new(verifier: Arc<dyn WebhookVerifier>) -> Self {
        Self {
            verifier,
            clock: EpochClock::system(),
            max_body_bytes: DEFAULT_MAX_WEBHOOK_BODY_BYTES,
        }
    }

    /// Injects a controllable [`EpochClock`] for deterministic replay-window evaluation.
    #[must_use]
    pub fn with_clock(mut self, clock: EpochClock) -> Self {
        self.clock = clock;
        self
    }

    /// Overrides the maximum allowed raw webhook body size in bytes.
    #[must_use]
    pub const fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    #[must_use]
    pub fn verifier(&self) -> &Arc<dyn WebhookVerifier> {
        &self.verifier
    }

    #[must_use]
    pub const fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }
}

/// Tower layer attaching [`WebhookVerifyPolicy`] to request extensions for [`VerifiedWebhook`].
#[derive(Debug, Clone)]
pub struct WebhookVerifyLayer {
    config: WebhookVerifyPolicy,
}

impl WebhookVerifyLayer {
    #[must_use]
    pub const fn new(config: WebhookVerifyPolicy) -> Self {
        Self { config }
    }
}

impl<S> Layer<S> for WebhookVerifyLayer {
    type Service = WebhookVerifyService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        WebhookVerifyService {
            inner,
            config: self.config.clone(),
        }
    }
}

/// Tower service produced by [`WebhookVerifyLayer`].
#[derive(Debug, Clone)]
pub struct WebhookVerifyService<S> {
    inner: S,
    config: WebhookVerifyPolicy,
}

impl<S, ReqBody> Service<axum::http::Request<ReqBody>> for WebhookVerifyService<S>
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
        req.extensions_mut().insert(self.config.clone());
        self.inner.call(req)
    }
}

/// Authenticated, bounded inbound webhook request extracted by [`FromRequest`].
///
/// Handlers open their own database transaction after extraction to atomically record event
/// deduplication (`provider_event_id`) alongside domain state updates.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedWebhook {
    pub meta: VerifiedWebhookMeta,
    pub headers: Vec<(String, String)>,
    pub raw_body: Bytes,
}

impl fmt::Debug for VerifiedWebhook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedWebhook")
            .field("meta", &self.meta)
            .field("header_count", &self.headers.len())
            .field("body_len", &self.raw_body.len())
            .finish()
    }
}

impl VerifiedWebhook {
    /// Returns a case-insensitive [`WebhookHeaders`] view over the verified request headers.
    #[must_use]
    pub fn webhook_headers(&self) -> WebhookHeaders<'_> {
        WebhookHeaders::from_pairs(&self.headers)
    }

    /// Returns the first header matching `name` (ASCII case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.webhook_headers().get(name)
    }

    /// Parses the verified raw body as JSON, returning a `400 INVALID_JSON` Problem error on
    /// malformed payloads.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, ApiError> {
        serde_json::from_slice(&self.raw_body).map_err(|_| {
            ApiError::new(
                ApplicationError::bad_request("INVALID_JSON", "Invalid JSON webhook body")
                    .with_detail("Verified webhook payload is not valid JSON"),
            )
        })
    }
}

impl<S: Send + Sync> FromRequest<S> for VerifiedWebhook {
    type Rejection = ApiError;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
        let (parts, body) = req.into_parts();
        let Some(config) = parts.extensions.get::<WebhookVerifyPolicy>().cloned() else {
            return Err(ApiError::new(ApplicationError::internal(
                "WEBHOOK_VERIFIER_UNCONFIGURED",
                "Webhook verifier is not configured for this route",
            )));
        };

        if let Some(len_val) = parts.headers.get(header::CONTENT_LENGTH)
            && let Ok(len_str) = len_val.to_str()
            && let Ok(declared_len) = len_str.trim().parse::<usize>()
            && declared_len > config.max_body_bytes
        {
            return Err(payload_too_large_error());
        }

        let raw_body = axum::body::to_bytes(body, config.max_body_bytes)
            .await
            .map_err(|err| {
                if is_length_limit_error(&err) {
                    payload_too_large_error()
                } else {
                    ApiError::new(
                        ApplicationError::bad_request(
                            "INVALID_WEBHOOK_BODY",
                            "Failed to read webhook request body",
                        )
                        .with_detail("Webhook body could not be read within bounds"),
                    )
                }
            })?;

        let headers: Vec<(String, String)> = parts
            .headers
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|val| (k.as_str().to_owned(), val.to_owned()))
            })
            .collect();

        let header_view = WebhookHeaders::from_pairs(&headers);
        let now = config.clock.now_ms();
        let meta = config
            .verifier
            .verify(&header_view, &raw_body, now)
            .map_err(map_verification_error)?;

        Ok(Self {
            meta,
            headers,
            raw_body,
        })
    }
}

fn payload_too_large_error() -> ApiError {
    ApiError::new(
        ApplicationError::payload_too_large("PAYLOAD_TOO_LARGE", "Payload Too Large")
            .with_detail("Webhook body exceeds configured byte limit"),
    )
}

fn map_verification_error(err: WebhookVerificationError) -> ApiError {
    match err {
        WebhookVerificationError::PayloadTooLarge => payload_too_large_error(),
        WebhookVerificationError::MissingHeader { .. }
        | WebhookVerificationError::DuplicateHeader { .. }
        | WebhookVerificationError::MalformedHeader { .. } => ApiError::new(
            ApplicationError::unauthenticated(
                "WEBHOOK_SIGNATURE_INVALID",
                "Invalid webhook signature",
            )
            .with_detail("Required webhook signature headers are missing or malformed"),
        ),
        WebhookVerificationError::TimestampOutOfWindow => ApiError::new(
            ApplicationError::unauthenticated(
                "WEBHOOK_SIGNATURE_INVALID",
                "Invalid webhook signature",
            )
            .with_detail("Webhook timestamp is outside the allowed replay window"),
        ),
        WebhookVerificationError::UnknownKeyId
        | WebhookVerificationError::InvalidSignature
        | WebhookVerificationError::VerificationFailed(_) => ApiError::new(
            ApplicationError::unauthenticated(
                "WEBHOOK_SIGNATURE_INVALID",
                "Invalid webhook signature",
            )
            .with_detail("Webhook signature verification failed"),
        ),
    }
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use std::time::Duration;

    use crate::protocol::{HmacSha256WebhookVerifier, ReplayWindow, sign_hmac_webhook_payload};
    use axum::Json;
    use axum::body::Body;
    use axum::http::{Request as HttpRequest, StatusCode};
    use axum::routing::post;
    use serde::Deserialize;
    use serde_json::{Value, json};
    use svrkit_core::{EpochSecs, SecretString};
    use tower::ServiceExt as _;

    use super::*;

    #[derive(Debug, Deserialize)]
    struct HookEvent {
        id: String,
    }

    async fn echo_hook(hook: VerifiedWebhook) -> Result<Json<Value>, ApiError> {
        let parsed: HookEvent = hook.json()?;
        Ok(Json(json!({
            "provider": hook.meta.provider,
            "event_id": hook.meta.event_id,
            "body_id": parsed.id,
        })))
    }

    #[tokio::test]
    async fn verified_webhook_accepts_valid_and_rejects_oversized_stale_or_unconfigured() {
        let secret = SecretString::from_str_value("whsec_axum_test");
        let verifier = Arc::new(
            HmacSha256WebhookVerifier::new("acme", secret.clone())
                .with_event_id_header("x-event-id")
                .with_replay_window(ReplayWindow::from_secs(60)),
        );
        let clock = EpochClock::fixed(svrkit_core::EpochMs::from_millis(1_700_000_010_000));
        let cfg = WebhookVerifyPolicy::new(verifier)
            .with_clock(clock.clone())
            .with_max_body_bytes(64);

        let app = axum::Router::new()
            .route("/hooks/acme", post(echo_hook))
            .layer(WebhookVerifyLayer::new(cfg));

        let body = br#"{"id":"evt-1"}"#;
        let sig = sign_hmac_webhook_payload(&secret, EpochSecs::from_secs(1_700_000_000), body);

        let ok_req = HttpRequest::builder()
            .method("POST")
            .uri("/hooks/acme")
            .header("x-webhook-signature", sig.clone())
            .header("x-event-id", "hdr-evt-1")
            .body(Body::from(&body[..]))
            .expect("req");
        let resp = app.clone().oneshot(ok_req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
        let raw = axum::body::to_bytes(resp.into_body(), 4096)
            .await
            .expect("bytes");
        let v: Value = serde_json::from_slice(&raw).expect("json");
        assert_eq!(v["provider"], "acme");
        assert_eq!(v["event_id"], "hdr-evt-1");
        assert_eq!(v["body_id"], "evt-1");

        // Oversized body -> 413 PAYLOAD_TOO_LARGE
        let big = vec![b'a'; 128];
        let big_req = HttpRequest::builder()
            .method("POST")
            .uri("/hooks/acme")
            .header("x-webhook-signature", sig.clone())
            .body(Body::from(big))
            .expect("big req");
        let resp = app.clone().oneshot(big_req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // Stale timestamp after advancing clock -> 401 WEBHOOK_SIGNATURE_INVALID
        clock.advance(Duration::from_secs(120));
        let stale_req = HttpRequest::builder()
            .method("POST")
            .uri("/hooks/acme")
            .header("x-webhook-signature", sig)
            .body(Body::from(&body[..]))
            .expect("stale req");
        let resp = app.oneshot(stale_req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let err_bytes = axum::body::to_bytes(resp.into_body(), 4096)
            .await
            .expect("bytes");
        let err_json: Value = serde_json::from_slice(&err_bytes).expect("problem json");
        assert_eq!(err_json["code"], "WEBHOOK_SIGNATURE_INVALID");
        assert!(!String::from_utf8_lossy(&err_bytes).contains("whsec_axum_test"));

        // Unconfigured route fails closed with 500.
        let unconfigured = axum::Router::new().route("/hooks/raw", post(echo_hook));
        let req = HttpRequest::builder()
            .method("POST")
            .uri("/hooks/raw")
            .body(Body::from(&body[..]))
            .expect("req");
        let resp = unconfigured.oneshot(req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
