//! Axum bridge to `svrkit-tower`'s zero-`Box::pin`, zero-`task_local!`
//! [`RequestContextLayer`] with Axum [`MatchedPath`] route-template extraction.

use axum::Router;
use axum::extract::MatchedPath;
use svrkit_tower::UNMATCHED_ROUTE_LABEL;
pub use svrkit_tower::{
    CompletionBody, RequestCompletion, RequestContextConfig, RequestContextHook,
    RequestContextLayer, RequestContextService, RequestOutcome, ResponseMetaSlot,
};

/// Canonical alias for [`RequestContextConfig`].
pub type ObservationConfig = RequestContextConfig;
/// Canonical alias for [`RequestContextHook`].
pub use svrkit_tower::RequestContextHook as ObservationHook;

/// Attaches Axum's [`MatchedPath`] route-template extractor to `config` (collapsing unmatched
/// `404` requests to [`UNMATCHED_ROUTE_LABEL`] `"__unmatched__"` to prevent high-cardinality
/// metric/span label explosions) and installs [`RequestContextLayer`] on `router`.
pub fn with_request_context<S>(router: Router<S>, config: RequestContextConfig) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let config = config.with_route_extractor(|parts| {
        Some(parts.extensions.get::<MatchedPath>().map_or_else(
            || UNMATCHED_ROUTE_LABEL.to_owned(),
            |matched| matched.as_str().to_owned(),
        ))
    });
    router.layer(RequestContextLayer::new(config))
}

/// Alias for [`with_request_context`].
pub fn with_observation<S>(router: Router<S>, config: ObservationConfig) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    with_request_context(router, config)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::body::Body;
    use axum::extract::Extension;
    use axum::http::response::Parts as ResponseParts;
    use axum::http::{HeaderName, HeaderValue, Request, StatusCode};
    use axum::routing::get;
    use svrkit_core::EpochMs;
    use svrkit_core::runtime::EpochClock;
    use tower::ServiceExt as _;

    use crate::observation::{
        CorrelationIdStrategy, HEADER_CORRELATION_ID, HEADER_REQUEST_ID, RequestContext,
        is_canonical_uuid,
    };

    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct ResponseTag(&'static str);

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct RecordedCompletion {
        route: String,
        method: &'static str,
        status: Option<u16>,
        outcome: RequestOutcome,
        correlation_id: String,
        request_id: String,
        tag: Option<ResponseTag>,
    }

    #[derive(Default)]
    struct TestHook(Mutex<Vec<RecordedCompletion>>);

    impl RequestContextHook for TestHook {
        fn on_response(
            &self,
            _ctx: &RequestContext,
            parts: &mut ResponseParts,
            meta: &mut ResponseMetaSlot,
        ) {
            meta.set(ResponseTag(if parts.status.is_success() {
                "ok"
            } else {
                "err"
            }));
            parts.headers.insert(
                HeaderName::from_static("x-hook-seen"),
                HeaderValue::from_static("1"),
            );
        }

        fn on_finish(&self, completion: &RequestCompletion<'_>) {
            if let Ok(mut guard) = self.0.lock() {
                guard.push(RecordedCompletion {
                    route: completion.route.to_owned(),
                    method: completion.method,
                    status: completion.status,
                    outcome: completion.outcome,
                    correlation_id: completion.correlation_id.to_owned(),
                    request_id: completion.request_id.to_owned(),
                    tag: completion.response_meta::<ResponseTag>().cloned(),
                });
            }
        }
    }

    #[tokio::test]
    async fn request_context_layer_populates_extensions_matched_route_and_hooks()
    -> Result<(), Box<dyn std::error::Error>> {
        #[derive(Clone)]
        struct TenantTag(String);

        let clock = EpochClock::fixed(EpochMs::from_millis(1_760_000_000_500));
        let hook = Arc::new(TestHook::default());

        let router = Router::new().route(
            "/v1/items/{id}",
            get(|Extension(ctx): Extension<RequestContext>| async move {
                let tenant = ctx
                    .extra::<TenantTag>()
                    .map(|t| t.0.clone())
                    .unwrap_or_default();
                format!(
                    "{tenant}|{}|{}",
                    ctx.correlation_id(),
                    ctx.started_at().as_millis()
                )
            }),
        );

        let config = RequestContextConfig::new()
            .with_clock(clock)
            .with_strategy(CorrelationIdStrategy::PreferCorrelationThenRequestId)
            .with_http_trace(true)
            .with_hook(Arc::clone(&hook) as Arc<dyn RequestContextHook>)
            .with_context_enricher(|parts, ctx| {
                let tenant = parts
                    .headers
                    .get("x-tenant")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("default")
                    .to_owned();
                ctx.set_extra(TenantTag(tenant));
            });

        let app = with_request_context(router, config);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/v1/items/42")
                    .header(HEADER_CORRELATION_ID, "corr-abc")
                    .header(HEADER_REQUEST_ID, "req-xyz")
                    .header("x-tenant", "acme")
                    .body(Body::empty())?,
            )
            .await?;

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(HEADER_CORRELATION_ID),
            Some(&HeaderValue::from_static("corr-abc"))
        );
        assert_eq!(
            resp.headers().get(HEADER_REQUEST_ID),
            Some(&HeaderValue::from_static("req-xyz"))
        );
        assert_eq!(
            resp.headers().get("x-hook-seen"),
            Some(&HeaderValue::from_static("1"))
        );

        let body = axum::body::to_bytes(resp.into_body(), 256).await?;
        assert_eq!(body.as_ref(), b"acme|corr-abc|1760000000500");

        let completions = hook.0.lock().map_err(|_| "lock poisoned")?.clone();
        assert_eq!(completions.len(), 1);
        let first = completions.first().ok_or("missing completion")?;
        assert_eq!(first.route, "/v1/items/{id}");
        assert_eq!(first.method, "GET");
        assert_eq!(first.status, Some(200));
        assert_eq!(first.outcome, RequestOutcome::Headers);
        assert_eq!(first.tag, Some(ResponseTag("ok")));
        Ok(())
    }

    #[tokio::test]
    async fn canonical_uuid_strategy_and_drop_hook_work() -> Result<(), Box<dyn std::error::Error>>
    {
        let clock = EpochClock::fixed(EpochMs::from_millis(1_760_000_001_000));
        let router = Router::new().route("/ping", get(|| async { "pong" }));
        let app = with_request_context(
            router,
            RequestContextConfig::new()
                .with_clock(clock)
                .with_strategy(CorrelationIdStrategy::CanonicalUuidOrGenerate),
        );

        let resp_uuid = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ping")
                    .header(HEADER_REQUEST_ID, "550E8400-E29B-41D4-A716-446655440000")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(
            resp_uuid.headers().get(HEADER_CORRELATION_ID),
            Some(&HeaderValue::from_static(
                "550e8400-e29b-41d4-a716-446655440000"
            ))
        );

        let resp_non_uuid = app
            .oneshot(
                Request::builder()
                    .uri("/ping")
                    .header(HEADER_REQUEST_ID, "ext-req-99")
                    .body(Body::empty())?,
            )
            .await?;
        let corr = resp_non_uuid
            .headers()
            .get(HEADER_CORRELATION_ID)
            .and_then(|v| v.to_str().ok())
            .ok_or("missing correlation id")?;
        assert!(is_canonical_uuid(corr));
        assert_eq!(
            resp_non_uuid.headers().get(HEADER_REQUEST_ID),
            Some(&HeaderValue::from_static("ext-req-99"))
        );
        Ok(())
    }
}
