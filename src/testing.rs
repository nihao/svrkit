//! Test support helpers gated behind the `test-support` feature.

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use bytes::Bytes;
use tower::ServiceExt as _;

use crate::host::HostContext;

/// Helpers for constructing isolated [`HostContext`] instances in tests.
pub struct TestHost;

impl TestHost {
    /// Creates a fresh [`HostContext`] with independent lifecycle, shutdown signal, and readiness monitor.
    #[must_use]
    pub fn context() -> HostContext {
        HostContext::new()
    }
}

/// Dispatches a single in-process HTTP request against `router` using `tower::ServiceExt::oneshot`
/// and collects the full response status, headers, and body bytes.
pub async fn send_request(
    router: Router,
    req: Request<Body>,
) -> Result<(StatusCode, HeaderMap, Bytes), axum::Error> {
    let response = router.oneshot(req).await.unwrap_or_else(|err| match err {});
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    Ok((status, headers, body))
}

#[cfg(test)]
mod tests {
    use axum::routing::get;

    use super::*;

    #[tokio::test]
    async fn test_host_and_send_request_drive_router_in_process() {
        let ctx = TestHost::context();
        ctx.readiness
            .refresh_once(|| async { Ok::<(), &'static str>(()) })
            .await
            .unwrap();
        let readiness = ctx.readiness.handle();

        let app = Router::new().route(
            "/healthz",
            get(move || {
                let r = readiness.clone();
                async move {
                    if r.is_ready() {
                        (StatusCode::OK, "ready")
                    } else {
                        (StatusCode::SERVICE_UNAVAILABLE, "not-ready")
                    }
                }
            }),
        );

        let (status, _headers, body) = send_request(
            app.clone(),
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], b"ready");

        ctx.lifecycle.begin_shutdown();
        let (status2, _headers2, body2) = send_request(
            app,
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(status2, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(&body2[..], b"not-ready");
    }
}
