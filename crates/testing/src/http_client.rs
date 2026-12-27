//! Zero-port in-memory [`axum::Router`] adapter for [`svrkit_http_client::HttpClient`].
//!
//! Keeps inbound web-framework (`axum`/`tower`) dependencies strictly out of
//! `svrkit-http-client` by implementing [`svrkit_http_client::OutboundExchange`] in
//! `svrkit-testing`.

use std::fmt;

use axum::Router;
use axum::body::Body;
use bytes::Bytes;
use http::Request;
use http_body_util::BodyExt as _;
use svrkit_core::BoxFuture;
use svrkit_http_client::{
    ExchangeResponse, HttpClient, HttpClientConfig, OutboundBodyStream, OutboundExchange,
    TransportError, TransportFailureKind,
};
use tower::ServiceExt as _;

struct AxumBodyStream {
    body: Body,
}

impl OutboundBodyStream for AxumBodyStream {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, TransportError>> {
        Box::pin(async move {
            loop {
                match self.body.frame().await {
                    Some(Ok(frame)) => {
                        if let Ok(data) = frame.into_data()
                            && !data.is_empty()
                        {
                            return Ok(Some(data));
                        }
                    }
                    Some(Err(_)) => {
                        return Err(TransportError::Transport {
                            kind: TransportFailureKind::Body,
                        });
                    }
                    None => return Ok(None),
                }
            }
        })
    }
}

/// [`OutboundExchange`] implementation dispatching outbound [`HttpClient`] requests directly into
/// an in-memory [`axum::Router`] with truly incremental streaming body delivery.
#[derive(Clone)]
pub struct RouterExchange {
    router: Router,
}

impl fmt::Debug for RouterExchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouterExchange").finish_non_exhaustive()
    }
}

impl RouterExchange {
    /// Wraps an [`axum::Router`] as an [`OutboundExchange`].
    #[must_use]
    pub const fn new(router: Router) -> Self {
        Self { router }
    }
}

impl OutboundExchange for RouterExchange {
    fn exchange(
        &self,
        request: Request<Bytes>,
    ) -> BoxFuture<'_, Result<ExchangeResponse, TransportError>> {
        let router = self.router.clone();
        Box::pin(async move {
            let (parts, bytes) = request.into_parts();
            let axum_body = if bytes.is_empty() {
                Body::empty()
            } else {
                Body::from(bytes)
            };
            let axum_req = Request::from_parts(parts, axum_body);
            let resp = router
                .oneshot(axum_req)
                .await
                .map_err(|_| TransportError::Transport {
                    kind: TransportFailureKind::Exchange,
                })?;

            let (resp_parts, body) = resp.into_parts();
            let content_length = resp_parts
                .headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok());

            Ok(ExchangeResponse::streaming(
                resp_parts.status,
                resp_parts.headers,
                content_length,
                AxumBodyStream { body },
            ))
        })
    }
}

/// Builds a zero-port in-memory [`HttpClient`] dispatching directly into an [`axum::Router`].
///
/// # Example
///
/// ```
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// use axum::Json;
/// use axum::routing::get;
/// use serde_json::{Value, json};
/// use svrkit_http_client::{HttpBaseUrl, HttpClientConfig, RequestOptions};
/// use svrkit_testing::http_client_from_router;
///
/// let app = axum::Router::new().route("/v1/health", get(|| async { Json(json!({ "ok": true })) }));
/// let client = http_client_from_router(HttpClientConfig::default(), app);
///
/// let url = HttpBaseUrl::parse("https://api.example.com/v1/health").unwrap();
/// let body: Value = client.get(&url, &RequestOptions::new()).await.unwrap();
/// assert_eq!(body["ok"], true);
/// # });
/// ```
#[must_use]
pub fn http_client_from_router(config: HttpClientConfig, router: Router) -> HttpClient {
    HttpClient::from_exchange(config, RouterExchange::new(router))
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use std::pin::Pin;
    use std::sync::Arc;
    use std::time::Duration;

    use axum::Json;
    use axum::http::{StatusCode, header};
    use axum::routing::{delete, get, patch, post, put};
    use serde_json::{Value, json};
    use svrkit_http_client::{HttpBaseUrl, Method, RequestOptions};
    use tokio::sync::{Notify, mpsc};

    use super::*;

    struct ReceiverStream<T>(mpsc::Receiver<T>);

    impl<T> futures_core::Stream for ReceiverStream<T> {
        type Item = T;
        fn poll_next(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            self.0.poll_recv(cx)
        }
    }

    #[tokio::test]
    async fn router_exchange_supports_incremental_streaming_and_all_http_methods() {
        let chunk2_gate = Arc::new(Notify::new());
        let gate_for_route = Arc::clone(&chunk2_gate);

        let app = Router::new()
            .route("/item/1", put(|| async { Json(json!({ "verb": "PUT" })) }))
            .route(
                "/item/1",
                patch(|| async { Json(json!({ "verb": "PATCH" })) }),
            )
            .route(
                "/item/1",
                delete(|| async { Json(json!({ "verb": "DELETE" })) }),
            )
            .route(
                "/sse",
                post(move || {
                    let gate = Arc::clone(&gate_for_route);
                    async move {
                        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                        tokio::spawn(async move {
                            let _ = tx
                                .send(Ok(Bytes::from_static(b"data: {\"n\":1}\n\n")))
                                .await;
                            gate.notified().await;
                            let _ = tx.send(Ok(Bytes::from_static(b"data: [DONE]\n\n"))).await;
                        });
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "text/event-stream")],
                            Body::from_stream(ReceiverStream(rx)),
                        )
                    }
                }),
            )
            .route(
                "/raw",
                get(|| async {
                    (
                        StatusCode::CONFLICT,
                        [("x-sig", "sig-ok")],
                        Json(json!({ "code": "ORDERPAID" })),
                    )
                }),
            );

        let mut client_cfg = HttpClientConfig::default();
        client_cfg.first_byte_timeout = Duration::MAX;
        client_cfg.chunk_idle_timeout = Duration::MAX;
        client_cfg.total_wall_timeout = Duration::MAX;
        let client = http_client_from_router(client_cfg, app);

        let item_url = HttpBaseUrl::parse("https://svc.internal/item/1").expect("url");
        let put_v: Value = client
            .put_json(&item_url, &json!({"a": 1}), &RequestOptions::new())
            .await
            .expect("put");
        assert_eq!(put_v["verb"], "PUT");

        let patch_v: Value = client
            .patch_json(&item_url, &json!({"a": 2}), &RequestOptions::new())
            .await
            .expect("patch");
        assert_eq!(patch_v["verb"], "PATCH");

        let del_v: Value = client
            .delete_json(&item_url, &RequestOptions::new())
            .await
            .expect("delete");
        assert_eq!(del_v["verb"], "DELETE");

        let sse_url = HttpBaseUrl::parse("https://svc.internal/sse").expect("url");
        let mut sse = client
            .post_json_stream(&sse_url, &json!({}), &RequestOptions::new())
            .await
            .expect("sse");
        let c1 = sse.next_chunk().await.expect("chunk").expect("c1");
        assert_eq!(&c1[..], b"data: {\"n\":1}\n\n");
        chunk2_gate.notify_one();
        let c2 = sse.next_chunk().await.expect("chunk").expect("c2");
        assert_eq!(&c2[..], b"data: [DONE]\n\n");
        assert_eq!(sse.next_chunk().await.expect("eof"), None);

        let raw_url = HttpBaseUrl::parse("https://svc.internal/raw").expect("url");
        let raw = client
            .send_raw(Method::GET, &raw_url, None, &RequestOptions::new())
            .await
            .expect("raw");
        assert_eq!(raw.status(), 409);
        assert_eq!(raw.header("x-sig"), Some("sig-ok"));
    }
}
