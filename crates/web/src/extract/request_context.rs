//! Native Axum [`FromRequestParts`] and [`OptionalFromRequestParts`] extractors for
//! [`RequestContext`].
//!
//! Kept in `extract` (rather than `layer`) to preserve the unidirectional module DAG
//! (`protocol` <- `layer` <- `extract`).

use std::convert::Infallible;

use axum::extract::{FromRequestParts, OptionalFromRequestParts};
use axum::http::request::Parts;

use crate::layer::RequestContext;
use crate::response::ApiError;

impl<S: Send + Sync> FromRequestParts<S> for RequestContext {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<Self>().cloned().ok_or_else(|| {
            ApiError::internal(
                "MISSING_REQUEST_CONTEXT",
                "RequestContextLayer is not mounted on this route",
            )
        })
    }
}

impl<S: Send + Sync> OptionalFromRequestParts<S> for RequestContext {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> Result<Option<Self>, Self::Rejection> {
        Ok(parts.extensions.get::<Self>().cloned())
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use tower::ServiceExt as _;

    use crate::layer::RequestContext;
    use crate::routing::{HttpPolicyConfig, RouterPolicyExt as _};

    #[tokio::test]
    async fn required_and_optional_request_context_extractors_work_with_and_without_layer()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut policy = HttpPolicyConfig::default();
        if let Some(ctx) = policy.request_context.as_mut() {
            ctx.http_trace = false;
        }

        let layered = Router::new()
            .route(
                "/req",
                get(|ctx: RequestContext| async move { ctx.correlation_id().to_owned() }),
            )
            .route(
                "/opt",
                get(|ctx: Option<RequestContext>| async move {
                    ctx.map_or_else(|| "none".to_owned(), |c| c.correlation_id().to_owned())
                }),
            )
            .with_http_policy(policy);

        let r1 = layered
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/req")
                    .header("x-correlation-id", "corr-req-1")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(r1.status(), StatusCode::OK);
        let b1 = to_bytes(r1.into_body(), 256).await?;
        assert_eq!(b1.as_ref(), b"corr-req-1");

        let r2 = layered
            .oneshot(
                Request::builder()
                    .uri("/opt")
                    .header("x-correlation-id", "corr-opt-2")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(r2.status(), StatusCode::OK);
        let b2 = to_bytes(r2.into_body(), 256).await?;
        assert_eq!(b2.as_ref(), b"corr-opt-2");

        // Without RequestContextLayer: required fails closed with 500, optional yields None.
        let bare = Router::new()
            .route(
                "/req",
                get(|ctx: RequestContext| async move { ctx.correlation_id().to_owned() }),
            )
            .route(
                "/opt",
                get(|ctx: Option<RequestContext>| async move {
                    ctx.map_or_else(|| "none".to_owned(), |c| c.correlation_id().to_owned())
                }),
            );

        let r3 = bare
            .clone()
            .oneshot(Request::builder().uri("/req").body(Body::empty())?)
            .await?;
        assert_eq!(r3.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let r4 = bare
            .oneshot(Request::builder().uri("/opt").body(Body::empty())?)
            .await?;
        assert_eq!(r4.status(), StatusCode::OK);
        let b4 = to_bytes(r4.into_body(), 256).await?;
        assert_eq!(b4.as_ref(), b"none");
        Ok(())
    }
}
