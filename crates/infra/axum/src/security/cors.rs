//! Opinionated CORS policy builders producing [`tower_http::cors::CorsLayer`].

use axum::http::{HeaderName, HeaderValue, Method, header};
use tower_http::cors::CorsLayer;

/// Error returned when an origin string cannot be converted into an HTTP header value.
#[derive(Debug, thiserror::Error)]
pub enum CorsConfigError {
    #[error("invalid CORS origin header value `{origin}`")]
    InvalidOrigin {
        origin: String,
        #[source]
        source: axum::http::header::InvalidHeaderValue,
    },
}

/// Builder for common REST, MCP, and stateless-POST CORS configurations.
#[derive(Debug, Clone)]
pub struct CorsPolicy {
    allowed_origins: Vec<String>,
    allow_credentials: bool,
    allowed_methods: Vec<Method>,
    allowed_headers: Vec<HeaderName>,
    exposed_headers: Vec<HeaderName>,
}

impl CorsPolicy {
    /// Returns a fully permissive [`CorsLayer`] intended for local development or public APIs.
    pub fn permissive() -> CorsLayer {
        CorsLayer::permissive()
    }

    /// Creates a credentialed REST API CORS policy with standard conditional/idempotency headers
    /// and a caller-specified CSRF header.
    #[must_use]
    pub fn rest(
        allowed_origins: &[String],
        csrf_header: &'static str,
        extra_allowed_headers: &[HeaderName],
    ) -> Self {
        let mut allowed_headers = vec![
            header::CONTENT_TYPE,
            header::AUTHORIZATION,
            header::IF_MATCH,
            header::IF_NONE_MATCH,
            HeaderName::from_static("idempotency-key"),
            HeaderName::from_static("x-request-id"),
            HeaderName::from_static(csrf_header),
        ];
        allowed_headers.extend_from_slice(extra_allowed_headers);
        Self {
            allowed_origins: allowed_origins.to_vec(),
            allow_credentials: true,
            allowed_methods: vec![
                Method::GET,
                Method::HEAD,
                Method::POST,
                Method::PATCH,
                Method::PUT,
                Method::DELETE,
            ],
            allowed_headers,
            exposed_headers: vec![
                header::ETAG,
                HeaderName::from_static("idempotency-replayed"),
                header::CONTENT_LENGTH,
                header::CONTENT_DISPOSITION,
                header::CONTENT_TYPE,
                HeaderName::from_static("x-request-id"),
                HeaderName::from_static("x-correlation-id"),
            ],
        }
    }

    /// Creates a non-credentialed `POST`-only CORS policy for standard MCP Streamable HTTP
    /// endpoints (retaining only standard `Mcp-Protocol-Version` and `Mcp-Session-Id` headers).
    #[must_use]
    pub fn mcp(allowed_origins: &[String]) -> Self {
        Self {
            allowed_origins: allowed_origins.to_vec(),
            allow_credentials: false,
            allowed_methods: vec![Method::POST],
            allowed_headers: vec![
                header::ACCEPT,
                header::CONTENT_TYPE,
                header::AUTHORIZATION,
                HeaderName::from_static("mcp-protocol-version"),
                HeaderName::from_static("mcp-session-id"),
            ],
            exposed_headers: vec![
                HeaderName::from_static("mcp-session-id"),
                HeaderName::from_static("x-request-id"),
                HeaderName::from_static("x-correlation-id"),
            ],
        }
    }

    /// Creates a non-credentialed `POST`-only CORS policy for stateless RPC / webhook endpoints.
    #[must_use]
    pub fn stateless_post(
        allowed_origins: &[String],
        extra_allowed_headers: &[HeaderName],
    ) -> Self {
        let mut allowed_headers = vec![
            header::ACCEPT,
            header::CONTENT_TYPE,
            header::AUTHORIZATION,
            HeaderName::from_static("idempotency-key"),
            HeaderName::from_static("x-request-id"),
        ];
        allowed_headers.extend_from_slice(extra_allowed_headers);
        Self {
            allowed_origins: allowed_origins.to_vec(),
            allow_credentials: false,
            allowed_methods: vec![Method::POST],
            allowed_headers,
            exposed_headers: vec![
                HeaderName::from_static("x-request-id"),
                HeaderName::from_static("x-correlation-id"),
            ],
        }
    }

    /// Builds a [`CorsLayer`], validating each origin as a valid HTTP header value.
    pub fn build(self) -> Result<CorsLayer, CorsConfigError> {
        let origins = self
            .allowed_origins
            .iter()
            .map(|origin| {
                HeaderValue::from_str(origin).map_err(|source| CorsConfigError::InvalidOrigin {
                    origin: origin.clone(),
                    source,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut layer = CorsLayer::new()
            .allow_origin(origins)
            .allow_methods(self.allowed_methods)
            .allow_headers(self.allowed_headers)
            .expose_headers(self.exposed_headers);
        if self.allow_credentials {
            layer = layer.allow_credentials(true);
        }
        Ok(layer)
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::post;
    use tower::ServiceExt as _;

    use super::*;

    #[tokio::test]
    async fn cors_policies_build_and_attach_allow_origin_headers() {
        let origins = vec!["https://app.example.com".to_owned()];

        let rest_layer = CorsPolicy::rest(&origins, "x-csrf-token", &[])
            .build()
            .unwrap();
        let mcp_layer = CorsPolicy::mcp(&origins).build().unwrap();
        let post_layer = CorsPolicy::stateless_post(&origins, &[]).build().unwrap();
        let _perm = CorsPolicy::permissive();

        let app = Router::new()
            .route("/rest", post(|| async { "ok" }))
            .layer(rest_layer);

        let req = Request::builder()
            .method(Method::POST)
            .uri("/rest")
            .header(header::ORIGIN, "https://app.example.com")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            Some(&HeaderValue::from_static("https://app.example.com"))
        );
        assert_eq!(
            resp.headers().get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS),
            Some(&HeaderValue::from_static("true"))
        );

        let mcp_app = Router::new()
            .route("/mcp", post(|| async { "ok" }))
            .layer(mcp_layer);
        let mcp_resp = mcp_app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::ORIGIN, "https://app.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            mcp_resp.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            Some(&HeaderValue::from_static("https://app.example.com"))
        );
        assert!(
            mcp_resp
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
                .is_none()
        );

        let post_app = Router::new()
            .route("/rpc", post(|| async { "ok" }))
            .layer(post_layer);
        let post_resp = post_app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/rpc")
                    .header(header::ORIGIN, "https://app.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            post_resp.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            Some(&HeaderValue::from_static("https://app.example.com"))
        );

        let bad = CorsPolicy::mcp(&["https://bad\norigin".to_owned()]).build();
        assert!(matches!(bad, Err(CorsConfigError::InvalidOrigin { .. })));
    }
}
