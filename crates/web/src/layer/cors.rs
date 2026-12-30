//! Opinionated CORS policy builders producing [`tower_http::cors::CorsLayer`].

use http::{HeaderName, HeaderValue, Method, header};
pub use tower_http::cors::CorsLayer;

use crate::protocol::origin::{OriginValidationError, WebOrigin};

/// Error returned when a configured CORS origin fails [`WebOrigin`] validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CorsPolicyError {
    #[error("invalid CORS origin `{origin}`: {source}")]
    InvalidOrigin {
        origin: String,
        #[source]
        source: OriginValidationError,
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

    /// Builds a [`CorsLayer`], validating each configured origin as a pure [`WebOrigin`]
    /// (`scheme://host[:port]` with no path, query, fragment, or userinfo).
    pub fn build(self) -> Result<CorsLayer, CorsPolicyError> {
        let mut origins = Vec::with_capacity(self.allowed_origins.len());
        for origin in &self.allowed_origins {
            let parsed =
                WebOrigin::parse_any(origin).map_err(|source| CorsPolicyError::InvalidOrigin {
                    origin: origin.clone(),
                    source,
                })?;
            let hv = HeaderValue::from_str(parsed.as_str()).map_err(|_| {
                CorsPolicyError::InvalidOrigin {
                    origin: origin.clone(),
                    source: OriginValidationError::InvalidUrl {
                        origin: origin.clone(),
                    },
                }
            })?;
            origins.push(hv);
        }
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
    use std::convert::Infallible;

    use bytes::Bytes;
    use http::{Request, Response, StatusCode};
    use http_body_util::Full;
    use tower::{ServiceBuilder, ServiceExt as _};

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

        let rest_svc = ServiceBuilder::new().layer(rest_layer).service_fn(
            |_req: Request<Full<Bytes>>| async {
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
            },
        );

        let req = Request::builder()
            .method(Method::POST)
            .uri("/rest")
            .header(header::ORIGIN, "https://app.example.com")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = rest_svc.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            Some(&HeaderValue::from_static("https://app.example.com"))
        );
        assert_eq!(
            resp.headers().get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS),
            Some(&HeaderValue::from_static("true"))
        );

        let mcp_svc =
            ServiceBuilder::new()
                .layer(mcp_layer)
                .service_fn(|_req: Request<Full<Bytes>>| async {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                });
        let mcp_resp = mcp_svc
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::ORIGIN, "https://app.example.com")
                    .body(Full::new(Bytes::new()))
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

        let post_svc = ServiceBuilder::new().layer(post_layer).service_fn(
            |_req: Request<Full<Bytes>>| async {
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
            },
        );
        let post_resp = post_svc
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/rpc")
                    .header(header::ORIGIN, "https://app.example.com")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            post_resp.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            Some(&HeaderValue::from_static("https://app.example.com"))
        );

        for bad_origin in [
            "https://bad\norigin",
            "https://example.com/path",
            "https://example.com?q=1",
            "https://user@example.com",
            "not-an-origin",
            "ftp://example.com",
        ] {
            let bad = CorsPolicy::mcp(&[bad_origin.to_owned()]).build();
            assert!(
                matches!(bad, Err(CorsPolicyError::InvalidOrigin { .. })),
                "expected InvalidOrigin for {bad_origin:?}"
            );
        }
    }
}
