//! Trusted-proxy-aware client IP Axum extractors ([`ClientIp`], [`OptionalClientIp`]) and
//! extension layer ([`TrustedProxyPolicyLayer`]).

use core::net::{IpAddr, SocketAddr};
use core::ops::Deref;

use crate::layer::{ExtensionLayer, ExtensionService, PeerIp, TrustedProxyPolicy};
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;

use crate::response::ApiError;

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

/// Zero-allocation Tower [`tower::Layer`] attaching a [`TrustedProxyPolicy`] to request extensions
/// for downstream [`ClientIp`] and [`OptionalClientIp`] extractors.
pub type TrustedProxyPolicyLayer = ExtensionLayer<TrustedProxyPolicy>;

/// Tower [`tower::Service`] produced by [`TrustedProxyPolicyLayer`].
pub type TrustedProxyPolicyService<S> = ExtensionService<S, TrustedProxyPolicy>;

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use tower::ServiceExt as _;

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
}
