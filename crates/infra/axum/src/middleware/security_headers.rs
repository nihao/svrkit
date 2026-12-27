//! Defensive HTTP security response headers middleware re-exported from [`svrkit_tower`].

use axum::Router;
pub use svrkit_tower::{
    HstsConfig, SecurityHeadersConfig, SecurityHeadersLayer, SecurityHeadersService,
};

/// Applies [`SecurityHeadersLayer`] to `router`.
pub fn with_security_headers<S>(router: Router<S>, config: SecurityHeadersConfig) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(SecurityHeadersLayer::new(config))
}
