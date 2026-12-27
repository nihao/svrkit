//! Unsafe-method `Origin` allowlist guard middleware re-exported from [`svrkit_tower`].

use axum::Router;
use axum::http::{HeaderMap, Method};
pub use svrkit_tower::{OriginGuardConfig, OriginGuardLayer, OriginGuardService};

use crate::response::ApiError;

/// Verifies the `Origin` allowlist for unsafe HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`, ...).
pub fn verify_unsafe_origin(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    config: &OriginGuardConfig,
) -> Result<(), ApiError> {
    svrkit_tower::verify_unsafe_origin_headers(method, path, headers, config, None)
        .map_err(|err| ApiError::new(err).with_no_store())
}

/// Wraps `router` with [`OriginGuardLayer`].
pub fn with_origin_guard<S>(router: Router<S>, config: OriginGuardConfig) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(OriginGuardLayer::new(config))
}
