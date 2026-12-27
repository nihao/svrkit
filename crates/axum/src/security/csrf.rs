//! Double-Submit CSRF + Origin + `__Host-` Cookie conflict guard middleware re-exported from
//! [`svrkit_tower`].

use axum::Router;
use axum::http::{HeaderMap, Method};
pub use svrkit_http::csrf::{CsrfError, CsrfPolicy, derive_csrf_token, verify_csrf_token};
pub use svrkit_tower::{
    CsrfEnforcementMode, CsrfGuardConfigError, CsrfOriginGuardConfig, CsrfOriginGuardLayer,
    CsrfOriginGuardService, GuardFuture,
};

use crate::response::ApiError;

/// Evaluates conflicting credentials, unsafe-method `Origin` allowlist, `__Host-` session cookie,
/// and `svrkit-http` Double-Submit CSRF token verification.
pub fn verify_origin_and_csrf(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    config: &CsrfOriginGuardConfig,
) -> Result<(), ApiError> {
    svrkit_tower::verify_origin_and_csrf_headers(method, path, headers, config, None)
        .map_err(|err| ApiError::new(err).with_no_store())
}

/// Wraps `router` with [`CsrfOriginGuardLayer`].
pub fn with_csrf_origin_guard<S>(router: Router<S>, config: CsrfOriginGuardConfig) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(CsrfOriginGuardLayer::new(config))
}
