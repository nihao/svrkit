//! HTTP security boundaries: concealed `404` responses, [`SecurityAuditSink`], `__Host-` cookie
//! handling, conflicting-credential rejection, unsafe-method `Origin` allowlists, CORS policy
//! builders ([`cors`]), and Double-Submit CSRF verification powered by `svrkit-http` and
//! `svrkit-tower`.

mod audit;
mod cookie;
pub mod cors;
mod csrf;
mod origin;

pub use audit::{
    DEFAULT_CSRF_HEADER, NoopSecurityAuditSink, SecurityAuditEvent, SecurityAuditKind,
    SecurityAuditSink, TracingSecurityAuditSink, concealed_not_found,
};
pub use cookie::{
    CredentialConflictPolicy, clear_host_cookie_header, extract_host_cookie,
    reject_conflicting_credentials, set_host_cookie_header,
};
pub use cors::{CorsConfigError, CorsPolicy};
pub use csrf::{
    CsrfEnforcementMode, CsrfError, CsrfGuardConfigError, CsrfOriginGuardConfig,
    CsrfOriginGuardLayer, CsrfOriginGuardService, CsrfPolicy, GuardFuture, derive_csrf_token,
    verify_csrf_token, verify_origin_and_csrf, with_csrf_origin_guard,
};
pub use origin::{
    OriginGuardConfig, OriginGuardLayer, OriginGuardService, verify_unsafe_origin,
    with_origin_guard,
};
