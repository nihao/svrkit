//! Pure RFC 7519/8707 `(issuer, audience)` identity binding, opaque session lifecycle, and
//! RFC 9700 generation-counter refresh rotation state machines.

mod binding;
pub mod session;

pub use binding::{
    IdentityBinding, IdentityFact, IdentityRejectReason, OwnedIdentityBinding, VerifiedIdentity,
    evaluate_identity, evaluate_identity_with_claims,
};
pub use session::{
    AccessSessionRecord, ActiveAccessSession, PresentedRefreshCredential, RefreshDecision,
    RefreshRotationPolicy, RefreshRotationPolicyError, RefreshSessionRecord, SessionRejectReason,
    decide_refresh_rotation, encode_refresh_token, evaluate_access_session, parse_refresh_token,
};
