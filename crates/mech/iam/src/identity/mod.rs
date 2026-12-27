//! Pure RFC 7519/8707 `(issuer, audience)` identity binding, opaque session lifecycle,
//! RFC 9700 generation-counter refresh rotation, and account lifecycle state machines.

pub mod account;
mod binding;
pub mod session;

pub use binding::{
    IdentityBinding, IdentityFact, IdentityRejectReason, OwnedIdentityBinding, VerifiedIdentity,
    evaluate_identity, evaluate_identity_with_claims,
};
pub use session::{
    AccessSessionRecord, ActiveAccessSession, PresentedRefreshCredential, RefreshDecision,
    RefreshRotationPolicy, RefreshSessionRecord, SessionPolicyError, SessionRejectReason,
    decide_refresh_rotation, encode_refresh_token, evaluate_access_session, hash_opaque_token,
    parse_refresh_token,
};
