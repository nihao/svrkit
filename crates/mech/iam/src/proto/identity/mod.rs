//! Pure identity binding, opaque session lifecycle, RFC 9700 refresh rotation, and account
//! lifecycle state machines.

pub mod account;
mod binding;
pub mod session;

pub use binding::{
    IdentityBinding, IdentityFact, IdentityRejectReason, VerifiedIdentity, evaluate_identity,
};
pub use session::{
    AccessSessionRecord, ActiveAccessSession, RefreshDecision, RefreshRotationPolicy,
    RefreshSessionRecord, SessionPolicyError, SessionRejectReason, decide_refresh_rotation,
    decide_refresh_rotation_at, evaluate_access_session, evaluate_access_session_at,
    hash_opaque_token,
};
