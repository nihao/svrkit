//! Pure scope/action access evaluation, non-amplifying delegation, and bounded task execution
//! leases.

pub mod execution;
mod policy;

pub use policy::{
    AccessEvidence, AccessRequest, DelegationEvidence, DelegationFact, DenyReason, Grant,
    GrantError, GrantRejectCause, GrantSource, MatchedGrant, PrincipalSnapshot, Scope,
    ValidityWindow, evaluate_access,
};
