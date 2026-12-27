//! Pure scope/action access evaluation, startup-compiled [`PermissionLattice`] and
//! [`SodConflictMatrix`], hierarchical `&[ScopeRef]` evaluation, non-amplifying delegation,
//! bounded task execution leases, and owned persistence snapshots.

pub mod execution;
mod lattice;
mod owned;
mod policy;

pub use lattice::{
    LatticeError, PermissionLattice, PermissionLatticeBuilder, SodConflictMatrix,
    SodConflictMatrixBuilder, SodError, SodSubject, SodViolation,
};
pub use owned::{OwnedGrant, OwnedGrantSource, OwnedPrincipalSnapshot, OwnedScope};
pub(crate) use policy::validate_target_and_ancestors;
pub use policy::{
    AccessEvidence, AccessRequest, DelegationEvidence, DelegationFact, DenyReason, Grant,
    GrantError, GrantRejectCause, GrantSource, MatchedGrant, PrincipalSnapshot, Scope, ScopeRef,
    ValidityWindow, evaluate_access,
};
