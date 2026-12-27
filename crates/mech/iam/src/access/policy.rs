//! Pure scope/action access evaluation over upstream-trusted authorization facts,
//! static [`PermissionLattice`] / [`SodConflictMatrix`], and zero-copy `&[ScopeRef]` ancestor
//! hierarchy slices.
//!
//! # Contract and Trust Boundary
//!
//! - Exact & hierarchical resource scope matching: [`Scope::Global`] matches only
//!   [`Scope::Global`] (never implicitly grants access to [`Scope::Resource`]). When evaluating a
//!   concrete [`Scope::Resource`] target, callers may pass a zero-copy `ancestors: &[ScopeRef]`
//!   chain (e.g. `[org, project, doc]`) so grants on ancestor resources authorize descendants
//!   without cloning grant trees. Passing [`Scope::Global`] inside `ancestors` for a resource
//!   target fails closed with [`DenyReason::InvalidRequest`].
//! - Non-amplifying delegation: effective permission is the strict intersection of
//!   `delegator_snapshot`, `actor_snapshot`, `delegation.scope`, `delegation.allowed_actions`,
//!   and any OAuth action ceiling.
//! - Separation-of-Duties (SoD): when `sod` is supplied on [`AccessRequest`], active grants of
//!   the actor (and delegator when delegated) are checked against `sod` (expanded via `lattice`
//!   if supplied), rejecting toxic combinations with [`DenyReason::SodConflict`].

use svrkit_core::{ApplicationError, EpochMs};
use thiserror::Error;

use crate::access::lattice::{PermissionLattice, SodConflictMatrix};
use crate::is_valid_token;
use crate::principal::{Principal, PrincipalId, PrincipalSource};

/// Exact authorization boundary: [`Scope::Global`] matches only [`Scope::Global`], and
/// [`Scope::Resource`] matches only the exact same `(kind, id)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope<'a> {
    /// Application/tenant-wide scope (never implicitly matches concrete resources).
    Global,
    /// Concrete resource identified by `(kind, id)`.
    Resource { kind: &'a str, id: &'a str },
}

/// Zero-copy scope reference used for target resources and hierarchical ancestor chains
/// (`&[ScopeRef<'_>]`).
pub type ScopeRef<'a> = Scope<'a>;

impl<'a> Scope<'a> {
    /// Convenience constructor for [`Scope::Resource`].
    #[must_use]
    pub const fn resource(kind: &'a str, id: &'a str) -> Self {
        Self::Resource { kind, id }
    }

    /// Returns `true` when this scope is syntactically valid.
    #[must_use]
    pub fn is_valid(self) -> bool {
        match self {
            Self::Global => true,
            Self::Resource { kind, id } => is_valid_token(kind) && is_valid_token(id),
        }
    }

    /// Strict equality match on valid scopes (fail-closed on invalid scopes).
    #[must_use]
    pub fn matches(self, target: Scope<'_>) -> bool {
        self.is_valid() && target.is_valid() && self == target
    }

    /// Returns `true` when `self` matches `target` directly OR matches any valid ancestor in
    /// `ancestors` (zero-copy hierarchical resource inheritance).
    #[must_use]
    pub fn matches_in_hierarchy(self, target: Scope<'_>, ancestors: &[ScopeRef<'_>]) -> bool {
        if self.matches(target) {
            return true;
        }
        matches!(target, Scope::Resource { .. })
            && matches!(self, Self::Resource { .. })
            && ancestors.iter().any(|&anc| self.matches(anc))
    }
}

/// Half-open validity window `[not_before, expires_at)` in Unix epoch milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ValidityWindow {
    not_before: Option<EpochMs>,
    expires_at: Option<EpochMs>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowStatus {
    Valid,
    NotYetValid,
    Expired,
    Invalid,
}

impl ValidityWindow {
    /// Unbounded validity window.
    #[must_use]
    pub const fn always() -> Self {
        Self {
            not_before: None,
            expires_at: None,
        }
    }

    /// Active strictly before `expires_at` (`now < expires_at`).
    #[must_use]
    pub const fn until(expires_at: EpochMs) -> Self {
        Self {
            not_before: None,
            expires_at: Some(expires_at),
        }
    }

    /// Half-open validity window `[not_before, expires_at)`.
    #[must_use]
    pub const fn between(not_before: EpochMs, expires_at: EpochMs) -> Self {
        Self {
            not_before: Some(not_before),
            expires_at: Some(expires_at),
        }
    }

    /// Constructs a [`ValidityWindow`] from optional bounds.
    #[must_use]
    pub const fn from_bounds(not_before: Option<EpochMs>, expires_at: Option<EpochMs>) -> Self {
        Self {
            not_before,
            expires_at,
        }
    }

    /// Returns the optional lower bound (`inclusive`).
    #[must_use]
    pub const fn not_before(self) -> Option<EpochMs> {
        self.not_before
    }

    /// Returns the optional upper bound (`exclusive`).
    #[must_use]
    pub const fn expires_at(self) -> Option<EpochMs> {
        self.expires_at
    }

    /// Returns `true` when `now` falls within `[not_before, expires_at)`.
    #[must_use]
    pub fn is_valid_at(self, now: EpochMs) -> bool {
        matches!(self.check(now), WindowStatus::Valid)
    }

    fn check(self, now: EpochMs) -> WindowStatus {
        if let (Some(start), Some(end)) = (self.not_before, self.expires_at)
            && end <= start
        {
            return WindowStatus::Invalid;
        }
        if self.not_before.is_some_and(|start| now < start) {
            return WindowStatus::NotYetValid;
        }
        if self.expires_at.is_some_and(|end| now >= end) {
            return WindowStatus::Expired;
        }
        WindowStatus::Valid
    }
}

/// Origin of an authorization [`Grant`]: a role assignment or a resource relationship.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GrantSource<'a> {
    /// Application-defined role identifier.
    Role(&'a str),
    /// Application-defined resource relationship (valid only with [`Scope::Resource`]).
    Relation(&'a str),
}

impl GrantSource<'_> {
    fn is_valid_for(self, scope: Scope<'_>) -> bool {
        match self {
            Self::Role(name) => is_valid_token(name) && scope.is_valid(),
            Self::Relation(name) => {
                is_valid_token(name) && matches!(scope, Scope::Resource { .. }) && scope.is_valid()
            }
        }
    }
}

/// Validation error returned when constructing a [`Grant`] via [`Grant::try_new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum GrantError {
    /// Target [`Scope`] is syntactically invalid (blank or control characters).
    #[error("grant scope is syntactically invalid")]
    InvalidScope,
    /// [`GrantSource`] name is syntactically invalid (blank or control characters).
    #[error("grant source name is syntactically invalid")]
    InvalidSource,
    /// [`GrantSource::Relation`] is permitted only on [`Scope::Resource`], never [`Scope::Global`].
    #[error("GrantSource::Relation requires Scope::Resource and is forbidden on Scope::Global")]
    RelationRequiresResourceScope,
}

impl From<GrantError> for ApplicationError {
    fn from(err: GrantError) -> Self {
        Self::bad_request("INVALID_GRANT", err.to_string())
    }
}

/// Explicit authorization grant fact owned by a principal on an exact [`Scope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant<'a> {
    source: GrantSource<'a>,
    scope: Scope<'a>,
    actions: &'a [&'a str],
    revoked: bool,
    validity: ValidityWindow,
}

impl<'a> Grant<'a> {
    /// Validates `(source, scope)` invariants and constructs a non-revoked, always-valid [`Grant`].
    pub fn try_new(
        source: GrantSource<'a>,
        scope: Scope<'a>,
        actions: &'a [&'a str],
    ) -> Result<Self, GrantError> {
        if !scope.is_valid() {
            return Err(GrantError::InvalidScope);
        }
        match source {
            GrantSource::Role(name) => {
                if !is_valid_token(name) {
                    return Err(GrantError::InvalidSource);
                }
            }
            GrantSource::Relation(name) => {
                if !is_valid_token(name) {
                    return Err(GrantError::InvalidSource);
                }
                if !matches!(scope, Scope::Resource { .. }) {
                    return Err(GrantError::RelationRequiresResourceScope);
                }
            }
        }
        Ok(Self {
            source,
            scope,
            actions,
            revoked: false,
            validity: ValidityWindow::always(),
        })
    }

    /// Marks whether this grant has been revoked.
    #[must_use]
    pub const fn with_revoked(mut self, revoked: bool) -> Self {
        self.revoked = revoked;
        self
    }

    /// Configures the half-open [`ValidityWindow`] for this grant.
    #[must_use]
    pub const fn with_validity(mut self, validity: ValidityWindow) -> Self {
        self.validity = validity;
        self
    }

    /// Returns the [`GrantSource`].
    #[must_use]
    pub const fn source(&self) -> GrantSource<'a> {
        self.source
    }

    /// Returns the grant [`Scope`].
    #[must_use]
    pub const fn scope(&self) -> Scope<'a> {
        self.scope
    }

    /// Returns the explicitly granted action slice.
    #[must_use]
    pub const fn actions(&self) -> &'a [&'a str] {
        self.actions
    }

    /// Returns whether this grant is revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Returns the grant [`ValidityWindow`].
    #[must_use]
    pub const fn validity(&self) -> ValidityWindow {
        self.validity
    }

    /// Returns `true` when this grant is syntactically valid, not revoked, and active at `now`.
    #[must_use]
    pub fn is_active_at(&self, now: EpochMs) -> bool {
        self.source.is_valid_for(self.scope) && !self.revoked && self.validity.is_valid_at(now)
    }
}

/// Current authorization snapshot explicitly bound to a [`PrincipalId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrincipalSnapshot<'a> {
    principal: &'a PrincipalId,
    active: bool,
    revoked: bool,
    grants: &'a [Grant<'a>],
}

impl<'a> PrincipalSnapshot<'a> {
    /// Constructs an active, non-revoked [`PrincipalSnapshot`].
    #[must_use]
    pub const fn new(principal: &'a PrincipalId, grants: &'a [Grant<'a>]) -> Self {
        Self {
            principal,
            active: true,
            revoked: false,
            grants,
        }
    }

    /// Sets whether the principal account is active.
    #[must_use]
    pub const fn with_active(mut self, active: bool) -> Self {
        self.active = active;
        self
    }

    /// Sets whether the principal's authorization has been revoked.
    #[must_use]
    pub const fn with_revoked(mut self, revoked: bool) -> Self {
        self.revoked = revoked;
        self
    }

    /// Returns the bound [`PrincipalId`].
    #[must_use]
    pub const fn principal(&self) -> &'a PrincipalId {
        self.principal
    }

    /// Returns whether the principal is active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Returns whether the principal's authorization is revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Returns the borrowed grant slice.
    #[must_use]
    pub const fn grants(&self) -> &'a [Grant<'a>] {
        self.grants
    }
}

/// Bounded, finite, revocable delegation binding `delegator` to `delegatee` (actor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelegationFact<'a> {
    delegation_id: &'a str,
    delegator: &'a PrincipalId,
    delegatee: &'a PrincipalId,
    revoked: bool,
    not_before: Option<EpochMs>,
    expires_at: EpochMs,
    scope: Scope<'a>,
    allowed_actions: &'a [&'a str],
    delegator_snapshot: PrincipalSnapshot<'a>,
}

impl<'a> DelegationFact<'a> {
    /// Constructs a non-revoked [`DelegationFact`] with explicit expiration bound.
    #[must_use]
    pub const fn new(
        delegation_id: &'a str,
        delegator: &'a PrincipalId,
        delegatee: &'a PrincipalId,
        expires_at: EpochMs,
        scope: Scope<'a>,
        allowed_actions: &'a [&'a str],
        delegator_snapshot: PrincipalSnapshot<'a>,
    ) -> Self {
        Self {
            delegation_id,
            delegator,
            delegatee,
            revoked: false,
            not_before: None,
            expires_at,
            scope,
            allowed_actions,
            delegator_snapshot,
        }
    }

    /// Sets whether this delegation has been revoked.
    #[must_use]
    pub const fn with_revoked(mut self, revoked: bool) -> Self {
        self.revoked = revoked;
        self
    }

    /// Sets an optional `not_before` lower timestamp bound.
    #[must_use]
    pub const fn with_not_before(mut self, not_before: Option<EpochMs>) -> Self {
        self.not_before = not_before;
        self
    }

    /// Returns the delegation identifier.
    #[must_use]
    pub const fn delegation_id(&self) -> &'a str {
        self.delegation_id
    }

    /// Returns the delegator principal identifier.
    #[must_use]
    pub const fn delegator(&self) -> &'a PrincipalId {
        self.delegator
    }

    /// Returns the delegatee principal identifier.
    #[must_use]
    pub const fn delegatee(&self) -> &'a PrincipalId {
        self.delegatee
    }

    /// Returns whether this delegation is revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Returns the optional `not_before` lower bound.
    #[must_use]
    pub const fn not_before(&self) -> Option<EpochMs> {
        self.not_before
    }

    /// Returns the mandatory expiration timestamp.
    #[must_use]
    pub const fn expires_at(&self) -> EpochMs {
        self.expires_at
    }

    /// Returns the maximum scope ceiling of this delegation.
    #[must_use]
    pub const fn scope(&self) -> Scope<'a> {
        self.scope
    }

    /// Returns the allowed actions ceiling of this delegation.
    #[must_use]
    pub const fn allowed_actions(&self) -> &'a [&'a str] {
        self.allowed_actions
    }

    /// Returns the delegator's authorization snapshot.
    #[must_use]
    pub const fn delegator_snapshot(&self) -> PrincipalSnapshot<'a> {
        self.delegator_snapshot
    }
}

/// Borrowed authorization request evaluated purely by [`evaluate_access`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessRequest<'a> {
    actor: &'a Principal,
    actor_snapshot: PrincipalSnapshot<'a>,
    target: ScopeRef<'a>,
    ancestors: &'a [ScopeRef<'a>],
    action: &'a str,
    lattice: Option<&'a PermissionLattice>,
    sod: Option<&'a SodConflictMatrix>,
    oauth_allowed_actions: Option<&'a [&'a str]>,
    delegation: Option<DelegationFact<'a>>,
}

impl<'a> AccessRequest<'a> {
    /// Constructs an [`AccessRequest`] without ancestors, lattice, SoD matrix, OAuth ceiling, or
    /// delegation.
    #[must_use]
    pub const fn new(
        actor: &'a Principal,
        actor_snapshot: PrincipalSnapshot<'a>,
        target: ScopeRef<'a>,
        action: &'a str,
    ) -> Self {
        Self {
            actor,
            actor_snapshot,
            target,
            ancestors: &[],
            action,
            lattice: None,
            sod: None,
            oauth_allowed_actions: None,
            delegation: None,
        }
    }

    /// Supplies zero-copy hierarchical resource ancestors (for example `[org, project, doc]`).
    #[must_use]
    pub const fn with_ancestors(mut self, ancestors: &'a [ScopeRef<'a>]) -> Self {
        self.ancestors = ancestors;
        self
    }

    /// Attaches a startup-compiled static [`PermissionLattice`].
    #[must_use]
    pub const fn with_lattice(mut self, lattice: Option<&'a PermissionLattice>) -> Self {
        self.lattice = lattice;
        self
    }

    /// Attaches a startup-compiled static [`SodConflictMatrix`].
    #[must_use]
    pub const fn with_sod(mut self, sod: Option<&'a SodConflictMatrix>) -> Self {
        self.sod = sod;
        self
    }

    /// Attaches an optional OAuth action ceiling.
    #[must_use]
    pub const fn with_oauth_allowed_actions(
        mut self,
        oauth_allowed_actions: Option<&'a [&'a str]>,
    ) -> Self {
        self.oauth_allowed_actions = oauth_allowed_actions;
        self
    }

    /// Attaches an optional bounded [`DelegationFact`].
    #[must_use]
    pub const fn with_delegation(mut self, delegation: Option<DelegationFact<'a>>) -> Self {
        self.delegation = delegation;
        self
    }

    /// Returns the authenticated actor [`Principal`].
    #[must_use]
    pub const fn actor(&self) -> &'a Principal {
        self.actor
    }

    /// Returns the actor's [`PrincipalSnapshot`].
    #[must_use]
    pub const fn actor_snapshot(&self) -> PrincipalSnapshot<'a> {
        self.actor_snapshot
    }

    /// Returns the target [`ScopeRef`].
    #[must_use]
    pub const fn target(&self) -> ScopeRef<'a> {
        self.target
    }

    /// Returns the hierarchical resource ancestor slice.
    #[must_use]
    pub const fn ancestors(&self) -> &'a [ScopeRef<'a>] {
        self.ancestors
    }

    /// Returns the requested action.
    #[must_use]
    pub const fn action(&self) -> &'a str {
        self.action
    }

    /// Returns the optional static [`PermissionLattice`].
    #[must_use]
    pub const fn lattice(&self) -> Option<&'a PermissionLattice> {
        self.lattice
    }

    /// Returns the optional static [`SodConflictMatrix`].
    #[must_use]
    pub const fn sod(&self) -> Option<&'a SodConflictMatrix> {
        self.sod
    }

    /// Returns the optional OAuth action ceiling.
    #[must_use]
    pub const fn oauth_allowed_actions(&self) -> Option<&'a [&'a str]> {
        self.oauth_allowed_actions
    }

    /// Returns the optional [`DelegationFact`].
    #[must_use]
    pub const fn delegation(&self) -> Option<DelegationFact<'a>> {
        self.delegation
    }
}

/// Borrowed grant match recorded in [`AccessEvidence`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MatchedGrant<'a> {
    source: GrantSource<'a>,
    scope: Scope<'a>,
}

impl<'a> MatchedGrant<'a> {
    /// Returns the matched [`GrantSource`].
    #[must_use]
    pub const fn source(self) -> GrantSource<'a> {
        self.source
    }

    /// Returns the matched [`Scope`].
    #[must_use]
    pub const fn scope(self) -> Scope<'a> {
        self.scope
    }
}

/// Borrowed audit evidence for the delegation leg of an authorized request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelegationEvidence<'a> {
    delegation_id: &'a str,
    delegator: &'a PrincipalId,
    delegator_grant: MatchedGrant<'a>,
}

impl<'a> DelegationEvidence<'a> {
    /// Returns the delegation identifier.
    #[must_use]
    pub const fn delegation_id(&self) -> &'a str {
        self.delegation_id
    }

    /// Returns the delegator principal identifier.
    #[must_use]
    pub const fn delegator(&self) -> &'a PrincipalId {
        self.delegator
    }

    /// Returns the delegator's matched grant.
    #[must_use]
    pub const fn delegator_grant(&self) -> MatchedGrant<'a> {
        self.delegator_grant
    }
}

/// Borrowed audit evidence returned on authorization success.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessEvidence<'a> {
    actor: &'a PrincipalId,
    actor_source: PrincipalSource,
    target: ScopeRef<'a>,
    action: &'a str,
    actor_grant: MatchedGrant<'a>,
    delegation: Option<DelegationEvidence<'a>>,
    oauth_constrained: bool,
}

impl<'a> AccessEvidence<'a> {
    /// Returns the authorized actor [`PrincipalId`].
    #[must_use]
    pub const fn actor(&self) -> &'a PrincipalId {
        self.actor
    }

    /// Returns the actor authentication provenance [`PrincipalSource`].
    #[must_use]
    pub const fn actor_source(&self) -> PrincipalSource {
        self.actor_source
    }

    /// Returns the authorized target [`ScopeRef`].
    #[must_use]
    pub const fn target(&self) -> ScopeRef<'a> {
        self.target
    }

    /// Returns the authorized action name.
    #[must_use]
    pub const fn action(&self) -> &'a str {
        self.action
    }

    /// Returns the matched actor grant.
    #[must_use]
    pub const fn actor_grant(&self) -> MatchedGrant<'a> {
        self.actor_grant
    }

    /// Returns the optional delegation evidence.
    #[must_use]
    pub const fn delegation(&self) -> Option<&DelegationEvidence<'a>> {
        self.delegation.as_ref()
    }

    /// Returns whether an OAuth ceiling constrained this request.
    #[must_use]
    pub const fn is_oauth_constrained(&self) -> bool {
        self.oauth_constrained
    }
}

/// Cause explaining why a principal's grants failed to authorize a target/action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum GrantRejectCause {
    #[error("no matching grant permits the requested action on target scope")]
    NotGranted,
    #[error("matching grant has been revoked")]
    Revoked,
    #[error("matching grant has expired")]
    Expired,
    #[error("matching grant is not yet valid")]
    NotYetValid,
}

/// Fail-closed denial reason returned by [`evaluate_access`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum DenyReason {
    #[error("access request contains invalid action, target scope, or ancestor chain")]
    InvalidRequest,
    #[error("authorization snapshot principal does not match evaluated principal")]
    SnapshotPrincipalMismatch,
    #[error("actor account is disabled")]
    ActorDisabled,
    #[error("actor authorization has been revoked")]
    ActorRevoked,
    #[error("active grants violate separation-of-duties conflict policy")]
    SodConflict,
    #[error("actor lacks active permission: {0}")]
    ActorGrant(GrantRejectCause),
    #[error("OAuth allowed actions do not permit the requested action")]
    OAuthScopeDenied,
    #[error("delegation record is invalid")]
    InvalidDelegation,
    #[error("delegation delegatee does not match authenticated actor")]
    DelegationPrincipalMismatch,
    #[error("delegator account is disabled")]
    DelegatorDisabled,
    #[error("delegator authorization has been revoked")]
    DelegatorRevoked,
    #[error("delegation has been revoked")]
    DelegationRevoked,
    #[error("delegation has expired")]
    DelegationExpired,
    #[error("delegation is not yet valid")]
    DelegationNotYetValid,
    #[error("delegation scope does not cover target scope")]
    DelegationScopeExceeded,
    #[error("delegation allowed actions do not permit the requested action")]
    DelegationActionNotAllowed,
    #[error("delegator lacks active permission: {0}")]
    DelegatorGrant(GrantRejectCause),
}

impl DenyReason {
    /// Returns a stable, machine-readable `UPPER_SNAKE_CASE` code for this denial reason.
    #[must_use]
    pub const fn reason_code(self) -> &'static str {
        match self {
            Self::InvalidRequest => "INVALID_REQUEST",
            Self::SnapshotPrincipalMismatch => "SNAPSHOT_PRINCIPAL_MISMATCH",
            Self::ActorDisabled => "ACTOR_DISABLED",
            Self::ActorRevoked => "ACTOR_REVOKED",
            Self::SodConflict => "SOD_CONFLICT",
            Self::ActorGrant(GrantRejectCause::NotGranted) => "ACTOR_NOT_GRANTED",
            Self::ActorGrant(GrantRejectCause::Revoked) => "ACTOR_GRANT_REVOKED",
            Self::ActorGrant(GrantRejectCause::Expired) => "ACTOR_GRANT_EXPIRED",
            Self::ActorGrant(GrantRejectCause::NotYetValid) => "ACTOR_GRANT_NOT_YET_VALID",
            Self::OAuthScopeDenied => "OAUTH_SCOPE_DENIED",
            Self::InvalidDelegation => "INVALID_DELEGATION",
            Self::DelegationPrincipalMismatch => "DELEGATION_PRINCIPAL_MISMATCH",
            Self::DelegatorDisabled => "DELEGATOR_DISABLED",
            Self::DelegatorRevoked => "DELEGATOR_REVOKED",
            Self::DelegationRevoked => "DELEGATION_REVOKED",
            Self::DelegationExpired => "DELEGATION_EXPIRED",
            Self::DelegationNotYetValid => "DELEGATION_NOT_YET_VALID",
            Self::DelegationScopeExceeded => "DELEGATION_SCOPE_EXCEEDED",
            Self::DelegationActionNotAllowed => "DELEGATION_ACTION_NOT_ALLOWED",
            Self::DelegatorGrant(GrantRejectCause::NotGranted) => "DELEGATOR_NOT_GRANTED",
            Self::DelegatorGrant(GrantRejectCause::Revoked) => "DELEGATOR_GRANT_REVOKED",
            Self::DelegatorGrant(GrantRejectCause::Expired) => "DELEGATOR_GRANT_EXPIRED",
            Self::DelegatorGrant(GrantRejectCause::NotYetValid) => "DELEGATOR_GRANT_NOT_YET_VALID",
        }
    }
}

/// Validates target scope, action, and hierarchical `ancestors` slice fail-closed.
pub(crate) fn validate_target_and_ancestors(
    target: ScopeRef<'_>,
    ancestors: &[ScopeRef<'_>],
    action: &str,
) -> bool {
    if !target.is_valid() || !is_valid_token(action) {
        return false;
    }
    match target {
        Scope::Global => ancestors.iter().all(|a| matches!(a, Scope::Global)),
        Scope::Resource { .. } => ancestors
            .iter()
            .all(|a| matches!(a, Scope::Resource { .. }) && a.is_valid()),
    }
}

/// Pure fail-closed scope/action authorization decision at explicit timestamp `now`.
pub fn evaluate_access<'a>(
    request: &AccessRequest<'a>,
    now: EpochMs,
) -> Result<AccessEvidence<'a>, DenyReason> {
    if !validate_target_and_ancestors(request.target, request.ancestors, request.action) {
        return Err(DenyReason::InvalidRequest);
    }
    validate_snapshot(
        &request.actor_snapshot,
        request.actor.id(),
        DenyReason::ActorDisabled,
        DenyReason::ActorRevoked,
    )?;

    if let Some(sod) = request.sod
        && sod
            .check_grants(request.actor_snapshot.grants, request.lattice, now)
            .is_err()
    {
        return Err(DenyReason::SodConflict);
    }

    let delegation = request
        .delegation
        .as_ref()
        .map(|del| evaluate_delegation(request, del, now))
        .transpose()?;
    let actor_grant = match_grant(
        request.actor_snapshot.grants,
        request.target,
        request.ancestors,
        request.action,
        request.lattice,
        now,
    )
    .map_err(DenyReason::ActorGrant)?;

    let oauth_constrained = match (request.actor.source(), request.oauth_allowed_actions) {
        (PrincipalSource::OAuthToken, None) => return Err(DenyReason::OAuthScopeDenied),
        (_, Some(allowed)) if !allowed.contains(&request.action) => {
            return Err(DenyReason::OAuthScopeDenied);
        }
        (_, Some(_)) => true,
        (_, None) => false,
    };

    Ok(AccessEvidence {
        actor: request.actor.id(),
        actor_source: request.actor.source(),
        target: request.target,
        action: request.action,
        actor_grant,
        delegation,
        oauth_constrained,
    })
}

fn validate_snapshot(
    snapshot: &PrincipalSnapshot<'_>,
    expected_principal: &PrincipalId,
    disabled_reason: DenyReason,
    revoked_reason: DenyReason,
) -> Result<(), DenyReason> {
    if snapshot.principal != expected_principal {
        return Err(DenyReason::SnapshotPrincipalMismatch);
    }
    if !snapshot.active {
        return Err(disabled_reason);
    }
    if snapshot.revoked {
        return Err(revoked_reason);
    }
    Ok(())
}

fn evaluate_delegation<'a>(
    request: &AccessRequest<'a>,
    del: &DelegationFact<'a>,
    now: EpochMs,
) -> Result<DelegationEvidence<'a>, DenyReason> {
    if !is_valid_token(del.delegation_id) || !del.scope.is_valid() || del.delegator == del.delegatee
    {
        return Err(DenyReason::InvalidDelegation);
    }
    if del.delegatee != request.actor.id() {
        return Err(DenyReason::DelegationPrincipalMismatch);
    }
    validate_snapshot(
        &del.delegator_snapshot,
        del.delegator,
        DenyReason::DelegatorDisabled,
        DenyReason::DelegatorRevoked,
    )?;
    if let Some(sod) = request.sod
        && sod
            .check_grants(del.delegator_snapshot.grants, request.lattice, now)
            .is_err()
    {
        return Err(DenyReason::SodConflict);
    }
    if del.revoked {
        return Err(DenyReason::DelegationRevoked);
    }
    let window = ValidityWindow {
        not_before: del.not_before,
        expires_at: Some(del.expires_at),
    };
    match window.check(now) {
        WindowStatus::Valid => {}
        WindowStatus::Invalid => return Err(DenyReason::InvalidDelegation),
        WindowStatus::NotYetValid => return Err(DenyReason::DelegationNotYetValid),
        WindowStatus::Expired => return Err(DenyReason::DelegationExpired),
    }
    if !del
        .scope
        .matches_in_hierarchy(request.target, request.ancestors)
    {
        return Err(DenyReason::DelegationScopeExceeded);
    }
    if !del.allowed_actions.contains(&request.action) {
        return Err(DenyReason::DelegationActionNotAllowed);
    }

    let delegator_grant = match_grant(
        del.delegator_snapshot.grants,
        request.target,
        request.ancestors,
        request.action,
        request.lattice,
        now,
    )
    .map_err(DenyReason::DelegatorGrant)?;

    Ok(DelegationEvidence {
        delegation_id: del.delegation_id,
        delegator: del.delegator,
        delegator_grant,
    })
}

fn match_grant<'a>(
    grants: &[Grant<'a>],
    target: ScopeRef<'_>,
    ancestors: &[ScopeRef<'_>],
    action: &str,
    lattice: Option<&PermissionLattice>,
    now: EpochMs,
) -> Result<MatchedGrant<'a>, GrantRejectCause> {
    let mut best = GrantRejectCause::NotGranted;
    for grant in grants {
        if !grant.source.is_valid_for(grant.scope)
            || !grant.scope.matches_in_hierarchy(target, ancestors)
        {
            continue;
        }
        let permits_action = match lattice {
            Some(lat) => lat.grant_permits_action(grant, action),
            None => grant.actions.contains(&action),
        };
        if !permits_action {
            continue;
        }
        if grant.revoked {
            best = promote_reject(best, GrantRejectCause::Revoked);
            continue;
        }
        match grant.validity.check(now) {
            WindowStatus::Valid => {
                return Ok(MatchedGrant {
                    source: grant.source,
                    scope: grant.scope,
                });
            }
            WindowStatus::Expired => best = promote_reject(best, GrantRejectCause::Expired),
            WindowStatus::NotYetValid => best = promote_reject(best, GrantRejectCause::NotYetValid),
            WindowStatus::Invalid => {}
        }
    }
    Err(best)
}

const fn promote_reject(
    current: GrantRejectCause,
    candidate: GrantRejectCause,
) -> GrantRejectCause {
    const fn rank(cause: GrantRejectCause) -> u8 {
        match cause {
            GrantRejectCause::NotGranted => 0,
            GrantRejectCause::NotYetValid => 1,
            GrantRejectCause::Expired => 2,
            GrantRejectCause::Revoked => 3,
        }
    }
    if rank(candidate) > rank(current) {
        candidate
    } else {
        current
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::principal::PrincipalKind;

    fn user_principal(
        id: &str,
        source: PrincipalSource,
    ) -> Result<Principal, Box<dyn std::error::Error>> {
        Ok(Principal::new(
            PrincipalId::parse(id)?,
            PrincipalKind::User,
            source,
        ))
    }

    #[test]
    fn hierarchical_ancestors_lattice_and_sod_evaluate_zero_copy()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = EpochMs::from_millis(5_000);
        let org = ScopeRef::resource("org", "acme");
        let project = ScopeRef::resource("project", "alpha");
        let doc = ScopeRef::resource("doc", "d-1");
        let other_doc = ScopeRef::resource("doc", "d-other");
        let ancestors = [org, project, doc];

        let lattice = PermissionLattice::builder()
            .imply_action("doc.admin", "doc.write")?
            .imply_action("doc.write", "doc.read")?
            .imply_role("org_owner", "org_editor")?
            .grant_role_actions("org_editor", ["doc.write"])?
            .build()?;

        let sod = SodConflictMatrix::builder()
            .forbid_role_pair("auditor", "org_editor")?
            .build();

        let actor = user_principal("u-1", PrincipalSource::OpaqueSession)?;
        let org_owner_grant = [Grant::try_new(GrantSource::Role("org_owner"), org, &[])?];
        let req = AccessRequest::new(
            &actor,
            PrincipalSnapshot::new(actor.id(), &org_owner_grant),
            doc,
            "doc.read",
        )
        .with_ancestors(&ancestors)
        .with_lattice(Some(&lattice))
        .with_sod(Some(&sod));

        let evidence = evaluate_access(&req, now)?;
        assert_eq!(evidence.actor_grant().scope(), org);

        // Global in resource ancestors fails closed with InvalidRequest.
        let bad_ancestors = [ScopeRef::Global, project];
        assert_eq!(
            evaluate_access(&req.with_ancestors(&bad_ancestors), now),
            Err(DenyReason::InvalidRequest)
        );

        // Without ancestors, org grant does NOT authorize doc.
        assert_eq!(
            evaluate_access(&req.with_ancestors(&[]), now),
            Err(DenyReason::ActorGrant(GrantRejectCause::NotGranted))
        );

        // Sibling/unrelated resource without org ancestor is denied.
        let other_ancestors = [ScopeRef::resource("org", "other-org")];
        let other_req = AccessRequest::new(
            &actor,
            PrincipalSnapshot::new(actor.id(), &org_owner_grant),
            other_doc,
            "doc.read",
        )
        .with_ancestors(&other_ancestors)
        .with_lattice(Some(&lattice));
        assert_eq!(
            evaluate_access(&other_req, now),
            Err(DenyReason::ActorGrant(GrantRejectCause::NotGranted))
        );

        // Runtime SoD conflict denies even when grant otherwise authorizes the action.
        let conflicting_grants = [
            Grant::try_new(GrantSource::Role("org_owner"), org, &[])?,
            Grant::try_new(GrantSource::Role("auditor"), org, &["audit.read"])?,
        ];
        let conflict_req = AccessRequest::new(
            &actor,
            PrincipalSnapshot::new(actor.id(), &conflicting_grants),
            doc,
            "doc.read",
        )
        .with_ancestors(&ancestors)
        .with_lattice(Some(&lattice))
        .with_sod(Some(&sod));
        assert_eq!(
            evaluate_access(&conflict_req, now),
            Err(DenyReason::SodConflict)
        );
        Ok(())
    }

    proptest! {
        #[test]
        fn proptest_lattice_sod_delegation_intersection_and_ancestors(
            actor_level in 0_u8..=2_u8,
            delegator_level in 0_u8..=2_u8,
            delegation_allows_read in any::<bool>(),
            delegation_allows_write in any::<bool>(),
            actor_has_conflict_role in any::<bool>(),
            target_depth in 0_usize..=2_usize,
            grant_depth in 0_usize..=2_usize,
            requested_write in any::<bool>(),
        ) {
            let now = EpochMs::from_millis(10_000);
            let lattice = PermissionLattice::builder()
                .imply_action("doc.admin", "doc.write")
                .and_then(|b| b.imply_action("doc.write", "doc.read"))
                .and_then(|b| b.build())
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let sod = SodConflictMatrix::builder()
                .forbid_role_pair("creator", "approver")
                .map_err(|e| TestCaseError::fail(e.to_string()))?
                .build();

            let chain = [
                ScopeRef::resource("org", "o1"),
                ScopeRef::resource("project", "p1"),
                ScopeRef::resource("doc", "d1"),
            ];
            let target = *chain.get(target_depth).ok_or_else(|| TestCaseError::fail("depth"))?;
            let grant_scope = *chain.get(grant_depth).ok_or_else(|| TestCaseError::fail("gdepth"))?;
            let ancestors = chain.get(..=target_depth).ok_or_else(|| TestCaseError::fail("anc"))?;

            let level_actions: &[&[&str]] = &[&[], &["doc.read"], &["doc.admin"]];
            let actor_actions = *level_actions.get(usize::from(actor_level)).ok_or_else(|| TestCaseError::fail("al"))?;
            let delegator_actions = *level_actions.get(usize::from(delegator_level)).ok_or_else(|| TestCaseError::fail("dl"))?;

            let actor_id = PrincipalId::parse("actor-1").map_err(|e| TestCaseError::fail(e.to_string()))?;
            let delegator_id = PrincipalId::parse("delegator-1").map_err(|e| TestCaseError::fail(e.to_string()))?;
            let actor = Principal::new(actor_id, PrincipalKind::Service, PrincipalSource::ServiceAssertion);

            let mut actor_grants = vec![
                Grant::try_new(GrantSource::Role("creator"), grant_scope, actor_actions)
                    .map_err(|e| TestCaseError::fail(e.to_string()))?,
            ];
            if actor_has_conflict_role {
                actor_grants.push(
                    Grant::try_new(GrantSource::Role("approver"), grant_scope, &["doc.approve"])
                        .map_err(|e| TestCaseError::fail(e.to_string()))?,
                );
            }
            let delegator_grants = [
                Grant::try_new(GrantSource::Role("owner"), grant_scope, delegator_actions)
                    .map_err(|e| TestCaseError::fail(e.to_string()))?,
            ];

            let mut del_actions: Vec<&str> = Vec::new();
            if delegation_allows_read {
                del_actions.push("doc.read");
            }
            if delegation_allows_write {
                del_actions.push("doc.write");
            }

            let delegation = DelegationFact::new(
                "del-prop",
                &delegator_id,
                actor.id(),
                EpochMs::from_millis(20_000),
                grant_scope,
                &del_actions,
                PrincipalSnapshot::new(&delegator_id, &delegator_grants),
            );

            let req_action = if requested_write { "doc.write" } else { "doc.read" };
            let req = AccessRequest::new(
                &actor,
                PrincipalSnapshot::new(actor.id(), &actor_grants),
                target,
                req_action,
            )
            .with_ancestors(ancestors)
            .with_lattice(Some(&lattice))
            .with_sod(Some(&sod))
            .with_delegation(Some(delegation));

            let res = evaluate_access(&req, now);

            // Invariant 1: SoD conflict MUST ALWAYS deny.
            if actor_has_conflict_role {
                prop_assert_eq!(res, Err(DenyReason::SodConflict));
            } else {
                // Invariant 2: Grant scope covers target iff `grant_depth <= target_depth`.
                let scope_covered = grant_depth <= target_depth;
                // Invariant 3: Lattice action satisfaction.
                let actor_permits = if requested_write { actor_level >= 2 } else { actor_level >= 1 };
                let delegator_permits = if requested_write { delegator_level >= 2 } else { delegator_level >= 1 };
                let del_ceiling_permits = if requested_write { delegation_allows_write } else { delegation_allows_read };
                let expected_allow = scope_covered && actor_permits && delegator_permits && del_ceiling_permits;
                prop_assert_eq!(res.is_ok(), expected_allow);
            }
        }
    }
}
