//! Pure scope/action access evaluation over upstream-trusted authorization facts.
//!
//! # Contract and Trust Boundary
//!
//! - Exact scope matching: [`Scope::Global`] matches only [`Scope::Global`] (never implicitly
//!   grants access to [`Scope::Resource`]), and [`GrantSource::Relation`] is valid only on
//!   [`Scope::Resource`].
//! - Non-amplifying delegation: when [`AccessRequest::delegation`] is `Some`, effective permission
//!   is the strict intersection of `delegator_snapshot`, `actor_snapshot`, `delegation.scope`,
//!   `delegation.allowed_actions`, and any OAuth action ceiling.
//! - OAuth ceiling: [`PrincipalSource::OAuthToken`] requires `oauth_allowed_actions: Some(...)`
//!   containing `request.action` (`None` and `Some(&[])` both deny); for any other source,
//!   `Some(...)` strictly narrows permitted actions.
//! - Trusted inputs: callers must load [`Principal`], [`PrincipalSnapshot`], [`Grant`],
//!   [`DelegationFact`], and `oauth_allowed_actions` exclusively from authoritative server-side
//!   stores or verified tokens/sessions at a consistent point in time, expanding any
//!   application-specific role or resource hierarchy into explicit [`Grant`] facts before invoking
//!   [`evaluate_access`].

use svrkit_core::{ApplicationError, EpochMs};
use thiserror::Error;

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
}

/// Half-open validity window `[not_before, expires_at)` in Unix epoch milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ValidityWindow {
    pub not_before: Option<EpochMs>,
    pub expires_at: Option<EpochMs>,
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
#[non_exhaustive]
pub struct Grant<'a> {
    pub source: GrantSource<'a>,
    pub scope: Scope<'a>,
    pub actions: &'a [&'a str],
    pub revoked: bool,
    pub validity: ValidityWindow,
}

impl<'a> Grant<'a> {
    /// Validates `(source, scope)` invariants and constructs a non-revoked, always-valid [`Grant`].
    ///
    /// Rejects invalid tokens/scopes and rejects [`GrantSource::Relation`] combined with
    /// [`Scope::Global`] at construction time.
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
}

/// Current authorization snapshot explicitly bound to a [`PrincipalId`].
///
/// Must be loaded from an authoritative server-side store; never construct from client input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PrincipalSnapshot<'a> {
    pub principal: &'a PrincipalId,
    pub active: bool,
    pub revoked: bool,
    pub grants: &'a [Grant<'a>],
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
}

/// Bounded, finite, revocable delegation binding `delegator` to `delegatee` (actor).
///
/// Effective permission is the strict intersection of `delegator_snapshot`, `actor_snapshot`,
/// `scope` + `allowed_actions`, and any OAuth action ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DelegationFact<'a> {
    pub delegation_id: &'a str,
    pub delegator: &'a PrincipalId,
    pub delegatee: &'a PrincipalId,
    pub revoked: bool,
    pub not_before: Option<EpochMs>,
    pub expires_at: EpochMs,
    pub scope: Scope<'a>,
    pub allowed_actions: &'a [&'a str],
    pub delegator_snapshot: PrincipalSnapshot<'a>,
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
}

/// Borrowed authorization request evaluated purely by [`evaluate_access`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AccessRequest<'a> {
    pub actor: &'a Principal,
    pub actor_snapshot: PrincipalSnapshot<'a>,
    pub target: Scope<'a>,
    pub action: &'a str,
    /// Mandatory for [`PrincipalSource::OAuthToken`] (`None` and `Some(&[])` both deny); strictly
    /// narrows allowed actions for any source when `Some`.
    pub oauth_allowed_actions: Option<&'a [&'a str]>,
    pub delegation: Option<DelegationFact<'a>>,
}

impl<'a> AccessRequest<'a> {
    /// Constructs an [`AccessRequest`] without OAuth ceiling or delegation.
    #[must_use]
    pub const fn new(
        actor: &'a Principal,
        actor_snapshot: PrincipalSnapshot<'a>,
        target: Scope<'a>,
        action: &'a str,
    ) -> Self {
        Self {
            actor,
            actor_snapshot,
            target,
            action,
            oauth_allowed_actions: None,
            delegation: None,
        }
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
}

/// Borrowed grant match recorded in [`AccessEvidence`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MatchedGrant<'a> {
    pub source: GrantSource<'a>,
    pub scope: Scope<'a>,
}

/// Borrowed audit evidence for the delegation leg of an authorized request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelegationEvidence<'a> {
    pub delegation_id: &'a str,
    pub delegator: &'a PrincipalId,
    pub delegator_grant: MatchedGrant<'a>,
}

/// Borrowed audit evidence returned on authorization success.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessEvidence<'a> {
    pub actor: &'a PrincipalId,
    pub actor_source: PrincipalSource,
    pub target: Scope<'a>,
    pub action: &'a str,
    pub actor_grant: MatchedGrant<'a>,
    pub delegation: Option<DelegationEvidence<'a>>,
    pub oauth_constrained: bool,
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
    #[error("access request contains invalid action or target scope")]
    InvalidRequest,
    #[error("authorization snapshot principal does not match evaluated principal")]
    SnapshotPrincipalMismatch,
    #[error("actor account is disabled")]
    ActorDisabled,
    #[error("actor authorization has been revoked")]
    ActorRevoked,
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
    #[error("delegation scope does not match target scope")]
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

/// Pure fail-closed scope/action authorization decision at explicit timestamp `now`.
///
/// Evaluation order (fail-closed):
/// 1. Target scope and action syntax (`InvalidRequest`).
/// 2. Actor snapshot principal binding, active flag, and revocation flag
///    (`SnapshotPrincipalMismatch`, `ActorDisabled`, `ActorRevoked`).
/// 3. Optional delegation validity, delegatee binding, delegator snapshot checks, delegation
///    revocation/window/scope/actions, and delegator grant match.
/// 4. Actor grant match (`ActorGrant`, with rejection precedence `Revoked > Expired > NotYetValid
///    > NotGranted` when no matching grant is active).
/// 5. OAuth action ceiling (`OAuthScopeDenied`).
pub fn evaluate_access<'a>(
    request: &AccessRequest<'a>,
    now: EpochMs,
) -> Result<AccessEvidence<'a>, DenyReason> {
    if !request.target.is_valid() || !is_valid_token(request.action) {
        return Err(DenyReason::InvalidRequest);
    }
    validate_snapshot(
        &request.actor_snapshot,
        &request.actor.id,
        DenyReason::ActorDisabled,
        DenyReason::ActorRevoked,
    )?;

    let delegation = request
        .delegation
        .as_ref()
        .map(|del| evaluate_delegation(request, del, now))
        .transpose()?;
    let actor_grant = match_grant(
        request.actor_snapshot.grants,
        request.target,
        request.action,
        now,
    )
    .map_err(DenyReason::ActorGrant)?;

    let oauth_constrained = match (request.actor.source, request.oauth_allowed_actions) {
        (PrincipalSource::OAuthToken, None) => return Err(DenyReason::OAuthScopeDenied),
        (_, Some(allowed)) if !allowed.contains(&request.action) => {
            return Err(DenyReason::OAuthScopeDenied);
        }
        (_, Some(_)) => true,
        (_, None) => false,
    };

    Ok(AccessEvidence {
        actor: &request.actor.id,
        actor_source: request.actor.source,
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
    if del.delegatee != &request.actor.id {
        return Err(DenyReason::DelegationPrincipalMismatch);
    }
    validate_snapshot(
        &del.delegator_snapshot,
        del.delegator,
        DenyReason::DelegatorDisabled,
        DenyReason::DelegatorRevoked,
    )?;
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
    if !del.scope.matches(request.target) {
        return Err(DenyReason::DelegationScopeExceeded);
    }
    if !del.allowed_actions.contains(&request.action) {
        return Err(DenyReason::DelegationActionNotAllowed);
    }

    let delegator_grant = match_grant(
        del.delegator_snapshot.grants,
        request.target,
        request.action,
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
    target: Scope<'_>,
    action: &str,
    now: EpochMs,
) -> Result<MatchedGrant<'a>, GrantRejectCause> {
    let mut best = GrantRejectCause::NotGranted;
    for grant in grants {
        if !grant.source.is_valid_for(grant.scope)
            || !grant.scope.matches(target)
            || !grant.actions.contains(&action)
        {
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
    use super::*;
    use crate::principal::PrincipalKind;

    fn user_principal(id: &str, source: PrincipalSource) -> Principal {
        Principal::new(
            PrincipalId::parse(id).expect("valid principal id"),
            PrincipalKind::User,
            source,
        )
    }

    fn active_snapshot<'a>(
        principal: &'a PrincipalId,
        grants: &'a [Grant<'a>],
    ) -> PrincipalSnapshot<'a> {
        PrincipalSnapshot {
            principal,
            active: true,
            revoked: false,
            grants,
        }
    }

    #[test]
    fn scope_grant_and_oauth_boundaries() {
        let now = EpochMs::from_millis(5_000);
        let workspace = Scope::resource("workspace", "ws-1");
        let other_workspace = Scope::resource("workspace", "ws-2");
        assert!(Scope::Global.matches(Scope::Global));
        assert!(!Scope::Global.matches(workspace));
        assert!(!Scope::resource("", "ws-1").is_valid());
        assert!(!GrantSource::Relation("owner").is_valid_for(Scope::Global));

        let future = Grant {
            source: GrantSource::Role("editor"),
            scope: workspace,
            actions: &["item.write"],
            revoked: false,
            validity: ValidityWindow::between(
                EpochMs::from_millis(6_000),
                EpochMs::from_millis(9_000),
            ),
        };
        let expired = Grant {
            validity: ValidityWindow::between(
                EpochMs::from_millis(1_000),
                EpochMs::from_millis(5_000),
            ),
            ..future
        };
        let revoked = Grant {
            revoked: true,
            validity: ValidityWindow::always(),
            ..future
        };
        let inverted = Grant {
            validity: ValidityWindow::between(
                EpochMs::from_millis(5_000),
                EpochMs::from_millis(5_000),
            ),
            ..future
        };
        let valid = Grant {
            validity: ValidityWindow::between(
                EpochMs::from_millis(1_000),
                EpochMs::from_millis(9_000),
            ),
            ..future
        };
        assert_eq!(
            match_grant(&[inverted], workspace, "item.write", now),
            Err(GrantRejectCause::NotGranted)
        );
        assert_eq!(
            match_grant(&[future, expired], workspace, "item.write", now),
            Err(GrantRejectCause::Expired)
        );
        assert_eq!(
            match_grant(&[future, expired, revoked], workspace, "item.write", now),
            Err(GrantRejectCause::Revoked)
        );
        assert!(match_grant(&[revoked, expired, valid], workspace, "item.write", now).is_ok());

        let session_actor = user_principal("u-actor", PrincipalSource::OpaqueSession);
        let oauth_actor = user_principal("u-actor", PrincipalSource::OAuthToken);
        let valid_grants = [valid];
        let global_grants = [Grant {
            scope: Scope::Global,
            ..valid
        }];
        let base = AccessRequest {
            actor: &session_actor,
            actor_snapshot: active_snapshot(&session_actor.id, &valid_grants),
            target: workspace,
            action: "item.write",
            oauth_allowed_actions: None,
            delegation: None,
        };
        assert!(
            !evaluate_access(&base, now)
                .expect("valid")
                .oauth_constrained
        );

        let mut req = base;
        req.actor_snapshot.grants = &global_grants;
        assert_eq!(
            evaluate_access(&req, now),
            Err(DenyReason::ActorGrant(GrantRejectCause::NotGranted))
        );

        let mut req = base;
        req.target = other_workspace;
        assert_eq!(
            evaluate_access(&req, now),
            Err(DenyReason::ActorGrant(GrantRejectCause::NotGranted))
        );
        assert_eq!(
            evaluate_access(&base, EpochMs::from_millis(999)),
            Err(DenyReason::ActorGrant(GrantRejectCause::NotYetValid))
        );
        assert_eq!(
            evaluate_access(&base, EpochMs::from_millis(9_000)),
            Err(DenyReason::ActorGrant(GrantRejectCause::Expired))
        );

        let mut req = base;
        req.oauth_allowed_actions = Some(&["item.read"]);
        assert_eq!(
            evaluate_access(&req, now),
            Err(DenyReason::OAuthScopeDenied)
        );

        let mut oauth_req = AccessRequest {
            actor: &oauth_actor,
            ..base
        };
        for ceiling in [None, Some(&[][..]), Some(&["item.read"][..])] {
            oauth_req.oauth_allowed_actions = ceiling;
            assert_eq!(
                evaluate_access(&oauth_req, now),
                Err(DenyReason::OAuthScopeDenied)
            );
        }
        oauth_req.oauth_allowed_actions = Some(&["item.write"]);
        assert!(
            evaluate_access(&oauth_req, now)
                .expect("oauth")
                .oauth_constrained
        );
    }

    #[test]
    fn delegation_bounds_and_strict_denial_precedence() {
        let now = EpochMs::from_millis(5_000);
        let expired_now = EpochMs::from_millis(10_000);
        let workspace = Scope::resource("workspace", "ws-1");
        let other_workspace = Scope::resource("workspace", "ws-2");
        let owner = user_principal("u-owner", PrincipalSource::OpaqueSession);
        let oauth_actor = user_principal("u-actor", PrincipalSource::OAuthToken);
        let other_actor = user_principal("u-other", PrincipalSource::OpaqueSession);

        let empty_grants: [Grant<'_>; 0] = [];
        let owner_grants = [Grant {
            source: GrantSource::Relation("owner"),
            scope: workspace,
            actions: &["item.read", "item.write", "item.delete"],
            revoked: false,
            validity: ValidityWindow::always(),
        }];
        let actor_grants = [Grant {
            source: GrantSource::Role("operator"),
            scope: workspace,
            actions: &["item.read", "item.write"],
            revoked: false,
            validity: ValidityWindow::always(),
        }];

        // Start with every denial condition active simultaneously, peeling one layer at a time.
        let mut req = AccessRequest {
            actor: &oauth_actor,
            actor_snapshot: PrincipalSnapshot {
                principal: &owner.id,
                active: false,
                revoked: true,
                grants: &empty_grants,
            },
            target: other_workspace,
            action: " ",
            oauth_allowed_actions: None,
            delegation: Some(DelegationFact {
                delegation_id: "",
                delegator: &owner.id,
                delegatee: &other_actor.id,
                revoked: true,
                not_before: Some(EpochMs::from_millis(1_000)),
                expires_at: expired_now,
                scope: workspace,
                allowed_actions: &["item.write", "item.delete"],
                delegator_snapshot: PrincipalSnapshot {
                    principal: &oauth_actor.id,
                    active: false,
                    revoked: true,
                    grants: &empty_grants,
                },
            }),
        };

        assert_eq!(
            evaluate_access(&req, expired_now),
            Err(DenyReason::InvalidRequest)
        );
        req.action = "item.read";
        assert_eq!(
            evaluate_access(&req, expired_now),
            Err(DenyReason::SnapshotPrincipalMismatch)
        );
        req.actor_snapshot.principal = &oauth_actor.id;
        assert_eq!(
            evaluate_access(&req, expired_now),
            Err(DenyReason::ActorDisabled)
        );
        req.actor_snapshot.active = true;
        assert_eq!(
            evaluate_access(&req, expired_now),
            Err(DenyReason::ActorRevoked)
        );
        req.actor_snapshot.revoked = false;
        assert_eq!(
            evaluate_access(&req, expired_now),
            Err(DenyReason::InvalidDelegation)
        );
        req.delegation.as_mut().expect("del").delegation_id = "del-1";
        assert_eq!(
            evaluate_access(&req, expired_now),
            Err(DenyReason::DelegationPrincipalMismatch)
        );
        req.delegation.as_mut().expect("del").delegatee = &oauth_actor.id;
        assert_eq!(
            evaluate_access(&req, expired_now),
            Err(DenyReason::SnapshotPrincipalMismatch)
        );
        req.delegation
            .as_mut()
            .expect("del")
            .delegator_snapshot
            .principal = &owner.id;
        assert_eq!(
            evaluate_access(&req, expired_now),
            Err(DenyReason::DelegatorDisabled)
        );
        req.delegation
            .as_mut()
            .expect("del")
            .delegator_snapshot
            .active = true;
        assert_eq!(
            evaluate_access(&req, expired_now),
            Err(DenyReason::DelegatorRevoked)
        );
        req.delegation
            .as_mut()
            .expect("del")
            .delegator_snapshot
            .revoked = false;
        assert_eq!(
            evaluate_access(&req, expired_now),
            Err(DenyReason::DelegationRevoked)
        );
        req.delegation.as_mut().expect("del").revoked = false;
        assert_eq!(
            evaluate_access(&req, expired_now),
            Err(DenyReason::DelegationExpired)
        );
        assert_eq!(
            evaluate_access(&req, now),
            Err(DenyReason::DelegationScopeExceeded)
        );
        req.target = workspace;
        assert_eq!(
            evaluate_access(&req, now),
            Err(DenyReason::DelegationActionNotAllowed)
        );
        req.action = "item.write";
        assert_eq!(
            evaluate_access(&req, now),
            Err(DenyReason::DelegatorGrant(GrantRejectCause::NotGranted))
        );
        req.delegation
            .as_mut()
            .expect("del")
            .delegator_snapshot
            .grants = &owner_grants;
        assert_eq!(
            evaluate_access(&req, now),
            Err(DenyReason::ActorGrant(GrantRejectCause::NotGranted))
        );
        req.actor_snapshot.grants = &actor_grants;
        assert_eq!(
            evaluate_access(&req, now),
            Err(DenyReason::OAuthScopeDenied)
        );
        req.oauth_allowed_actions = Some(&["item.write"]);
        let evidence = evaluate_access(&req, now).expect("valid once all denials cleared");
        assert_eq!(evidence.delegation.expect("del").delegation_id, "del-1");

        // Remaining unique delegation edges (non-amplification, not-yet-valid, inverted, self).
        let mut edge = req;
        edge.action = "item.delete";
        assert_eq!(
            evaluate_access(&edge, now),
            Err(DenyReason::ActorGrant(GrantRejectCause::NotGranted))
        );
        assert_eq!(
            evaluate_access(&req, EpochMs::from_millis(999)),
            Err(DenyReason::DelegationNotYetValid)
        );

        let mut edge = req;
        edge.delegation.as_mut().expect("del").not_before = Some(expired_now);
        assert_eq!(
            evaluate_access(&edge, now),
            Err(DenyReason::InvalidDelegation)
        );

        let mut edge = req;
        edge.delegation.as_mut().expect("del").delegator = &oauth_actor.id;
        assert_eq!(
            evaluate_access(&edge, now),
            Err(DenyReason::InvalidDelegation)
        );
    }

    #[test]
    fn deny_reason_codes_are_stable_and_unique() {
        let cases = [
            (DenyReason::InvalidRequest, "INVALID_REQUEST"),
            (
                DenyReason::SnapshotPrincipalMismatch,
                "SNAPSHOT_PRINCIPAL_MISMATCH",
            ),
            (DenyReason::ActorDisabled, "ACTOR_DISABLED"),
            (DenyReason::ActorRevoked, "ACTOR_REVOKED"),
            (
                DenyReason::ActorGrant(GrantRejectCause::NotGranted),
                "ACTOR_NOT_GRANTED",
            ),
            (
                DenyReason::ActorGrant(GrantRejectCause::Revoked),
                "ACTOR_GRANT_REVOKED",
            ),
            (
                DenyReason::ActorGrant(GrantRejectCause::Expired),
                "ACTOR_GRANT_EXPIRED",
            ),
            (
                DenyReason::ActorGrant(GrantRejectCause::NotYetValid),
                "ACTOR_GRANT_NOT_YET_VALID",
            ),
            (DenyReason::OAuthScopeDenied, "OAUTH_SCOPE_DENIED"),
            (DenyReason::InvalidDelegation, "INVALID_DELEGATION"),
            (
                DenyReason::DelegationPrincipalMismatch,
                "DELEGATION_PRINCIPAL_MISMATCH",
            ),
            (DenyReason::DelegatorDisabled, "DELEGATOR_DISABLED"),
            (DenyReason::DelegatorRevoked, "DELEGATOR_REVOKED"),
            (DenyReason::DelegationRevoked, "DELEGATION_REVOKED"),
            (DenyReason::DelegationExpired, "DELEGATION_EXPIRED"),
            (
                DenyReason::DelegationNotYetValid,
                "DELEGATION_NOT_YET_VALID",
            ),
            (
                DenyReason::DelegationScopeExceeded,
                "DELEGATION_SCOPE_EXCEEDED",
            ),
            (
                DenyReason::DelegationActionNotAllowed,
                "DELEGATION_ACTION_NOT_ALLOWED",
            ),
            (
                DenyReason::DelegatorGrant(GrantRejectCause::NotGranted),
                "DELEGATOR_NOT_GRANTED",
            ),
            (
                DenyReason::DelegatorGrant(GrantRejectCause::Revoked),
                "DELEGATOR_GRANT_REVOKED",
            ),
            (
                DenyReason::DelegatorGrant(GrantRejectCause::Expired),
                "DELEGATOR_GRANT_EXPIRED",
            ),
            (
                DenyReason::DelegatorGrant(GrantRejectCause::NotYetValid),
                "DELEGATOR_GRANT_NOT_YET_VALID",
            ),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for (reason, expected) in cases {
            let code = reason.reason_code();
            assert_eq!(code, expected);
            assert!(seen.insert(code), "duplicate reason_code: {code}");
        }
    }

    #[test]
    fn grant_try_new_rejects_relation_on_global_and_invalid_tokens() {
        assert_eq!(
            Grant::try_new(GrantSource::Relation("owner"), Scope::Global, &["read"]),
            Err(GrantError::RelationRequiresResourceScope)
        );
        assert_eq!(
            Grant::try_new(GrantSource::Role(" "), Scope::Global, &["read"]),
            Err(GrantError::InvalidSource)
        );
        assert_eq!(
            Grant::try_new(
                GrantSource::Role("admin"),
                Scope::resource(" ", "id-1"),
                &["read"],
            ),
            Err(GrantError::InvalidScope)
        );

        let valid_global =
            Grant::try_new(GrantSource::Role("admin"), Scope::Global, &["tenant.read"])
                .expect("role on global is valid");
        assert!(!valid_global.revoked);

        let valid_relation = Grant::try_new(
            GrantSource::Relation("owner"),
            Scope::resource("doc", "d-1"),
            &["doc.write"],
        )
        .expect("relation on resource is valid")
        .with_revoked(true);
        assert!(valid_relation.revoked);
    }
}
