//! Pure task/worker execution authorization over finite, non-amplifying execution leases.
//!
//! # Contract and Trust Boundary
//!
//! - Only [`PrincipalKind::Service`] executors may execute tasks under an [`ExecutionLease`].
//! - Every [`ExecutionLease`] carries a mandatory finite `expires_at` (`expires_at > issued_at`),
//!   optional `max_lease_duration_ms` cap, exact `allowed_scope`, and `allowed_actions` list.
//! - In [`ExecutionMode::ActingOnBehalfOf`], effective authorization strictly intersects the
//!   lease bounds, executor snapshot, delegation bounds, delegator snapshot, and any OAuth action
//!   ceiling (zero privilege amplification).
//! - Callers must load [`ExecutionLease`], [`PrincipalSnapshot`], and `oauth_allowed_actions`
//!   exclusively from authoritative server-side sources and supply an explicit [`EpochMs`] clock.

use svrkit_core::EpochMs;
use thiserror::Error;

use crate::access::{
    AccessEvidence, AccessRequest, DelegationFact, DenyReason, PrincipalSnapshot, Scope,
    evaluate_access,
};
use crate::is_valid_token;
use crate::principal::{Principal, PrincipalKind};

/// Execution mode governing whether a worker acts directly or on behalf of a delegator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionMode<'a> {
    /// Service principal executes under its own grants constrained by the execution lease.
    Direct,
    /// Service principal acts on behalf of a delegator under strict intersection of both
    /// snapshots, delegation bounds, lease bounds, and any OAuth ceiling.
    ActingOnBehalfOf(DelegationFact<'a>),
}

/// Finite, revocable, scope- and action-bounded lease authorizing a task or background routine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionLease<'a> {
    pub execution_id: &'a str,
    pub task_name: &'a str,
    pub executor: &'a Principal,
    pub issued_at: EpochMs,
    pub not_before: Option<EpochMs>,
    pub expires_at: EpochMs,
    pub max_lease_duration_ms: Option<i64>,
    pub revoked: bool,
    pub allowed_scope: Scope<'a>,
    pub allowed_actions: &'a [&'a str],
    pub mode: ExecutionMode<'a>,
}

/// Borrowed task execution authorization request evaluated purely by [`evaluate_task_execution`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskExecutionRequest<'a> {
    pub lease: ExecutionLease<'a>,
    pub executor_snapshot: PrincipalSnapshot<'a>,
    pub target: Scope<'a>,
    pub action: &'a str,
    pub oauth_allowed_actions: Option<&'a [&'a str]>,
}

/// Borrowed audit evidence returned when task execution is authorized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskExecutionEvidence<'a> {
    pub execution_id: &'a str,
    pub task_name: &'a str,
    pub access: AccessEvidence<'a>,
    pub lease_expires_at: EpochMs,
}

/// Fail-closed denial reason returned by [`evaluate_task_execution`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum TaskDenyReason {
    #[error("task execution lease is malformed or has invalid bounds")]
    InvalidLease,
    #[error("task executor must be a service principal")]
    ExecutorNotService,
    #[error("task execution lease has been revoked")]
    LeaseRevoked,
    #[error("task execution lease is not yet valid")]
    LeaseNotYetValid,
    #[error("task execution lease has expired")]
    LeaseExpired,
    #[error("task execution lease duration exceeds configured maximum")]
    LeaseDurationExceeded,
    #[error("task execution lease scope does not match target scope")]
    LeaseScopeExceeded,
    #[error("task execution lease does not permit the requested action")]
    LeaseActionNotAllowed,
    #[error("task access denied: {0}")]
    Access(#[from] DenyReason),
}

impl TaskDenyReason {
    /// Returns a stable, machine-readable `UPPER_SNAKE_CASE` code for this denial reason.
    #[must_use]
    pub const fn reason_code(self) -> &'static str {
        match self {
            Self::InvalidLease => "TASK_LEASE_INVALID",
            Self::ExecutorNotService => "TASK_EXECUTOR_NOT_SERVICE",
            Self::LeaseRevoked => "TASK_LEASE_REVOKED",
            Self::LeaseNotYetValid => "TASK_LEASE_NOT_YET_VALID",
            Self::LeaseExpired => "TASK_LEASE_EXPIRED",
            Self::LeaseDurationExceeded => "TASK_LEASE_DURATION_EXCEEDED",
            Self::LeaseScopeExceeded => "TASK_LEASE_SCOPE_EXCEEDED",
            Self::LeaseActionNotAllowed => "TASK_LEASE_ACTION_NOT_ALLOWED",
            Self::Access(reason) => reason.reason_code(),
        }
    }
}

/// Pure fail-closed authorization decision for task/worker execution at explicit timestamp `now`.
///
/// Evaluation order (fail-closed):
/// 1. Request target scope and action syntax (`Access(DenyReason::InvalidRequest)`).
/// 2. Lease syntax and temporal invariants (`execution_id`, `task_name`, `allowed_scope`,
///    `expires_at > issued_at`, `not_before < expires_at`, `max_lease_duration_ms > 0` ->
///    `InvalidLease`).
/// 3. Executor principal kind must be [`PrincipalKind::Service`] (`ExecutorNotService`).
/// 4. Optional `max_lease_duration_ms` cap (`expires_at - issued_at <= max_ms`, else
///    `LeaseDurationExceeded`).
/// 5. Lease revocation flag (`LeaseRevoked`).
/// 6. Lease validity window: `now < not_before` (`LeaseNotYetValid`) and `now >= expires_at`
///    (`LeaseExpired`).
/// 7. Exact lease scope match (`LeaseScopeExceeded`).
/// 8. Lease allowed actions membership (`LeaseActionNotAllowed`).
/// 9. Full [`evaluate_access`] evaluation over the executor snapshot, optional delegation, and
///    optional OAuth action ceiling.
pub fn evaluate_task_execution<'a>(
    request: &TaskExecutionRequest<'a>,
    now: EpochMs,
) -> Result<TaskExecutionEvidence<'a>, TaskDenyReason> {
    if !request.target.is_valid() || !is_valid_token(request.action) {
        return Err(TaskDenyReason::Access(DenyReason::InvalidRequest));
    }

    let lease = &request.lease;
    if !is_valid_token(lease.execution_id)
        || !is_valid_token(lease.task_name)
        || !lease.allowed_scope.is_valid()
        || lease.expires_at <= lease.issued_at
        || lease.not_before.is_some_and(|nb| nb >= lease.expires_at)
        || lease.max_lease_duration_ms.is_some_and(|max| max <= 0)
    {
        return Err(TaskDenyReason::InvalidLease);
    }

    if lease.executor.kind != PrincipalKind::Service {
        return Err(TaskDenyReason::ExecutorNotService);
    }

    if let Some(max_ms) = lease.max_lease_duration_ms {
        let duration_ms =
            i128::from(lease.expires_at.as_millis()) - i128::from(lease.issued_at.as_millis());
        if duration_ms > i128::from(max_ms) {
            return Err(TaskDenyReason::LeaseDurationExceeded);
        }
    }

    if lease.revoked {
        return Err(TaskDenyReason::LeaseRevoked);
    }

    if lease.not_before.is_some_and(|nb| now < nb) {
        return Err(TaskDenyReason::LeaseNotYetValid);
    }

    if now >= lease.expires_at {
        return Err(TaskDenyReason::LeaseExpired);
    }

    if !lease.allowed_scope.matches(request.target) {
        return Err(TaskDenyReason::LeaseScopeExceeded);
    }

    if !lease.allowed_actions.contains(&request.action) {
        return Err(TaskDenyReason::LeaseActionNotAllowed);
    }

    let delegation = match lease.mode {
        ExecutionMode::Direct => None,
        ExecutionMode::ActingOnBehalfOf(delegation) => Some(delegation),
    };
    let access = evaluate_access(
        &AccessRequest {
            actor: lease.executor,
            actor_snapshot: request.executor_snapshot,
            target: request.target,
            action: request.action,
            oauth_allowed_actions: request.oauth_allowed_actions,
            delegation,
        },
        now,
    )?;

    Ok(TaskExecutionEvidence {
        execution_id: lease.execution_id,
        task_name: lease.task_name,
        access,
        lease_expires_at: lease.expires_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::{Grant, GrantRejectCause, GrantSource, ValidityWindow};
    use crate::principal::{PrincipalId, PrincipalSource};

    fn principal(id: &str, kind: PrincipalKind, source: PrincipalSource) -> Principal {
        Principal::new(PrincipalId::parse(id).expect("valid id"), kind, source)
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
    fn task_lease_denial_precedence_and_edge_cases() {
        let now = EpochMs::from_millis(5_000);
        let scope = Scope::resource("job", "j-1");
        let other_scope = Scope::resource("job", "j-2");
        let user = principal("u-1", PrincipalKind::User, PrincipalSource::OpaqueSession);
        let client = principal("c-1", PrincipalKind::Client, PrincipalSource::OAuthToken);
        let svc = principal(
            "svc-worker",
            PrincipalKind::Service,
            PrincipalSource::ServiceAssertion,
        );
        let grants = [Grant {
            source: GrantSource::Role("worker"),
            scope,
            actions: &["job.run", "job.cancel"],
            revoked: false,
            validity: ValidityWindow::always(),
        }];

        // Peel every denial layer one at a time in strict precedence order.
        let mut req = TaskExecutionRequest {
            lease: ExecutionLease {
                execution_id: "",
                task_name: " ",
                executor: &user,
                issued_at: EpochMs::from_millis(1_000),
                not_before: Some(EpochMs::from_millis(6_000)),
                expires_at: EpochMs::from_millis(1_000),
                max_lease_duration_ms: Some(0),
                revoked: true,
                allowed_scope: Scope::resource("", "x"),
                allowed_actions: &["job.cancel"],
                mode: ExecutionMode::Direct,
            },
            executor_snapshot: active_snapshot(&svc.id, &grants),
            target: other_scope,
            action: " ",
            oauth_allowed_actions: None,
        };

        assert_eq!(
            evaluate_task_execution(&req, now),
            Err(TaskDenyReason::Access(DenyReason::InvalidRequest))
        );
        req.action = "job.run";
        assert_eq!(
            evaluate_task_execution(&req, now),
            Err(TaskDenyReason::InvalidLease)
        );

        req.lease.execution_id = "exec-1";
        assert_eq!(
            evaluate_task_execution(&req, now),
            Err(TaskDenyReason::InvalidLease)
        );
        req.lease.task_name = "nightly-sync";
        assert_eq!(
            evaluate_task_execution(&req, now),
            Err(TaskDenyReason::InvalidLease)
        );
        req.lease.allowed_scope = scope;
        assert_eq!(
            evaluate_task_execution(&req, now),
            Err(TaskDenyReason::InvalidLease)
        );
        req.lease.expires_at = EpochMs::from_millis(10_000);
        assert_eq!(
            evaluate_task_execution(&req, now),
            Err(TaskDenyReason::InvalidLease)
        );
        req.lease.max_lease_duration_ms = Some(5_000);
        assert_eq!(
            evaluate_task_execution(&req, now),
            Err(TaskDenyReason::ExecutorNotService)
        );

        req.lease.executor = &client;
        assert_eq!(
            evaluate_task_execution(&req, now),
            Err(TaskDenyReason::ExecutorNotService)
        );

        req.lease.executor = &svc;
        // Duration is 10_000 - 1_000 = 9_000 > 5_000.
        assert_eq!(
            evaluate_task_execution(&req, now),
            Err(TaskDenyReason::LeaseDurationExceeded)
        );

        req.lease.max_lease_duration_ms = Some(9_000); // exact boundary permitted
        assert_eq!(
            evaluate_task_execution(&req, now),
            Err(TaskDenyReason::LeaseRevoked)
        );

        req.lease.revoked = false;
        // `now = 5_000 < not_before = 6_000`.
        assert_eq!(
            evaluate_task_execution(&req, now),
            Err(TaskDenyReason::LeaseNotYetValid)
        );

        // `now = 10_000 >= expires_at = 10_000`.
        assert_eq!(
            evaluate_task_execution(&req, EpochMs::from_millis(10_000)),
            Err(TaskDenyReason::LeaseExpired)
        );

        req.lease.not_before = Some(EpochMs::from_millis(2_000));
        assert_eq!(
            evaluate_task_execution(&req, now),
            Err(TaskDenyReason::LeaseScopeExceeded)
        );

        req.target = scope;
        assert_eq!(
            evaluate_task_execution(&req, now),
            Err(TaskDenyReason::LeaseActionNotAllowed)
        );

        req.lease.allowed_actions = &["job.run"];
        let evidence =
            evaluate_task_execution(&req, EpochMs::from_millis(9_999)).expect("authorized");
        assert_eq!(evidence.execution_id, "exec-1");
        assert_eq!(evidence.task_name, "nightly-sync");
        assert_eq!(evidence.lease_expires_at, EpochMs::from_millis(10_000));
        assert_eq!(evidence.access.actor, &svc.id);
        assert!(evidence.access.delegation.is_none());

        // Inverted not_before == expires_at -> InvalidLease.
        let mut inverted = req;
        inverted.lease.not_before = Some(EpochMs::from_millis(10_000));
        assert_eq!(
            evaluate_task_execution(&inverted, now),
            Err(TaskDenyReason::InvalidLease)
        );

        // Extreme timestamp span does not overflow i64 during duration check.
        let mut wide = req;
        wide.lease.issued_at = EpochMs::from_millis(i64::MIN);
        wide.lease.not_before = None;
        wide.lease.expires_at = EpochMs::from_millis(10);
        wide.lease.max_lease_duration_ms = Some(i64::MAX);
        assert_eq!(
            evaluate_task_execution(&wide, now),
            Err(TaskDenyReason::LeaseDurationExceeded)
        );

        // Scope::Global in lease never matches Scope::Resource target.
        let mut global_lease = req;
        global_lease.lease.allowed_scope = Scope::Global;
        assert_eq!(
            evaluate_task_execution(&global_lease, now),
            Err(TaskDenyReason::LeaseScopeExceeded)
        );
    }

    #[test]
    fn acting_on_behalf_of_enforces_non_amplification_and_reason_codes() {
        let now = EpochMs::from_millis(5_000);
        let workspace = Scope::resource("workspace", "ws-9");
        let delegator = principal(
            "u-owner",
            PrincipalKind::User,
            PrincipalSource::OpaqueSession,
        );
        let svc = principal(
            "svc-runner",
            PrincipalKind::Service,
            PrincipalSource::OAuthToken,
        );

        let delegator_grants = [Grant {
            source: GrantSource::Relation("owner"),
            scope: workspace,
            actions: &["report.read", "report.export"],
            revoked: false,
            validity: ValidityWindow::always(),
        }];
        let executor_grants = [Grant {
            source: GrantSource::Role("exporter"),
            scope: workspace,
            actions: &["report.export", "report.purge"],
            revoked: false,
            validity: ValidityWindow::always(),
        }];

        let delegation = DelegationFact {
            delegation_id: "del-99",
            delegator: &delegator.id,
            delegatee: &svc.id,
            revoked: false,
            not_before: Some(EpochMs::from_millis(1_000)),
            expires_at: EpochMs::from_millis(20_000),
            scope: workspace,
            allowed_actions: &["report.read", "report.export", "report.purge"],
            delegator_snapshot: active_snapshot(&delegator.id, &delegator_grants),
        };

        let base = TaskExecutionRequest {
            lease: ExecutionLease {
                execution_id: "exec-99",
                task_name: "export-worker",
                executor: &svc,
                issued_at: EpochMs::from_millis(1_000),
                not_before: None,
                expires_at: EpochMs::from_millis(10_000),
                max_lease_duration_ms: Some(120_000),
                revoked: false,
                allowed_scope: workspace,
                allowed_actions: &["report.read", "report.export", "report.purge"],
                mode: ExecutionMode::ActingOnBehalfOf(delegation),
            },
            executor_snapshot: active_snapshot(&svc.id, &executor_grants),
            target: workspace,
            action: "report.export",
            oauth_allowed_actions: Some(&["report.export"]),
        };

        // Intersection succeeds for `report.export`.
        let evidence = evaluate_task_execution(&base, now).expect("intersection allowed");
        assert!(evidence.access.oauth_constrained);
        assert_eq!(
            evidence
                .access
                .delegation
                .expect("delegation")
                .delegation_id,
            "del-99"
        );

        // Executor lacks `report.read` even though delegator, delegation, and lease permit it.
        let mut missing_exec_grant = base;
        missing_exec_grant.action = "report.read";
        missing_exec_grant.oauth_allowed_actions = Some(&["report.read"]);
        assert_eq!(
            evaluate_task_execution(&missing_exec_grant, now),
            Err(TaskDenyReason::Access(DenyReason::ActorGrant(
                GrantRejectCause::NotGranted
            )))
        );

        // Delegator lacks `report.purge` even though executor, delegation, and lease permit it.
        let mut missing_delegator_grant = base;
        missing_delegator_grant.action = "report.purge";
        missing_delegator_grant.oauth_allowed_actions = Some(&["report.purge"]);
        assert_eq!(
            evaluate_task_execution(&missing_delegator_grant, now),
            Err(TaskDenyReason::Access(DenyReason::DelegatorGrant(
                GrantRejectCause::NotGranted
            )))
        );

        // OAuth ceiling missing -> denied.
        let mut no_oauth = base;
        no_oauth.oauth_allowed_actions = None;
        assert_eq!(
            evaluate_task_execution(&no_oauth, now),
            Err(TaskDenyReason::Access(DenyReason::OAuthScopeDenied))
        );

        // Verify all task reason codes + delegation to DenyReason.
        for (reason, expected) in [
            (TaskDenyReason::InvalidLease, "TASK_LEASE_INVALID"),
            (
                TaskDenyReason::ExecutorNotService,
                "TASK_EXECUTOR_NOT_SERVICE",
            ),
            (TaskDenyReason::LeaseRevoked, "TASK_LEASE_REVOKED"),
            (TaskDenyReason::LeaseNotYetValid, "TASK_LEASE_NOT_YET_VALID"),
            (TaskDenyReason::LeaseExpired, "TASK_LEASE_EXPIRED"),
            (
                TaskDenyReason::LeaseDurationExceeded,
                "TASK_LEASE_DURATION_EXCEEDED",
            ),
            (
                TaskDenyReason::LeaseScopeExceeded,
                "TASK_LEASE_SCOPE_EXCEEDED",
            ),
            (
                TaskDenyReason::LeaseActionNotAllowed,
                "TASK_LEASE_ACTION_NOT_ALLOWED",
            ),
            (
                TaskDenyReason::Access(DenyReason::OAuthScopeDenied),
                "OAUTH_SCOPE_DENIED",
            ),
        ] {
            assert_eq!(reason.reason_code(), expected);
        }
    }
}
