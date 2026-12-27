//! Pure task/worker execution authorization over finite, non-amplifying execution leases.

use svrkit_core::EpochMs;
use thiserror::Error;

use crate::access::{
    AccessEvidence, AccessRequest, DelegationFact, DenyReason, PermissionLattice,
    PrincipalSnapshot, ScopeRef, SodConflictMatrix, evaluate_access, validate_target_and_ancestors,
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
    execution_id: &'a str,
    task_name: &'a str,
    executor: &'a Principal,
    issued_at: EpochMs,
    not_before: Option<EpochMs>,
    expires_at: EpochMs,
    max_lease_duration_ms: Option<i64>,
    revoked: bool,
    allowed_scope: ScopeRef<'a>,
    allowed_actions: &'a [&'a str],
    mode: ExecutionMode<'a>,
}

impl<'a> ExecutionLease<'a> {
    /// Constructs a non-revoked direct [`ExecutionLease`].
    #[must_use]
    pub const fn new(
        execution_id: &'a str,
        task_name: &'a str,
        executor: &'a Principal,
        issued_at: EpochMs,
        expires_at: EpochMs,
        allowed_scope: ScopeRef<'a>,
        allowed_actions: &'a [&'a str],
    ) -> Self {
        Self {
            execution_id,
            task_name,
            executor,
            issued_at,
            not_before: None,
            expires_at,
            max_lease_duration_ms: None,
            revoked: false,
            allowed_scope,
            allowed_actions,
            mode: ExecutionMode::Direct,
        }
    }

    /// Sets an optional `not_before` timestamp.
    #[must_use]
    pub const fn with_not_before(mut self, not_before: Option<EpochMs>) -> Self {
        self.not_before = not_before;
        self
    }

    /// Sets an optional maximum lease duration cap in milliseconds.
    #[must_use]
    pub const fn with_max_lease_duration_ms(mut self, max_ms: Option<i64>) -> Self {
        self.max_lease_duration_ms = max_ms;
        self
    }

    /// Marks whether this lease has been revoked.
    #[must_use]
    pub const fn with_revoked(mut self, revoked: bool) -> Self {
        self.revoked = revoked;
        self
    }

    /// Configures the [`ExecutionMode`] (`Direct` or `ActingOnBehalfOf`).
    #[must_use]
    pub const fn with_mode(mut self, mode: ExecutionMode<'a>) -> Self {
        self.mode = mode;
        self
    }

    /// Returns the execution identifier.
    #[must_use]
    pub const fn execution_id(&self) -> &'a str {
        self.execution_id
    }

    /// Returns the task name.
    #[must_use]
    pub const fn task_name(&self) -> &'a str {
        self.task_name
    }

    /// Returns the executor [`Principal`].
    #[must_use]
    pub const fn executor(&self) -> &'a Principal {
        self.executor
    }

    /// Returns the lease issuance timestamp.
    #[must_use]
    pub const fn issued_at(&self) -> EpochMs {
        self.issued_at
    }

    /// Returns the optional `not_before` bound.
    #[must_use]
    pub const fn not_before(&self) -> Option<EpochMs> {
        self.not_before
    }

    /// Returns the mandatory lease expiration timestamp.
    #[must_use]
    pub const fn expires_at(&self) -> EpochMs {
        self.expires_at
    }

    /// Returns the optional maximum lease duration cap in milliseconds.
    #[must_use]
    pub const fn max_lease_duration_ms(&self) -> Option<i64> {
        self.max_lease_duration_ms
    }

    /// Returns whether this lease is revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Returns the lease's allowed scope ceiling.
    #[must_use]
    pub const fn allowed_scope(&self) -> ScopeRef<'a> {
        self.allowed_scope
    }

    /// Returns the lease's allowed actions ceiling.
    #[must_use]
    pub const fn allowed_actions(&self) -> &'a [&'a str] {
        self.allowed_actions
    }

    /// Returns the [`ExecutionMode`].
    #[must_use]
    pub const fn mode(&self) -> ExecutionMode<'a> {
        self.mode
    }
}

/// Borrowed task execution authorization request evaluated purely by [`evaluate_task_execution`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskExecutionRequest<'a> {
    lease: ExecutionLease<'a>,
    executor_snapshot: PrincipalSnapshot<'a>,
    target: ScopeRef<'a>,
    ancestors: &'a [ScopeRef<'a>],
    action: &'a str,
    lattice: Option<&'a PermissionLattice>,
    sod: Option<&'a SodConflictMatrix>,
    oauth_allowed_actions: Option<&'a [&'a str]>,
}

impl<'a> TaskExecutionRequest<'a> {
    /// Constructs a [`TaskExecutionRequest`].
    #[must_use]
    pub const fn new(
        lease: ExecutionLease<'a>,
        executor_snapshot: PrincipalSnapshot<'a>,
        target: ScopeRef<'a>,
        action: &'a str,
    ) -> Self {
        Self {
            lease,
            executor_snapshot,
            target,
            ancestors: &[],
            action,
            lattice: None,
            sod: None,
            oauth_allowed_actions: None,
        }
    }

    /// Supplies zero-copy hierarchical resource ancestors.
    #[must_use]
    pub const fn with_ancestors(mut self, ancestors: &'a [ScopeRef<'a>]) -> Self {
        self.ancestors = ancestors;
        self
    }

    /// Attaches a static [`PermissionLattice`].
    #[must_use]
    pub const fn with_lattice(mut self, lattice: Option<&'a PermissionLattice>) -> Self {
        self.lattice = lattice;
        self
    }

    /// Attaches a static [`SodConflictMatrix`].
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

    /// Borrows the [`ExecutionLease`].
    #[must_use]
    pub const fn lease(&self) -> &ExecutionLease<'a> {
        &self.lease
    }

    /// Returns the target [`ScopeRef`].
    #[must_use]
    pub const fn target(&self) -> ScopeRef<'a> {
        self.target
    }

    /// Returns the requested action.
    #[must_use]
    pub const fn action(&self) -> &'a str {
        self.action
    }

    /// Returns the optional OAuth action ceiling.
    #[must_use]
    pub const fn oauth_allowed_actions(&self) -> Option<&'a [&'a str]> {
        self.oauth_allowed_actions
    }
}

/// Borrowed audit evidence returned when task execution is authorized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskExecutionEvidence<'a> {
    execution_id: &'a str,
    task_name: &'a str,
    access: AccessEvidence<'a>,
    lease_expires_at: EpochMs,
}

impl<'a> TaskExecutionEvidence<'a> {
    /// Returns the execution identifier.
    #[must_use]
    pub const fn execution_id(&self) -> &'a str {
        self.execution_id
    }

    /// Returns the task name.
    #[must_use]
    pub const fn task_name(&self) -> &'a str {
        self.task_name
    }

    /// Borrows the inner [`AccessEvidence`].
    #[must_use]
    pub const fn access(&self) -> &AccessEvidence<'a> {
        &self.access
    }

    /// Returns the lease expiration timestamp.
    #[must_use]
    pub const fn lease_expires_at(&self) -> EpochMs {
        self.lease_expires_at
    }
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
    #[error("task execution lease scope does not cover target scope")]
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
pub fn evaluate_task_execution<'a>(
    request: &TaskExecutionRequest<'a>,
    now: EpochMs,
) -> Result<TaskExecutionEvidence<'a>, TaskDenyReason> {
    if !validate_target_and_ancestors(request.target, request.ancestors, request.action) {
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

    if lease.executor.kind() != PrincipalKind::Service {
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

    if !lease
        .allowed_scope
        .matches_in_hierarchy(request.target, request.ancestors)
    {
        return Err(TaskDenyReason::LeaseScopeExceeded);
    }

    if !lease.allowed_actions.contains(&request.action) {
        return Err(TaskDenyReason::LeaseActionNotAllowed);
    }

    let delegation = match lease.mode {
        ExecutionMode::Direct => None,
        ExecutionMode::ActingOnBehalfOf(delegation) => Some(delegation),
    };
    let access_req = AccessRequest::new(
        lease.executor,
        request.executor_snapshot,
        request.target,
        request.action,
    )
    .with_ancestors(request.ancestors)
    .with_lattice(request.lattice)
    .with_sod(request.sod)
    .with_oauth_allowed_actions(request.oauth_allowed_actions)
    .with_delegation(delegation);

    let access = evaluate_access(&access_req, now)?;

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
    use crate::access::{Grant, GrantSource, ValidityWindow};
    use crate::principal::{PrincipalId, PrincipalSource};

    #[test]
    fn task_execution_enforces_service_kind_bounds_and_delegation()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = EpochMs::from_millis(5_000);
        let scope = ScopeRef::resource("job", "j-1");
        let svc = Principal::new(
            PrincipalId::parse("svc-worker")?,
            PrincipalKind::Service,
            PrincipalSource::ServiceAssertion,
        );
        let user = Principal::new(
            PrincipalId::parse("u-1")?,
            PrincipalKind::User,
            PrincipalSource::OpaqueSession,
        );
        let grants = [
            Grant::try_new(GrantSource::Role("worker"), scope, &["job.run"])?
                .with_validity(ValidityWindow::always()),
        ];

        let user_lease = ExecutionLease::new(
            "exec-1",
            "sync",
            &user,
            EpochMs::from_millis(1_000),
            EpochMs::from_millis(10_000),
            scope,
            &["job.run"],
        );
        let bad_req = TaskExecutionRequest::new(
            user_lease,
            PrincipalSnapshot::new(svc.id(), &grants),
            scope,
            "job.run",
        );
        assert_eq!(
            evaluate_task_execution(&bad_req, now),
            Err(TaskDenyReason::ExecutorNotService)
        );

        let lease = ExecutionLease::new(
            "exec-1",
            "sync",
            &svc,
            EpochMs::from_millis(1_000),
            EpochMs::from_millis(10_000),
            scope,
            &["job.run"],
        )
        .with_max_lease_duration_ms(Some(9_000));
        let req = TaskExecutionRequest::new(
            lease,
            PrincipalSnapshot::new(svc.id(), &grants),
            scope,
            "job.run",
        );
        let ev = evaluate_task_execution(&req, now)?;
        assert_eq!(ev.execution_id(), "exec-1");
        assert_eq!(ev.task_name(), "sync");
        assert_eq!(ev.access().actor(), svc.id());
        Ok(())
    }
}
