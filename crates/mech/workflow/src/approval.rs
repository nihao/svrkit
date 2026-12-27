//! Pure multi-mode sequential approval engine (zero-Tokio, zero-I/O DOP + FCIS core).
//!
//! Supports:
//! - Sequential multi-step approval chains
//! - Per-step voting modes: [`ApprovalStepMode::AnyOf`] (or-sign / 或签),
//!   [`ApprovalStepMode::AllOf`] (and-sign / 会签), and [`ApprovalStepMode::Quorum`]
//! - Fail-closed separation of duties (`allow_self_approval = false` by default)
//! - Rejection, initiator withdrawal, approver delegation, and pure deadline/timeout evaluation
//!   (`Expire`, `Reject`, or `EscalateTo`)
//! - Monotonic optimistic concurrency `version` and structured [`ApprovalEvent`] audit trail

use core::fmt;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use svrkit_core::id::MAX_ID_LEN;
use svrkit_core::{EpochMs, is_valid_visible_token as is_valid_token};

/// Canonical table name for persisted workflow approval instances.
pub const WORKFLOW_INSTANCES_TABLE: &str = "workflow_instances";

/// Canonical table name for append-only workflow approval audit events.
pub const WORKFLOW_EVENTS_TABLE: &str = "workflow_events";

/// Approval step voting mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ApprovalStepMode {
    /// Any single eligible approver advances the step (or-sign / 或签).
    AnyOf,
    /// Every eligible approver in the step must approve (and-sign / 会签).
    AllOf,
    /// At least `required` distinct eligible approvers must approve.
    Quorum { required: u32 },
}

/// Pure action executed when a step deadline expires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum TimeoutAction {
    /// Transition the approval instance to [`ApprovalStatus::Expired`].
    Expire,
    /// Transition the approval instance to [`ApprovalStatus::Rejected`].
    Reject,
    /// Replace the current step's active approvers with `approvers` and clear the step deadline.
    EscalateTo { approvers: Vec<String> },
}

/// Declarative definition of one step in an [`ApprovalPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalStepSpec {
    pub name: String,
    pub mode: ApprovalStepMode,
    pub approvers: Vec<String>,
    pub timeout_ms: Option<u64>,
    pub on_timeout: TimeoutAction,
}

impl ApprovalStepSpec {
    /// Creates an approval step with no deadline (`on_timeout = TimeoutAction::Expire`).
    #[must_use]
    pub fn new(name: impl Into<String>, mode: ApprovalStepMode, approvers: Vec<String>) -> Self {
        Self {
            name: name.into(),
            mode,
            approvers,
            timeout_ms: None,
            on_timeout: TimeoutAction::Expire,
        }
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout_ms: u64, on_timeout: TimeoutAction) -> Self {
        self.timeout_ms = Some(timeout_ms);
        self.on_timeout = on_timeout;
        self
    }
}

/// Declarative multi-step approval policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalPolicy {
    pub steps: Vec<ApprovalStepSpec>,
    /// Defaults to `false` (initiator cannot approve their own request).
    pub allow_self_approval: bool,
}

impl ApprovalPolicy {
    /// Creates a policy with `allow_self_approval = false` (fail-closed separation of duties).
    #[must_use]
    pub fn new(steps: Vec<ApprovalStepSpec>) -> Self {
        Self {
            steps,
            allow_self_approval: false,
        }
    }

    #[must_use]
    pub const fn with_allow_self_approval(mut self, allow: bool) -> Self {
        self.allow_self_approval = allow;
        self
    }

    /// Validates all steps, deduplicates approvers deterministically, and checks quorum bounds.
    pub fn validate(&self) -> Result<(), ApprovalError> {
        if self.steps.is_empty() {
            return Err(ApprovalError::InvalidPolicy(
                "approval policy must contain at least one step".to_owned(),
            ));
        }
        for (idx, step) in self.steps.iter().enumerate() {
            validate_actor_token("step.name", &step.name)?;
            if step.approvers.is_empty() {
                return Err(ApprovalError::InvalidPolicy(format!(
                    "step {idx} (`{}`) must declare at least one approver",
                    step.name
                )));
            }
            let unique = collect_unique_actors(&step.approvers, "step.approvers")?;
            if let ApprovalStepMode::Quorum { required } = step.mode {
                let count = u32::try_from(unique.len()).unwrap_or(u32::MAX);
                if required == 0 || required > count {
                    return Err(ApprovalError::InvalidPolicy(format!(
                        "step {idx} (`{}`) quorum {required} is outside 1..={count}",
                        step.name
                    )));
                }
            }
            if let Some(ms) = step.timeout_ms
                && ms == 0
            {
                return Err(ApprovalError::InvalidPolicy(format!(
                    "step {idx} (`{}`) timeout_ms must be > 0 when present",
                    step.name
                )));
            }
            if let TimeoutAction::EscalateTo { ref approvers } = step.on_timeout {
                if approvers.is_empty() {
                    return Err(ApprovalError::InvalidPolicy(format!(
                        "step {idx} (`{}`) escalation approvers must not be empty",
                        step.name
                    )));
                }
                let escalated = collect_unique_actors(approvers, "on_timeout.approvers")?;
                if let ApprovalStepMode::Quorum { required } = step.mode {
                    let count = u32::try_from(escalated.len()).unwrap_or(u32::MAX);
                    if required > count {
                        return Err(ApprovalError::InvalidPolicy(format!(
                            "step {idx} (`{}`) escalation approver count {count} is below quorum {required}",
                            step.name
                        )));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Lifecycle status of an [`ApprovalInstance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Rejected,
    Withdrawn,
    Expired,
}

impl ApprovalStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Withdrawn => "withdrawn",
            Self::Expired => "expired",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(Self::Pending),
            "approved" => Some(Self::Approved),
            "rejected" => Some(Self::Rejected),
            "withdrawn" => Some(Self::Withdrawn),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }

    #[must_use]
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Pending)
    }
}

impl fmt::Display for ApprovalStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Decision recorded by an approver on a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecisionKind {
    Approved,
    Rejected,
}

/// Persisted approver vote record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedApproval {
    pub step_index: usize,
    pub actor_id: String,
    pub decision: ApprovalDecisionKind,
    pub comment: Option<String>,
    pub decided_at: EpochMs,
}

/// Immutable value snapshot of an approval workflow instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalInstance {
    pub instance_id: String,
    pub workflow_kind: String,
    pub subject_id: String,
    pub initiator_id: String,
    pub status: ApprovalStatus,
    pub current_step: usize,
    pub version: u64,
    pub policy: ApprovalPolicy,
    pub active_approvers: Vec<String>,
    pub step_entered_at: EpochMs,
    pub step_deadline_at: Option<EpochMs>,
    pub records: Vec<RecordedApproval>,
    pub created_at: EpochMs,
    pub updated_at: EpochMs,
}

/// Commands applied to an [`ApprovalInstance`] via [`ApprovalInstance::apply`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum ApprovalCommand {
    Approve {
        actor_id: String,
        comment: Option<String>,
        now: EpochMs,
    },
    Reject {
        actor_id: String,
        reason: String,
        now: EpochMs,
    },
    Withdraw {
        actor_id: String,
        reason: Option<String>,
        now: EpochMs,
    },
    Delegate {
        actor_id: String,
        to_actor_id: String,
        now: EpochMs,
    },
    EvaluateTimeout {
        now: EpochMs,
    },
}

/// Audit event category emitted by approval transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalEventKind {
    Created,
    StepApproved,
    StepAdvanced,
    Approved,
    Rejected,
    Withdrawn,
    Delegated,
    Escalated,
    Expired,
}

impl ApprovalEventKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::StepApproved => "step_approved",
            Self::StepAdvanced => "step_advanced",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Withdrawn => "withdrawn",
            Self::Delegated => "delegated",
            Self::Escalated => "escalated",
            Self::Expired => "expired",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "created" => Some(Self::Created),
            "step_approved" => Some(Self::StepApproved),
            "step_advanced" => Some(Self::StepAdvanced),
            "approved" => Some(Self::Approved),
            "rejected" => Some(Self::Rejected),
            "withdrawn" => Some(Self::Withdrawn),
            "delegated" => Some(Self::Delegated),
            "escalated" => Some(Self::Escalated),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }
}

/// Structured audit event emitted alongside each state transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalEvent {
    pub instance_id: String,
    pub version: u64,
    pub kind: ApprovalEventKind,
    pub step_index: usize,
    pub actor_id: Option<String>,
    pub detail: Option<String>,
    pub occurred_at: EpochMs,
}

/// Pure transition output: updated snapshot + structured audit event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalTransition {
    pub next: ApprovalInstance,
    pub event: ApprovalEvent,
}

/// Errors returned by pure approval policy validation or state transitions.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalError {
    #[error("invalid approval policy or input: {0}")]
    InvalidPolicy(String),
    #[error("approval instance is already terminal ({status})")]
    NotPending { status: ApprovalStatus },
    #[error("actor `{actor_id}` is not authorized for this approval action")]
    UnauthorizedActor { actor_id: String },
    #[error("initiator `{actor_id}` cannot approve their own request")]
    SelfApprovalForbidden { actor_id: String },
    #[error("actor `{actor_id}` has already recorded a decision on step {step_index}")]
    AlreadyVoted { actor_id: String, step_index: usize },
    #[error("invalid delegation from `{from}` to `{to}`: {reason}")]
    InvalidDelegation {
        from: String,
        to: String,
        reason: &'static str,
    },
    #[error("step deadline has not been reached")]
    DeadlineNotReached,
}

impl From<ApprovalError> for svrkit_core::ApplicationError {
    fn from(err: ApprovalError) -> Self {
        match &err {
            ApprovalError::InvalidPolicy(_) | ApprovalError::InvalidDelegation { .. } => {
                Self::bad_request("INVALID_APPROVAL_REQUEST", err.to_string())
            }
            ApprovalError::UnauthorizedActor { .. }
            | ApprovalError::SelfApprovalForbidden { .. } => {
                Self::forbidden("APPROVAL_FORBIDDEN", err.to_string())
            }
            ApprovalError::NotPending { .. }
            | ApprovalError::AlreadyVoted { .. }
            | ApprovalError::DeadlineNotReached => {
                Self::conflict("APPROVAL_CONFLICT", err.to_string())
            }
        }
    }
}

impl ApprovalInstance {
    /// Starts a new approval workflow instance at `version = 1` and emits its initial
    /// [`ApprovalEventKind::Created`] audit event.
    pub fn start(
        instance_id: impl Into<String>,
        workflow_kind: impl Into<String>,
        subject_id: impl Into<String>,
        initiator_id: impl Into<String>,
        policy: ApprovalPolicy,
        now: EpochMs,
    ) -> Result<ApprovalTransition, ApprovalError> {
        let instance_id = instance_id.into();
        let workflow_kind = workflow_kind.into();
        let subject_id = subject_id.into();
        let initiator_id = initiator_id.into();

        validate_actor_token("instance_id", &instance_id)?;
        validate_actor_token("workflow_kind", &workflow_kind)?;
        validate_actor_token("subject_id", &subject_id)?;
        validate_actor_token("initiator_id", &initiator_id)?;
        policy.validate()?;

        let first_step = policy
            .steps
            .first()
            .ok_or_else(|| ApprovalError::InvalidPolicy("steps must not be empty".to_owned()))?;
        let active_approvers = collect_unique_actors(&first_step.approvers, "step.approvers")?;
        let step_deadline_at = compute_deadline(now, first_step.timeout_ms);

        let next = Self {
            instance_id: instance_id.clone(),
            workflow_kind,
            subject_id,
            initiator_id: initiator_id.clone(),
            status: ApprovalStatus::Pending,
            current_step: 0,
            version: 1,
            policy,
            active_approvers,
            step_entered_at: now,
            step_deadline_at,
            records: Vec::new(),
            created_at: now,
            updated_at: now,
        };
        let event = ApprovalEvent {
            instance_id,
            version: 1,
            kind: ApprovalEventKind::Created,
            step_index: 0,
            actor_id: Some(initiator_id),
            detail: None,
            occurred_at: now,
        };
        Ok(ApprovalTransition { next, event })
    }

    /// Applies a pure [`ApprovalCommand`] and returns the next versioned snapshot + audit event.
    pub fn apply(&self, command: ApprovalCommand) -> Result<ApprovalTransition, ApprovalError> {
        if self.status.is_terminal() {
            return Err(ApprovalError::NotPending {
                status: self.status,
            });
        }
        match command {
            ApprovalCommand::Approve {
                actor_id,
                comment,
                now,
            } => self.apply_approve(actor_id, comment, now),
            ApprovalCommand::Reject {
                actor_id,
                reason,
                now,
            } => self.apply_reject(actor_id, reason, now),
            ApprovalCommand::Withdraw {
                actor_id,
                reason,
                now,
            } => self.apply_withdraw(actor_id, reason, now),
            ApprovalCommand::Delegate {
                actor_id,
                to_actor_id,
                now,
            } => self.apply_delegate(actor_id, to_actor_id, now),
            ApprovalCommand::EvaluateTimeout { now } => self.apply_timeout(now),
        }
    }

    fn apply_approve(
        &self,
        actor_id: String,
        comment: Option<String>,
        now: EpochMs,
    ) -> Result<ApprovalTransition, ApprovalError> {
        validate_actor_token("actor_id", &actor_id)?;
        if !self.policy.allow_self_approval && actor_id == self.initiator_id {
            return Err(ApprovalError::SelfApprovalForbidden { actor_id });
        }
        if !self.active_approvers.iter().any(|a| a == &actor_id) {
            return Err(ApprovalError::UnauthorizedActor { actor_id });
        }
        if self.has_voted_in_current_step(&actor_id) {
            return Err(ApprovalError::AlreadyVoted {
                actor_id,
                step_index: self.current_step,
            });
        }

        let mut next = self.clone();
        next.version = next.version.saturating_add(1);
        next.updated_at = now;
        next.records.push(RecordedApproval {
            step_index: self.current_step,
            actor_id: actor_id.clone(),
            decision: ApprovalDecisionKind::Approved,
            comment: comment.clone(),
            decided_at: now,
        });

        let approved_count = next.current_step_approval_count();
        let step_spec =
            next.policy.steps.get(next.current_step).ok_or_else(|| {
                ApprovalError::InvalidPolicy("current_step out of bounds".to_owned())
            })?;
        let step_satisfied = match step_spec.mode {
            ApprovalStepMode::AnyOf => approved_count >= 1,
            ApprovalStepMode::AllOf => approved_count >= next.active_approvers.len(),
            ApprovalStepMode::Quorum { required } => approved_count >= required as usize,
        };

        let event_kind = if !step_satisfied {
            ApprovalEventKind::StepApproved
        } else if let Some(next_step) = next.policy.steps.get(next.current_step + 1) {
            next.current_step += 1;
            next.active_approvers = collect_unique_actors(&next_step.approvers, "step.approvers")?;
            next.step_entered_at = now;
            next.step_deadline_at = compute_deadline(now, next_step.timeout_ms);
            ApprovalEventKind::StepAdvanced
        } else {
            next.status = ApprovalStatus::Approved;
            next.step_deadline_at = None;
            ApprovalEventKind::Approved
        };

        let event = ApprovalEvent {
            instance_id: next.instance_id.clone(),
            version: next.version,
            kind: event_kind,
            step_index: self.current_step,
            actor_id: Some(actor_id),
            detail: comment,
            occurred_at: now,
        };
        Ok(ApprovalTransition { next, event })
    }

    fn apply_reject(
        &self,
        actor_id: String,
        reason: String,
        now: EpochMs,
    ) -> Result<ApprovalTransition, ApprovalError> {
        validate_actor_token("actor_id", &actor_id)?;
        if !self.active_approvers.iter().any(|a| a == &actor_id) {
            return Err(ApprovalError::UnauthorizedActor { actor_id });
        }
        if self.has_voted_in_current_step(&actor_id) {
            return Err(ApprovalError::AlreadyVoted {
                actor_id,
                step_index: self.current_step,
            });
        }
        let reason_trimmed = reason.trim().to_owned();
        if reason_trimmed.is_empty() {
            return Err(ApprovalError::InvalidPolicy(
                "rejection reason must not be empty".to_owned(),
            ));
        }

        let mut next = self.clone();
        next.version = next.version.saturating_add(1);
        next.status = ApprovalStatus::Rejected;
        next.step_deadline_at = None;
        next.updated_at = now;
        next.records.push(RecordedApproval {
            step_index: self.current_step,
            actor_id: actor_id.clone(),
            decision: ApprovalDecisionKind::Rejected,
            comment: Some(reason_trimmed.clone()),
            decided_at: now,
        });

        let event = ApprovalEvent {
            instance_id: next.instance_id.clone(),
            version: next.version,
            kind: ApprovalEventKind::Rejected,
            step_index: self.current_step,
            actor_id: Some(actor_id),
            detail: Some(reason_trimmed),
            occurred_at: now,
        };
        Ok(ApprovalTransition { next, event })
    }

    fn apply_withdraw(
        &self,
        actor_id: String,
        reason: Option<String>,
        now: EpochMs,
    ) -> Result<ApprovalTransition, ApprovalError> {
        validate_actor_token("actor_id", &actor_id)?;
        if actor_id != self.initiator_id {
            return Err(ApprovalError::UnauthorizedActor { actor_id });
        }
        let mut next = self.clone();
        next.version = next.version.saturating_add(1);
        next.status = ApprovalStatus::Withdrawn;
        next.step_deadline_at = None;
        next.updated_at = now;

        let event = ApprovalEvent {
            instance_id: next.instance_id.clone(),
            version: next.version,
            kind: ApprovalEventKind::Withdrawn,
            step_index: self.current_step,
            actor_id: Some(actor_id),
            detail: reason,
            occurred_at: now,
        };
        Ok(ApprovalTransition { next, event })
    }

    fn apply_delegate(
        &self,
        actor_id: String,
        to_actor_id: String,
        now: EpochMs,
    ) -> Result<ApprovalTransition, ApprovalError> {
        validate_actor_token("actor_id", &actor_id)?;
        validate_actor_token("to_actor_id", &to_actor_id)?;
        if actor_id == to_actor_id {
            return Err(ApprovalError::InvalidDelegation {
                from: actor_id,
                to: to_actor_id,
                reason: "cannot delegate to self",
            });
        }
        if !self.policy.allow_self_approval && to_actor_id == self.initiator_id {
            return Err(ApprovalError::InvalidDelegation {
                from: actor_id,
                to: to_actor_id,
                reason: "cannot delegate to request initiator when self-approval is forbidden",
            });
        }
        let Some(pos) = self.active_approvers.iter().position(|a| a == &actor_id) else {
            return Err(ApprovalError::UnauthorizedActor { actor_id });
        };
        if self.has_voted_in_current_step(&actor_id) {
            return Err(ApprovalError::AlreadyVoted {
                actor_id,
                step_index: self.current_step,
            });
        }
        if self.active_approvers.iter().any(|a| a == &to_actor_id) {
            return Err(ApprovalError::InvalidDelegation {
                from: actor_id,
                to: to_actor_id,
                reason: "target actor is already an active approver on this step",
            });
        }

        let mut next = self.clone();
        next.version = next.version.saturating_add(1);
        let slot = next.active_approvers.get_mut(pos).ok_or_else(|| {
            ApprovalError::InvalidPolicy("approver index out of bounds".to_owned())
        })?;
        *slot = to_actor_id.clone();
        next.updated_at = now;

        let event = ApprovalEvent {
            instance_id: next.instance_id.clone(),
            version: next.version,
            kind: ApprovalEventKind::Delegated,
            step_index: self.current_step,
            actor_id: Some(actor_id),
            detail: Some(to_actor_id),
            occurred_at: now,
        };
        Ok(ApprovalTransition { next, event })
    }

    fn apply_timeout(&self, now: EpochMs) -> Result<ApprovalTransition, ApprovalError> {
        let Some(deadline) = self.step_deadline_at else {
            return Err(ApprovalError::DeadlineNotReached);
        };
        if now < deadline {
            return Err(ApprovalError::DeadlineNotReached);
        }

        let mut next = self.clone();
        next.version = next.version.saturating_add(1);
        next.step_deadline_at = None;
        next.updated_at = now;

        let action = next
            .policy
            .steps
            .get(next.current_step)
            .ok_or_else(|| ApprovalError::InvalidPolicy("current_step out of bounds".to_owned()))?
            .on_timeout
            .clone();
        let (event_kind, detail) = match action {
            TimeoutAction::Expire => {
                next.status = ApprovalStatus::Expired;
                (
                    ApprovalEventKind::Expired,
                    Some("step deadline expired".to_owned()),
                )
            }
            TimeoutAction::Reject => {
                next.status = ApprovalStatus::Rejected;
                (
                    ApprovalEventKind::Rejected,
                    Some("auto-rejected on step deadline expiry".to_owned()),
                )
            }
            TimeoutAction::EscalateTo { approvers } => {
                let unique = collect_unique_actors(&approvers, "on_timeout.approvers")?;
                let joined = unique.join(",");
                next.active_approvers = unique;
                (ApprovalEventKind::Escalated, Some(joined))
            }
        };

        let event = ApprovalEvent {
            instance_id: next.instance_id.clone(),
            version: next.version,
            kind: event_kind,
            step_index: self.current_step,
            actor_id: None,
            detail,
            occurred_at: now,
        };
        Ok(ApprovalTransition { next, event })
    }

    fn has_voted_in_current_step(&self, actor_id: &str) -> bool {
        self.records
            .iter()
            .any(|r| r.step_index == self.current_step && r.actor_id == actor_id)
    }

    fn current_step_approval_count(&self) -> usize {
        self.records
            .iter()
            .filter(|r| {
                r.step_index == self.current_step && r.decision == ApprovalDecisionKind::Approved
            })
            .count()
    }
}

fn validate_actor_token(field: &'static str, value: &str) -> Result<(), ApprovalError> {
    if value.is_empty() || value.len() > MAX_ID_LEN || !is_valid_token(value) {
        return Err(ApprovalError::InvalidPolicy(format!(
            "{field} must be a non-empty token <= {MAX_ID_LEN} bytes without control characters"
        )));
    }
    Ok(())
}

fn collect_unique_actors(
    raw: &[String],
    field: &'static str,
) -> Result<Vec<String>, ApprovalError> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for actor in raw {
        validate_actor_token(field, actor)?;
        if seen.insert(actor.as_str()) {
            out.push(actor.clone());
        }
    }
    Ok(out)
}

fn compute_deadline(now: EpochMs, timeout_ms: Option<u64>) -> Option<EpochMs> {
    timeout_ms.map(|ms| now.saturating_add(i64::try_from(ms).unwrap_or(i64::MAX)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_step_all_of_then_any_of_with_delegation_and_self_approval_guard() {
        let policy = ApprovalPolicy::new(vec![
            ApprovalStepSpec::new(
                "finance-review",
                ApprovalStepMode::AllOf,
                vec!["alice".to_owned(), "bob".to_owned()],
            ),
            ApprovalStepSpec::new(
                "vp-signoff",
                ApprovalStepMode::AnyOf,
                vec!["carol".to_owned(), "dave".to_owned()],
            ),
        ]);
        let t0 = EpochMs::from_millis(1_700_000_000_000);
        let created =
            ApprovalInstance::start("apr-1", "purchase_order", "po-42", "alice", policy, t0)
                .expect("start");

        // Self-approval blocked by default (alice is initiator).
        assert_eq!(
            created.next.apply(ApprovalCommand::Approve {
                actor_id: "alice".to_owned(),
                comment: None,
                now: t0,
            }),
            Err(ApprovalError::SelfApprovalForbidden {
                actor_id: "alice".to_owned()
            })
        );

        // Alice delegates her review seat to eve.
        let delegated = created
            .next
            .apply(ApprovalCommand::Delegate {
                actor_id: "alice".to_owned(),
                to_actor_id: "eve".to_owned(),
                now: EpochMs::from_millis(t0.as_millis() + 1_000),
            })
            .expect("delegate");
        assert_eq!(delegated.event.kind, ApprovalEventKind::Delegated);

        // Eve approves (1/2 in AllOf) -> stays on step 0.
        let s1 = delegated
            .next
            .apply(ApprovalCommand::Approve {
                actor_id: "eve".to_owned(),
                comment: Some("checked".to_owned()),
                now: EpochMs::from_millis(t0.as_millis() + 2_000),
            })
            .expect("eve approve");
        assert_eq!(s1.event.kind, ApprovalEventKind::StepApproved);
        assert_eq!(s1.next.current_step, 0);

        // Bob approves (2/2 in AllOf) -> advances to step 1.
        let s2 = s1
            .next
            .apply(ApprovalCommand::Approve {
                actor_id: "bob".to_owned(),
                comment: None,
                now: EpochMs::from_millis(t0.as_millis() + 3_000),
            })
            .expect("bob approve");
        assert_eq!(s2.event.kind, ApprovalEventKind::StepAdvanced);
        assert_eq!(s2.next.current_step, 1);

        // Carol approves step 1 (AnyOf) -> Approved!
        let done = s2
            .next
            .apply(ApprovalCommand::Approve {
                actor_id: "carol".to_owned(),
                comment: Some("lgtm".to_owned()),
                now: EpochMs::from_millis(t0.as_millis() + 4_000),
            })
            .expect("carol approve");
        assert_eq!(done.event.kind, ApprovalEventKind::Approved);
        assert_eq!(done.next.status, ApprovalStatus::Approved);
        assert_eq!(done.next.version, 5);
    }

    #[test]
    fn timeout_escalation_replaces_approvers_and_allows_completion() {
        let policy = ApprovalPolicy::new(vec![
            ApprovalStepSpec::new(
                "manager-review",
                ApprovalStepMode::AnyOf,
                vec!["mgr-1".to_owned()],
            )
            .with_timeout(
                60_000,
                TimeoutAction::EscalateTo {
                    approvers: vec!["director-1".to_owned()],
                },
            ),
        ]);
        let t0 = EpochMs::from_millis(1_700_000_000_000);
        let created = ApprovalInstance::start("apr-2", "expense", "exp-9", "emp-1", policy, t0)
            .expect("start");

        assert_eq!(
            created.next.apply(ApprovalCommand::EvaluateTimeout {
                now: EpochMs::from_millis(t0.as_millis() + 59_999),
            }),
            Err(ApprovalError::DeadlineNotReached)
        );

        let escalated = created
            .next
            .apply(ApprovalCommand::EvaluateTimeout {
                now: EpochMs::from_millis(t0.as_millis() + 60_000),
            })
            .expect("escalate");
        assert_eq!(escalated.event.kind, ApprovalEventKind::Escalated);
        assert_eq!(escalated.next.active_approvers, vec!["director-1"]);

        let done = escalated
            .next
            .apply(ApprovalCommand::Approve {
                actor_id: "director-1".to_owned(),
                comment: Some("approved on escalation".to_owned()),
                now: EpochMs::from_millis(t0.as_millis() + 61_000),
            })
            .expect("approve");
        assert_eq!(done.next.status, ApprovalStatus::Approved);
    }
}
