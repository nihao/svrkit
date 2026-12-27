//! Pure approval workflow state machine ([`ApprovalInstance`]) transitions.

use serde::{Deserialize, Serialize};
use svrkit_core::EpochMs;
use svrkit_core::crypto::constant_time_eq;
use uuid::Uuid;

use super::types::{
    ApprovalCommand, ApprovalDecisionKind, ApprovalError, ApprovalEvent, ApprovalEventKind,
    ApprovalPolicy, ApprovalStatus, ApprovalStepMode, ApprovalTransition, NewApprovalEvent,
    RecordedApproval, SubjectBinding, TimeoutAction, collect_unique_actors, compute_deadline,
    validate_actor_token, validate_comment_len, validate_optional_comment,
};

/// Immutable value snapshot of an approval workflow instance (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalInstance {
    instance_id: Uuid,
    workflow_kind: String,
    subject_id: String,
    subject_version: u64,
    content_sha256: String,
    initiator_id: String,
    status: ApprovalStatus,
    current_step: usize,
    step_round: u32,
    version: u64,
    policy: ApprovalPolicy,
    active_approvers: Vec<String>,
    step_entered_at: EpochMs,
    step_deadline_at: Option<EpochMs>,
    records: Vec<RecordedApproval>,
    created_at: EpochMs,
    updated_at: EpochMs,
}

#[cfg(feature = "postgres")]
pub(crate) struct ReconstructedInstanceFields {
    pub instance_id: Uuid,
    pub workflow_kind: String,
    pub subject_id: String,
    pub subject_version: u64,
    pub content_sha256: String,
    pub initiator_id: String,
    pub status: ApprovalStatus,
    pub current_step: usize,
    pub step_round: u32,
    pub version: u64,
    pub policy: ApprovalPolicy,
    pub active_approvers: Vec<String>,
    pub step_entered_at: EpochMs,
    pub step_deadline_at: Option<EpochMs>,
    pub records: Vec<RecordedApproval>,
    pub created_at: EpochMs,
    pub updated_at: EpochMs,
}

impl ApprovalInstance {
    #[cfg(feature = "postgres")]
    pub(crate) fn from_reconstructed(fields: ReconstructedInstanceFields) -> Self {
        Self {
            instance_id: fields.instance_id,
            workflow_kind: fields.workflow_kind,
            subject_id: fields.subject_id,
            subject_version: fields.subject_version,
            content_sha256: fields.content_sha256,
            initiator_id: fields.initiator_id,
            status: fields.status,
            current_step: fields.current_step,
            step_round: fields.step_round,
            version: fields.version,
            policy: fields.policy,
            active_approvers: fields.active_approvers,
            step_entered_at: fields.step_entered_at,
            step_deadline_at: fields.step_deadline_at,
            records: fields.records,
            created_at: fields.created_at,
            updated_at: fields.updated_at,
        }
    }

    #[must_use]
    pub const fn instance_id(&self) -> Uuid {
        self.instance_id
    }

    #[must_use]
    pub fn workflow_kind(&self) -> &str {
        &self.workflow_kind
    }

    #[must_use]
    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }

    #[must_use]
    pub const fn subject_version(&self) -> u64 {
        self.subject_version
    }

    #[must_use]
    pub fn content_sha256(&self) -> &str {
        &self.content_sha256
    }

    #[must_use]
    pub fn initiator_id(&self) -> &str {
        &self.initiator_id
    }

    #[must_use]
    pub const fn status(&self) -> ApprovalStatus {
        self.status
    }

    #[must_use]
    pub const fn current_step(&self) -> usize {
        self.current_step
    }

    #[must_use]
    pub const fn step_round(&self) -> u32 {
        self.step_round
    }

    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    #[must_use]
    pub const fn policy(&self) -> &ApprovalPolicy {
        &self.policy
    }

    #[must_use]
    pub fn active_approvers(&self) -> &[String] {
        &self.active_approvers
    }

    #[must_use]
    pub const fn step_entered_at(&self) -> EpochMs {
        self.step_entered_at
    }

    #[must_use]
    pub const fn step_deadline_at(&self) -> Option<EpochMs> {
        self.step_deadline_at
    }

    #[must_use]
    pub fn records(&self) -> &[RecordedApproval] {
        &self.records
    }

    #[must_use]
    pub const fn created_at(&self) -> EpochMs {
        self.created_at
    }

    #[must_use]
    pub const fn updated_at(&self) -> EpochMs {
        self.updated_at
    }

    /// Returns the required approval quorum for the current step.
    #[must_use]
    pub fn current_step_quorum(&self) -> u32 {
        self.policy
            .steps()
            .get(self.current_step)
            .map_or(1, |s| s.required_quorum(self.active_approvers.len()))
    }

    /// Starts a new approval workflow instance at `version = 1`, `step_round = 0`, rejecting
    /// self-approval deadlocks upfront and binding `(subject_version, content_sha256)`.
    pub fn start(
        instance_id: Uuid,
        workflow_kind: impl Into<String>,
        subject_id: impl Into<String>,
        subject: SubjectBinding,
        initiator_id: impl Into<String>,
        policy: ApprovalPolicy,
        now: EpochMs,
    ) -> Result<ApprovalTransition, ApprovalError> {
        let workflow_kind = workflow_kind.into();
        let subject_id = subject_id.into();
        let initiator_id = initiator_id.into();

        validate_actor_token("workflow_kind", &workflow_kind)?;
        validate_actor_token("subject_id", &subject_id)?;
        validate_actor_token("initiator_id", &initiator_id)?;
        policy.validate_for_initiator(&initiator_id)?;

        let first_step = policy
            .steps()
            .first()
            .ok_or_else(|| ApprovalError::InvalidPolicy("steps must not be empty".to_owned()))?;
        let active_approvers = collect_unique_actors(first_step.approvers(), "step.approvers")?;
        let step_deadline_at = compute_deadline(now, first_step.timeout_ms());
        let (subject_version, content_sha256) = subject.into_parts();

        let next = Self {
            instance_id,
            workflow_kind,
            subject_id,
            subject_version,
            content_sha256,
            initiator_id: initiator_id.clone(),
            status: ApprovalStatus::Pending,
            current_step: 0,
            step_round: 0,
            version: 1,
            policy,
            active_approvers,
            step_entered_at: now,
            step_deadline_at,
            records: Vec::new(),
            created_at: now,
            updated_at: now,
        };
        let event = ApprovalEvent::new(NewApprovalEvent {
            instance_id,
            version: 1,
            kind: ApprovalEventKind::Created,
            step_index: 0,
            step_round: 0,
            actor_id: Some(initiator_id),
            detail: None,
            occurred_at: now,
        });
        Ok(ApprovalTransition::new(next, event))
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
                expected_subject,
                comment,
                now,
            } => self.apply_approve(actor_id, &expected_subject, comment, now),
            ApprovalCommand::Reject {
                actor_id,
                expected_subject,
                reason,
                now,
            } => self.apply_reject(actor_id, &expected_subject, reason, now),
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

    fn verify_subject_binding(&self, expected: &SubjectBinding) -> Result<(), ApprovalError> {
        if expected.subject_version() != self.subject_version {
            return Err(ApprovalError::StaleSubjectVersion {
                expected: expected.subject_version(),
                actual: self.subject_version,
            });
        }
        if !constant_time_eq(
            expected.content_sha256().as_bytes(),
            self.content_sha256.as_bytes(),
        ) {
            return Err(ApprovalError::SubjectContentMismatch);
        }
        Ok(())
    }

    fn apply_approve(
        &self,
        actor_id: String,
        expected_subject: &SubjectBinding,
        comment: Option<String>,
        now: EpochMs,
    ) -> Result<ApprovalTransition, ApprovalError> {
        validate_actor_token("actor_id", &actor_id)?;
        validate_optional_comment(comment.as_deref())?;
        self.verify_subject_binding(expected_subject)?;

        if !self.policy.allow_self_approval() && actor_id == self.initiator_id {
            return Err(ApprovalError::SelfApprovalForbidden { actor_id });
        }
        if !self.active_approvers.iter().any(|a| a == &actor_id) {
            return Err(ApprovalError::UnauthorizedActor { actor_id });
        }
        if self.has_voted_in_current_round(&actor_id) {
            return Err(ApprovalError::AlreadyVoted {
                actor_id,
                step_index: self.current_step,
                step_round: self.step_round,
            });
        }

        let mut next = self.clone();
        next.version = next.version.saturating_add(1);
        next.updated_at = now;
        next.records.push(RecordedApproval::new(
            self.current_step,
            self.step_round,
            actor_id.clone(),
            ApprovalDecisionKind::Approved,
            comment.clone(),
            now,
        ));

        let approved_count = next.current_round_approval_count();
        let step_mode = next
            .policy
            .steps()
            .get(next.current_step)
            .ok_or_else(|| ApprovalError::InvalidPolicy("current_step out of bounds".to_owned()))?
            .mode();
        let step_satisfied = match step_mode {
            ApprovalStepMode::AnyOf => approved_count >= 1,
            ApprovalStepMode::AllOf => approved_count >= next.active_approvers.len(),
            ApprovalStepMode::Quorum { required } => approved_count >= required as usize,
        };

        let event_kind = if !step_satisfied {
            ApprovalEventKind::StepApproved
        } else if let Some(next_step) = next.policy.steps().get(next.current_step + 1).cloned() {
            next.current_step += 1;
            next.step_round = 0;
            next.active_approvers = collect_unique_actors(next_step.approvers(), "step.approvers")?;
            next.step_entered_at = now;
            next.step_deadline_at = compute_deadline(now, next_step.timeout_ms());
            ApprovalEventKind::StepAdvanced
        } else {
            next.status = ApprovalStatus::Approved;
            next.step_deadline_at = None;
            ApprovalEventKind::Approved
        };

        let event = ApprovalEvent::new(NewApprovalEvent {
            instance_id: next.instance_id,
            version: next.version,
            kind: event_kind,
            step_index: self.current_step,
            step_round: self.step_round,
            actor_id: Some(actor_id),
            detail: comment,
            occurred_at: now,
        });
        Ok(ApprovalTransition::new(next, event))
    }

    fn apply_reject(
        &self,
        actor_id: String,
        expected_subject: &SubjectBinding,
        reason: String,
        now: EpochMs,
    ) -> Result<ApprovalTransition, ApprovalError> {
        validate_actor_token("actor_id", &actor_id)?;
        self.verify_subject_binding(expected_subject)?;

        if !self.active_approvers.iter().any(|a| a == &actor_id) {
            return Err(ApprovalError::UnauthorizedActor { actor_id });
        }
        if self.has_voted_in_current_round(&actor_id) {
            return Err(ApprovalError::AlreadyVoted {
                actor_id,
                step_index: self.current_step,
                step_round: self.step_round,
            });
        }
        let reason_trimmed = reason.trim().to_owned();
        if reason_trimmed.is_empty() {
            return Err(ApprovalError::InvalidPolicy(
                "rejection reason must not be empty".to_owned(),
            ));
        }
        validate_comment_len(&reason_trimmed)?;

        let mut next = self.clone();
        next.version = next.version.saturating_add(1);
        next.status = ApprovalStatus::Rejected;
        next.step_deadline_at = None;
        next.updated_at = now;
        next.records.push(RecordedApproval::new(
            self.current_step,
            self.step_round,
            actor_id.clone(),
            ApprovalDecisionKind::Rejected,
            Some(reason_trimmed.clone()),
            now,
        ));

        let event = ApprovalEvent::new(NewApprovalEvent {
            instance_id: next.instance_id,
            version: next.version,
            kind: ApprovalEventKind::Rejected,
            step_index: self.current_step,
            step_round: self.step_round,
            actor_id: Some(actor_id),
            detail: Some(reason_trimmed),
            occurred_at: now,
        });
        Ok(ApprovalTransition::new(next, event))
    }

    fn apply_withdraw(
        &self,
        actor_id: String,
        reason: Option<String>,
        now: EpochMs,
    ) -> Result<ApprovalTransition, ApprovalError> {
        validate_actor_token("actor_id", &actor_id)?;
        validate_optional_comment(reason.as_deref())?;
        if actor_id != self.initiator_id {
            return Err(ApprovalError::UnauthorizedActor { actor_id });
        }
        let mut next = self.clone();
        next.version = next.version.saturating_add(1);
        next.status = ApprovalStatus::Withdrawn;
        next.step_deadline_at = None;
        next.updated_at = now;

        let event = ApprovalEvent::new(NewApprovalEvent {
            instance_id: next.instance_id,
            version: next.version,
            kind: ApprovalEventKind::Withdrawn,
            step_index: self.current_step,
            step_round: self.step_round,
            actor_id: Some(actor_id),
            detail: reason,
            occurred_at: now,
        });
        Ok(ApprovalTransition::new(next, event))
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
        if !self.policy.allow_self_approval() && to_actor_id == self.initiator_id {
            return Err(ApprovalError::InvalidDelegation {
                from: actor_id,
                to: to_actor_id,
                reason: "cannot delegate to request initiator when self-approval is forbidden",
            });
        }
        let Some(pos) = self.active_approvers.iter().position(|a| a == &actor_id) else {
            return Err(ApprovalError::UnauthorizedActor { actor_id });
        };
        if self.has_voted_in_current_round(&actor_id) {
            return Err(ApprovalError::AlreadyVoted {
                actor_id,
                step_index: self.current_step,
                step_round: self.step_round,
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

        let event = ApprovalEvent::new(NewApprovalEvent {
            instance_id: next.instance_id,
            version: next.version,
            kind: ApprovalEventKind::Delegated,
            step_index: self.current_step,
            step_round: self.step_round,
            actor_id: Some(actor_id),
            detail: Some(to_actor_id),
            occurred_at: now,
        });
        Ok(ApprovalTransition::new(next, event))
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
        next.updated_at = now;

        let step = next
            .policy
            .steps()
            .get(next.current_step)
            .ok_or_else(|| ApprovalError::InvalidPolicy("current_step out of bounds".to_owned()))?
            .clone();
        let (event_kind, detail, event_round) = match step.on_timeout() {
            TimeoutAction::Expire => {
                next.status = ApprovalStatus::Expired;
                next.step_deadline_at = None;
                (
                    ApprovalEventKind::Expired,
                    Some("step deadline expired".to_owned()),
                    self.step_round,
                )
            }
            TimeoutAction::Reject => {
                next.status = ApprovalStatus::Rejected;
                next.step_deadline_at = None;
                (
                    ApprovalEventKind::Rejected,
                    Some("auto-rejected on step deadline expiry".to_owned()),
                    self.step_round,
                )
            }
            TimeoutAction::EscalateTo { approvers } => {
                let unique = collect_unique_actors(approvers, "on_timeout.approvers")?;
                let joined = unique.join(",");
                next.step_round = next.step_round.saturating_add(1);
                next.active_approvers = unique;
                next.step_entered_at = now;
                next.step_deadline_at = compute_deadline(now, step.timeout_ms());
                (ApprovalEventKind::Escalated, Some(joined), next.step_round)
            }
        };

        let event = ApprovalEvent::new(NewApprovalEvent {
            instance_id: next.instance_id,
            version: next.version,
            kind: event_kind,
            step_index: self.current_step,
            step_round: event_round,
            actor_id: None,
            detail,
            occurred_at: now,
        });
        Ok(ApprovalTransition::new(next, event))
    }

    fn has_voted_in_current_round(&self, actor_id: &str) -> bool {
        self.records.iter().any(|r| {
            r.step_index() == self.current_step
                && r.step_round() == self.step_round
                && r.actor_id() == actor_id
        })
    }

    fn current_round_approval_count(&self) -> usize {
        self.records
            .iter()
            .filter(|r| {
                r.step_index() == self.current_step
                    && r.step_round() == self.step_round
                    && r.decision() == ApprovalDecisionKind::Approved
            })
            .count()
    }
}
