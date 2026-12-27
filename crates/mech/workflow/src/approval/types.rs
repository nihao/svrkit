//! Value types, policies, commands, events, and validation helpers for the approval engine.

use core::fmt;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use svrkit_core::canonical_json::canonical_json_sha256;
use svrkit_core::id::MAX_ID_LEN;
use svrkit_core::{EpochMs, is_valid_visible_token as is_valid_token};
use uuid::Uuid;

use super::engine::ApprovalInstance;

/// Canonical table name for normalized workflow approval instances.
pub const WORKFLOW_INSTANCES_TABLE: &str = "workflow_instances";
/// Canonical table name for active per-round workflow approvers.
pub const WORKFLOW_ACTIVE_APPROVERS_TABLE: &str = "workflow_active_approvers";
/// Canonical table name for append-only workflow approval audit events.
pub const WORKFLOW_EVENTS_TABLE: &str = "workflow_events";
/// Maximum permitted UTF-8 byte length for approval comments and rejection/withdrawal reasons.
pub const MAX_APPROVAL_COMMENT_LEN: usize = 2048;

/// Immutable binding pinning an approval workflow to an exact `(subject_version, content_sha256)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectBinding {
    subject_version: u64,
    content_sha256: String,
}

impl SubjectBinding {
    /// Creates a validated [`SubjectBinding`] from `subject_version` and a 64-char lowercase hex
    /// SHA-256 digest.
    pub fn new(
        subject_version: u64,
        content_sha256: impl Into<String>,
    ) -> Result<Self, ApprovalError> {
        let digest = content_sha256.into();
        validate_sha256_hex(&digest)?;
        Ok(Self {
            subject_version,
            content_sha256: digest,
        })
    }

    /// Computes a deterministic [`SubjectBinding`] using RFC 8785 canonical JSON SHA-256 over
    /// `payload`.
    pub fn from_json<T: Serialize>(
        subject_version: u64,
        payload: &T,
    ) -> Result<Self, ApprovalError> {
        let value = serde_json::to_value(payload).map_err(|err| {
            ApprovalError::InvalidPolicy(format!("failed to serialize subject payload: {err}"))
        })?;
        let digest = canonical_json_sha256(&value).map_err(|err| {
            ApprovalError::InvalidPolicy(format!("failed to canonicalize subject payload: {err}"))
        })?;
        Ok(Self {
            subject_version,
            content_sha256: digest,
        })
    }

    #[must_use]
    pub const fn subject_version(&self) -> u64 {
        self.subject_version
    }

    #[must_use]
    pub fn content_sha256(&self) -> &str {
        &self.content_sha256
    }

    pub(crate) fn into_parts(self) -> (u64, String) {
        (self.subject_version, self.content_sha256)
    }
}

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
    /// Increment `step_round`, isolate previous-round votes, replace active approvers with
    /// `approvers`, and compute a fresh `step_deadline_at`.
    EscalateTo { approvers: Vec<String> },
}

/// Declarative definition of one step in an [`ApprovalPolicy`] (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalStepSpec {
    name: String,
    mode: ApprovalStepMode,
    approvers: Vec<String>,
    timeout_ms: Option<u64>,
    on_timeout: TimeoutAction,
}

impl ApprovalStepSpec {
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

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub const fn mode(&self) -> ApprovalStepMode {
        self.mode
    }

    #[must_use]
    pub fn approvers(&self) -> &[String] {
        &self.approvers
    }

    #[must_use]
    pub const fn timeout_ms(&self) -> Option<u64> {
        self.timeout_ms
    }

    #[must_use]
    pub const fn on_timeout(&self) -> &TimeoutAction {
        &self.on_timeout
    }

    /// Computes the required approval quorum for `active_count` approvers under this step's mode.
    #[must_use]
    pub fn required_quorum(&self, active_count: usize) -> u32 {
        match self.mode {
            ApprovalStepMode::AnyOf => 1,
            ApprovalStepMode::AllOf => u32::try_from(active_count).unwrap_or(u32::MAX).max(1),
            ApprovalStepMode::Quorum { required } => required,
        }
    }
}

/// Declarative multi-step approval policy (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalPolicy {
    steps: Vec<ApprovalStepSpec>,
    allow_self_approval: bool,
}

impl ApprovalPolicy {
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

    #[must_use]
    pub fn steps(&self) -> &[ApprovalStepSpec] {
        &self.steps
    }

    #[must_use]
    pub const fn allow_self_approval(&self) -> bool {
        self.allow_self_approval
    }

    /// Validates all steps, approver tokens, quorum bounds, and escalation definitions.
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
            validate_mode_bounds(idx, &step.name, step.mode, unique.len())?;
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
                validate_mode_bounds(idx, &step.name, step.mode, escalated.len())?;
            }
        }
        Ok(())
    }

    /// Validates that `initiator_id` cannot cause a separation-of-duties quorum deadlock on any
    /// step (or escalation target) when `allow_self_approval == false`.
    pub fn validate_for_initiator(&self, initiator_id: &str) -> Result<(), ApprovalError> {
        self.validate()?;
        if self.allow_self_approval {
            return Ok(());
        }
        for (idx, step) in self.steps.iter().enumerate() {
            let unique = collect_unique_actors(&step.approvers, "step.approvers")?;
            check_self_approval_deadlock(idx, &step.name, step.mode, &unique, initiator_id)?;
            if let TimeoutAction::EscalateTo { ref approvers } = step.on_timeout {
                let escalated = collect_unique_actors(approvers, "on_timeout.approvers")?;
                check_self_approval_deadlock(idx, &step.name, step.mode, &escalated, initiator_id)?;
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

/// Decision recorded by an approver on a step round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecisionKind {
    Approved,
    Rejected,
}

/// Persisted approver vote record bound to `(step_index, step_round)` (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedApproval {
    step_index: usize,
    step_round: u32,
    actor_id: String,
    decision: ApprovalDecisionKind,
    comment: Option<String>,
    decided_at: EpochMs,
}

impl RecordedApproval {
    pub(crate) fn new(
        step_index: usize,
        step_round: u32,
        actor_id: String,
        decision: ApprovalDecisionKind,
        comment: Option<String>,
        decided_at: EpochMs,
    ) -> Self {
        Self {
            step_index,
            step_round,
            actor_id,
            decision,
            comment,
            decided_at,
        }
    }

    #[must_use]
    pub const fn step_index(&self) -> usize {
        self.step_index
    }

    #[must_use]
    pub const fn step_round(&self) -> u32 {
        self.step_round
    }

    #[must_use]
    pub fn actor_id(&self) -> &str {
        &self.actor_id
    }

    #[must_use]
    pub const fn decision(&self) -> ApprovalDecisionKind {
        self.decision
    }

    #[must_use]
    pub fn comment(&self) -> Option<&str> {
        self.comment.as_deref()
    }

    #[must_use]
    pub const fn decided_at(&self) -> EpochMs {
        self.decided_at
    }
}

/// Summary row for pending-inbox listings (`list_pending_for_approver`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApprovalSummary {
    instance_id: Uuid,
    workflow_kind: String,
    subject_id: String,
    subject_version: u64,
    initiator_id: String,
    current_step: usize,
    step_round: u32,
    version: u64,
    step_deadline_at: Option<EpochMs>,
    created_at: EpochMs,
}

#[cfg(feature = "postgres")]
pub(crate) struct PendingApprovalRow {
    pub instance_id: Uuid,
    pub workflow_kind: String,
    pub subject_id: String,
    pub subject_version: u64,
    pub initiator_id: String,
    pub current_step: usize,
    pub step_round: u32,
    pub version: u64,
    pub step_deadline_at: Option<EpochMs>,
    pub created_at: EpochMs,
}

impl PendingApprovalSummary {
    #[cfg(feature = "postgres")]
    pub(crate) fn from_row(row: PendingApprovalRow) -> Self {
        Self {
            instance_id: row.instance_id,
            workflow_kind: row.workflow_kind,
            subject_id: row.subject_id,
            subject_version: row.subject_version,
            initiator_id: row.initiator_id,
            current_step: row.current_step,
            step_round: row.step_round,
            version: row.version,
            step_deadline_at: row.step_deadline_at,
            created_at: row.created_at,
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
    pub fn initiator_id(&self) -> &str {
        &self.initiator_id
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
    pub const fn step_deadline_at(&self) -> Option<EpochMs> {
        self.step_deadline_at
    }

    #[must_use]
    pub const fn created_at(&self) -> EpochMs {
        self.created_at
    }
}

/// Cursor payload for bounded keyset pagination of [`ApprovalEvent`] streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalEventCursor {
    after_version: u64,
}

impl ApprovalEventCursor {
    #[must_use]
    pub const fn new(after_version: u64) -> Self {
        Self { after_version }
    }

    #[must_use]
    pub const fn after_version(self) -> u64 {
        self.after_version
    }
}

/// Commands applied to an [`ApprovalInstance`] via [`ApprovalInstance::apply`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum ApprovalCommand {
    Approve {
        actor_id: String,
        expected_subject: SubjectBinding,
        comment: Option<String>,
        now: EpochMs,
    },
    Reject {
        actor_id: String,
        expected_subject: SubjectBinding,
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

/// Structured audit event emitted alongside each state transition (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalEvent {
    instance_id: Uuid,
    version: u64,
    kind: ApprovalEventKind,
    step_index: usize,
    step_round: u32,
    actor_id: Option<String>,
    detail: Option<String>,
    occurred_at: EpochMs,
}

#[cfg(feature = "postgres")]
pub(crate) struct PersistedApprovalEvent {
    pub instance_id: Uuid,
    pub version: u64,
    pub kind: ApprovalEventKind,
    pub step_index: usize,
    pub step_round: u32,
    pub actor_id: Option<String>,
    pub detail: Option<String>,
    pub occurred_at: EpochMs,
}

pub(crate) struct NewApprovalEvent {
    pub instance_id: Uuid,
    pub version: u64,
    pub kind: ApprovalEventKind,
    pub step_index: usize,
    pub step_round: u32,
    pub actor_id: Option<String>,
    pub detail: Option<String>,
    pub occurred_at: EpochMs,
}

impl ApprovalEvent {
    pub(crate) fn new(ev: NewApprovalEvent) -> Self {
        Self {
            instance_id: ev.instance_id,
            version: ev.version,
            kind: ev.kind,
            step_index: ev.step_index,
            step_round: ev.step_round,
            actor_id: ev.actor_id,
            detail: ev.detail,
            occurred_at: ev.occurred_at,
        }
    }

    #[cfg(feature = "postgres")]
    pub(crate) fn from_persisted(ev: PersistedApprovalEvent) -> Self {
        Self {
            instance_id: ev.instance_id,
            version: ev.version,
            kind: ev.kind,
            step_index: ev.step_index,
            step_round: ev.step_round,
            actor_id: ev.actor_id,
            detail: ev.detail,
            occurred_at: ev.occurred_at,
        }
    }

    #[must_use]
    pub const fn instance_id(&self) -> Uuid {
        self.instance_id
    }

    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    #[must_use]
    pub const fn kind(&self) -> ApprovalEventKind {
        self.kind
    }

    #[must_use]
    pub const fn step_index(&self) -> usize {
        self.step_index
    }

    #[must_use]
    pub const fn step_round(&self) -> u32 {
        self.step_round
    }

    #[must_use]
    pub fn actor_id(&self) -> Option<&str> {
        self.actor_id.as_deref()
    }

    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }

    #[must_use]
    pub const fn occurred_at(&self) -> EpochMs {
        self.occurred_at
    }
}

/// Pure transition output: updated [`ApprovalInstance`] snapshot + structured [`ApprovalEvent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalTransition {
    next: ApprovalInstance,
    event: ApprovalEvent,
}

impl ApprovalTransition {
    pub(crate) const fn new(next: ApprovalInstance, event: ApprovalEvent) -> Self {
        Self { next, event }
    }

    #[must_use]
    pub const fn next(&self) -> &ApprovalInstance {
        &self.next
    }

    #[must_use]
    pub const fn event(&self) -> &ApprovalEvent {
        &self.event
    }

    #[must_use]
    pub fn into_parts(self) -> (ApprovalInstance, ApprovalEvent) {
        (self.next, self.event)
    }
}

/// Errors returned by pure approval policy validation or state transitions.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalError {
    #[error("invalid approval policy or input: {0}")]
    InvalidPolicy(String),
    #[error(
        "self-approval deadlock on step {step_index} (`{step_name}`): quorum {required} exceeds eligible non-initiator approvers {eligible}"
    )]
    SelfApprovalDeadlock {
        step_index: usize,
        step_name: String,
        required: u32,
        eligible: usize,
    },
    #[error("approval instance is already terminal ({status})")]
    NotPending { status: ApprovalStatus },
    #[error("actor `{actor_id}` is not authorized for this approval action")]
    UnauthorizedActor { actor_id: String },
    #[error("initiator `{actor_id}` cannot approve their own request")]
    SelfApprovalForbidden { actor_id: String },
    #[error(
        "actor `{actor_id}` has already recorded a decision on step {step_index} round {step_round}"
    )]
    AlreadyVoted {
        actor_id: String,
        step_index: usize,
        step_round: u32,
    },
    #[error("stale subject version: expected {expected}, current {actual}")]
    StaleSubjectVersion { expected: u64, actual: u64 },
    #[error("subject content SHA-256 digest mismatch")]
    SubjectContentMismatch,
    #[error("comment or reason length {len} exceeds maximum {max} bytes")]
    CommentTooLong { len: usize, max: usize },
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
            ApprovalError::InvalidPolicy(_)
            | ApprovalError::SelfApprovalDeadlock { .. }
            | ApprovalError::CommentTooLong { .. }
            | ApprovalError::InvalidDelegation { .. } => {
                Self::bad_request("INVALID_APPROVAL_REQUEST", err.to_string())
            }
            ApprovalError::UnauthorizedActor { .. }
            | ApprovalError::SelfApprovalForbidden { .. } => {
                Self::forbidden("APPROVAL_FORBIDDEN", err.to_string())
            }
            ApprovalError::StaleSubjectVersion { .. } | ApprovalError::SubjectContentMismatch => {
                Self::precondition_failed("APPROVAL_SUBJECT_CHANGED", err.to_string())
            }
            ApprovalError::NotPending { .. }
            | ApprovalError::AlreadyVoted { .. }
            | ApprovalError::DeadlineNotReached => {
                Self::conflict("APPROVAL_CONFLICT", err.to_string())
            }
        }
    }
}

fn validate_mode_bounds(
    step_index: usize,
    step_name: &str,
    mode: ApprovalStepMode,
    approver_count: usize,
) -> Result<(), ApprovalError> {
    if let ApprovalStepMode::Quorum { required } = mode {
        let count = u32::try_from(approver_count).unwrap_or(u32::MAX);
        if required == 0 || required > count {
            return Err(ApprovalError::InvalidPolicy(format!(
                "step {step_index} (`{step_name}`) quorum {required} is outside 1..={count}"
            )));
        }
    }
    Ok(())
}

fn check_self_approval_deadlock(
    step_index: usize,
    step_name: &str,
    mode: ApprovalStepMode,
    unique_approvers: &[String],
    initiator_id: &str,
) -> Result<(), ApprovalError> {
    let eligible = unique_approvers
        .iter()
        .filter(|a| a.as_str() != initiator_id)
        .count();
    let required = match mode {
        ApprovalStepMode::AnyOf => 1_u32,
        ApprovalStepMode::AllOf => u32::try_from(unique_approvers.len()).unwrap_or(u32::MAX),
        ApprovalStepMode::Quorum { required } => required,
    };
    if (required as usize) > eligible {
        return Err(ApprovalError::SelfApprovalDeadlock {
            step_index,
            step_name: step_name.to_owned(),
            required,
            eligible,
        });
    }
    Ok(())
}

pub(crate) fn validate_actor_token(field: &'static str, value: &str) -> Result<(), ApprovalError> {
    if value.is_empty() || value.len() > MAX_ID_LEN || !is_valid_token(value) {
        return Err(ApprovalError::InvalidPolicy(format!(
            "{field} must be a non-empty token <= {MAX_ID_LEN} bytes without control characters"
        )));
    }
    Ok(())
}

fn validate_sha256_hex(digest: &str) -> Result<(), ApprovalError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ApprovalError::InvalidPolicy(
            "content_sha256 must be a 64-character lowercase hex SHA-256 digest".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_comment_len(text: &str) -> Result<(), ApprovalError> {
    if text.len() > MAX_APPROVAL_COMMENT_LEN {
        return Err(ApprovalError::CommentTooLong {
            len: text.len(),
            max: MAX_APPROVAL_COMMENT_LEN,
        });
    }
    Ok(())
}

pub(crate) fn validate_optional_comment(comment: Option<&str>) -> Result<(), ApprovalError> {
    if let Some(text) = comment {
        validate_comment_len(text)?;
    }
    Ok(())
}

pub(crate) fn collect_unique_actors(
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

pub(crate) fn compute_deadline(now: EpochMs, timeout_ms: Option<u64>) -> Option<EpochMs> {
    timeout_ms.map(|ms| now.saturating_add(i64::try_from(ms).unwrap_or(i64::MAX)))
}
