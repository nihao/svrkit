//! Atomic storage port for `svrkit-workflow` approval instances and event trails.
//!
//! All trait methods represent atomic domain operations; implementations manage transaction
//! boundaries and optimistic concurrency (`expected_version`) internally without leaking open
//! transactions across `.await` points.

use core::future::Future;

use svrkit_core::{
    ApplicationError, ClassifyRetry, DataIntegrityError, EpochMs, ErrorKind, RetryClass,
    contains_corrupt_fact,
};

use crate::approval::{ApprovalEvent, ApprovalInstance, ApprovalTransition};

/// Protocol-agnostic error returned by [`WorkflowStore`] implementations.
#[derive(Debug, thiserror::Error)]
pub enum WorkflowStoreError {
    #[error(
        "workflow instance `{instance_id}` version conflict (expected version {expected_version})"
    )]
    VersionConflict {
        instance_id: String,
        expected_version: u64,
    },
    #[error("workflow instance `{instance_id}` already exists")]
    AlreadyExists { instance_id: String },
    #[error("corrupt workflow persistence row: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("workflow store temporarily unavailable: {message}")]
    Unavailable { message: String },
    #[error("workflow store internal error: {message}")]
    Internal { message: String },
}

impl WorkflowStoreError {
    /// Constructs a transient storage unavailability error.
    #[must_use]
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::Unavailable {
            message: message.into(),
        }
    }

    /// Constructs a permanent internal storage error.
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal {
            message: message.into(),
        }
    }
}

impl From<WorkflowStoreError> for ApplicationError {
    fn from(err: WorkflowStoreError) -> Self {
        match err {
            WorkflowStoreError::VersionConflict { .. } => {
                Self::conflict("WORKFLOW_VERSION_CONFLICT", err.to_string())
            }
            WorkflowStoreError::AlreadyExists { .. } => {
                Self::conflict("WORKFLOW_ALREADY_EXISTS", err.to_string())
            }
            WorkflowStoreError::Corrupt(fact) => Self::corrupt_fact(fact),
            WorkflowStoreError::Unavailable { .. } => Self::unavailable(
                "WORKFLOW_STORE_UNAVAILABLE",
                "Workflow store temporarily unavailable",
            )
            .with_source(err),
            WorkflowStoreError::Internal { .. } => Self::new(
                ErrorKind::Internal,
                "WORKFLOW_STORE_ERROR",
                "Workflow store error",
            )
            .with_source(err),
        }
    }
}

impl ClassifyRetry for WorkflowStoreError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::VersionConflict { .. } | Self::Unavailable { .. } => RetryClass::Transient,
            Self::AlreadyExists { .. } | Self::Corrupt(_) | Self::Internal { .. } => {
                RetryClass::Permanent
            }
        }
    }
}

/// Atomic persistence port for workflow approval instances and structured audit trails.
pub trait WorkflowStore: Send + Sync {
    /// Atomically persists a newly created workflow instance and its initial event.
    fn create_instance(
        &self,
        created: &ApprovalTransition,
    ) -> impl Future<Output = Result<(), WorkflowStoreError>> + Send;

    /// Atomically persists an [`ApprovalTransition`] guarded by optimistic concurrency on
    /// `expected_version`.
    fn commit_transition(
        &self,
        expected_version: u64,
        transition: &ApprovalTransition,
    ) -> impl Future<Output = Result<(), WorkflowStoreError>> + Send;

    /// Loads an [`ApprovalInstance`] snapshot by `instance_id`.
    fn load_instance(
        &self,
        instance_id: &str,
    ) -> impl Future<Output = Result<Option<ApprovalInstance>, WorkflowStoreError>> + Send;

    /// Lists all [`ApprovalEvent`] audit records for `instance_id` in ascending version order.
    fn list_events(
        &self,
        instance_id: &str,
    ) -> impl Future<Output = Result<Vec<ApprovalEvent>, WorkflowStoreError>> + Send;

    /// Lists up to `limit` pending workflow instance IDs whose step deadline is `<= now`.
    fn list_overdue_instance_ids(
        &self,
        now: EpochMs,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<String>, WorkflowStoreError>> + Send;
}
