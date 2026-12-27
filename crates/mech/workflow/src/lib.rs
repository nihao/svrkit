#![forbid(unsafe_code)]
//! Zero-Tokio, zero-I/O workflow primitives for `svrkit` with a blanket [`svrkit_pg::PgTxEnv`]
//! PostgreSQL extension:
//! - [`fsm`]: declarative typed finite state machine backed by deterministic `BTreeMap`/`BTreeSet`.
//! - [`approval`]: multi-step, multi-mode (`AnyOf` / `AllOf` / `Quorum`) approval engine with
//!   upfront separation-of-duties deadlock detection, `(subject_version, content_sha256)` binding,
//!   per-escalation `step_round` vote isolation, bounded comments, and cursor pagination.
//! - [`pg`] (`postgres` feature): normalized schema-qualified PostgreSQL persistence via
//!   [`PgWorkflowTxExt`] (`tx.workflow()`).
//!
//! # Non-Goals
//! - Zero local `*Store` trait or `*PoolStore` / `MemoryWorkflowStore` boilerplate (`R3/R4`).
//! - Zero dependency on `svrkit-sqlite`, HTTP/Axum crates, or any other mechanism/provider crate.

pub mod approval;
pub mod fsm;
#[cfg(feature = "postgres")]
pub mod pg;

pub use approval::{
    ApprovalCommand, ApprovalDecisionKind, ApprovalError, ApprovalEvent, ApprovalEventCursor,
    ApprovalEventKind, ApprovalInstance, ApprovalPolicy, ApprovalStatus, ApprovalStepMode,
    ApprovalStepSpec, ApprovalTransition, MAX_APPROVAL_COMMENT_LEN, PendingApprovalSummary,
    RecordedApproval, SubjectBinding, TimeoutAction, WORKFLOW_ACTIVE_APPROVERS_TABLE,
    WORKFLOW_EVENTS_TABLE, WORKFLOW_INSTANCES_TABLE,
};
pub use fsm::{FsmError, FsmTransition, StateMachine, StateMachineBuilder};

#[cfg(feature = "postgres")]
pub use pg::{
    PgWorkflowRepo, PgWorkflowTxExt, WorkflowPgError, workflow_migration, workflow_schema_ddl,
};
