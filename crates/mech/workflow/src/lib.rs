#![forbid(unsafe_code)]
//! Zero-Tokio, zero-I/O workflow primitives for `svrkit` with optional SQLite/PostgreSQL
//! persistence adapters:
//! - [`fsm`]: declarative typed finite state machine with guard predicates and terminal checks.
//! - [`approval`]: multi-step, multi-mode (`AnyOf` / `AllOf` / `Quorum`) approval engine with
//!   separation-of-duties defaults, delegation, withdrawal, rejection, pure deadline evaluation,
//!   optimistic `version`, and structured [`ApprovalEvent`] audit trail.
//! - [`sql`] (`sqlite` or `postgres` feature): unified SQLite/PostgreSQL persistence adapter.

pub mod approval;
pub mod fsm;
pub mod port;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub mod sql;
#[cfg(feature = "testing")]
pub mod testing;

pub use approval::{
    ApprovalCommand, ApprovalDecisionKind, ApprovalError, ApprovalEvent, ApprovalEventKind,
    ApprovalInstance, ApprovalPolicy, ApprovalStatus, ApprovalStepMode, ApprovalStepSpec,
    ApprovalTransition, RecordedApproval, TimeoutAction, WORKFLOW_EVENTS_TABLE,
    WORKFLOW_INSTANCES_TABLE,
};
pub use fsm::{FsmError, FsmTransition, StateMachine, StateMachineBuilder};
pub use port::{WorkflowStore, WorkflowStoreError};

#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub use sql::{SqlWorkflowError, SqlWorkflowPoolStore, SqlWorkflowStore, WORKFLOW_SCHEMA_DDL};
