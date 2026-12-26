#![forbid(unsafe_code)]
//! Zero-Tokio, zero-I/O workflow primitives for `svrkit` with optional SQLite/PostgreSQL
//! persistence adapters:
//! - [`fsm`]: declarative typed finite state machine with guard predicates and terminal checks.
//! - [`approval`]: multi-step, multi-mode (`AnyOf` / `AllOf` / `Quorum`) approval engine with
//!   separation-of-duties defaults, delegation, withdrawal, rejection, pure deadline evaluation,
//!   optimistic `version`, and structured [`ApprovalEvent`] audit trail.
//! - [`sqlite`] (`sqlite` feature): in-transaction SQLite persistence adapter.
//! - [`postgres`] (`postgres` feature): schema-qualified PostgreSQL persistence adapter.

#[cfg(feature = "postgres")]
pub mod postgres;
mod pure;
#[cfg(feature = "sqlite")]
pub mod sqlite;

pub use pure::approval;
pub use pure::fsm;
pub use pure::{
    ApprovalCommand, ApprovalDecisionKind, ApprovalError, ApprovalEvent, ApprovalEventKind,
    ApprovalInstance, ApprovalPolicy, ApprovalStatus, ApprovalStepMode, ApprovalStepSpec,
    ApprovalTransition, FsmError, FsmTransition, RecordedApproval, StateMachine,
    StateMachineBuilder, TimeoutAction, WORKFLOW_EVENTS_TABLE, WORKFLOW_INSTANCES_TABLE,
};

#[cfg(feature = "sqlite")]
#[expect(
    deprecated,
    reason = "re-export deprecated DDL/ensure helpers until 0.5"
)]
pub use sqlite::{
    SqliteWorkflowError, SqliteWorkflowStore, WORKFLOW_SCHEMA_DDL, ensure_workflow_tables,
    workflow_schema_migration,
};

#[cfg(feature = "postgres")]
pub use postgres::{PgWorkflowError, PgWorkflowStore};
