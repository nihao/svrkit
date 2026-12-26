#![forbid(unsafe_code)]
//! Zero-Tokio, zero-I/O workflow primitives for `svrkit` with optional SQLite/PostgreSQL
//! persistence adapters:
//! - [`fsm`]: declarative typed finite state machine with guard predicates and terminal checks.
//! - [`approval`]: multi-step, multi-mode (`AnyOf` / `AllOf` / `Quorum`) approval engine with
//!   separation-of-duties defaults, delegation, withdrawal, rejection, pure deadline evaluation,
//!   optimistic `version`, and structured [`ApprovalEvent`] audit trail.
//! - [`sqlite`] (`sqlite` feature): in-transaction SQLite persistence adapter.
//! - [`postgres`] (`postgres` feature): schema-qualified PostgreSQL persistence adapter.

pub mod port;
#[cfg(feature = "postgres")]
pub mod postgres;
mod pure;
#[cfg(feature = "sqlite")]
pub mod sqlite;
#[cfg(feature = "testing")]
pub mod testing;

pub use port::{WorkflowStore, WorkflowStoreError};
pub use pure::approval;
pub use pure::fsm;
pub use pure::{
    ApprovalCommand, ApprovalDecisionKind, ApprovalError, ApprovalEvent, ApprovalEventKind,
    ApprovalInstance, ApprovalPolicy, ApprovalStatus, ApprovalStepMode, ApprovalStepSpec,
    ApprovalTransition, FsmError, FsmTransition, RecordedApproval, StateMachine,
    StateMachineBuilder, TimeoutAction, WORKFLOW_EVENTS_TABLE, WORKFLOW_INSTANCES_TABLE,
};

#[cfg(feature = "sqlite")]
pub use sqlite::{
    SqliteWorkflowError, SqliteWorkflowPoolStore, SqliteWorkflowStore, workflow_schema_migration,
};

#[cfg(feature = "postgres")]
pub use postgres::{PgWorkflowError, PgWorkflowPoolStore, PgWorkflowStore};
