//! Zero-Tokio, zero-I/O pure workflow core: finite state machine and multi-mode approval engine.

pub mod approval;
pub mod fsm;

/// Canonical SQL table name for persisted approval workflow instances.
pub const WORKFLOW_INSTANCES_TABLE: &str = "workflow_instances";

/// Canonical SQL table name for persisted workflow audit events.
pub const WORKFLOW_EVENTS_TABLE: &str = "workflow_events";

pub use approval::{
    ApprovalCommand, ApprovalDecisionKind, ApprovalError, ApprovalEvent, ApprovalEventKind,
    ApprovalInstance, ApprovalPolicy, ApprovalStatus, ApprovalStepMode, ApprovalStepSpec,
    ApprovalTransition, RecordedApproval, TimeoutAction,
};
pub use fsm::{FsmError, FsmTransition, StateMachine, StateMachineBuilder};
