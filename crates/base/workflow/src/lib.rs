#![forbid(unsafe_code)]
//! Zero-Tokio, zero-I/O workflow primitives for `svrkit`:
//! - [`fsm`]: declarative typed finite state machine with guard predicates and terminal checks.
//! - [`approval`]: multi-step, multi-mode (`AnyOf` / `AllOf` / `Quorum`) approval engine with
//!   separation-of-duties defaults, delegation, withdrawal, rejection, pure deadline evaluation,
//!   optimistic `version`, and structured [`ApprovalEvent`] audit trail.

pub mod approval;
pub mod fsm;

pub use approval::{
    ApprovalCommand, ApprovalDecisionKind, ApprovalError, ApprovalEvent, ApprovalEventKind,
    ApprovalInstance, ApprovalPolicy, ApprovalStatus, ApprovalStepMode, ApprovalStepSpec,
    ApprovalTransition, RecordedApproval, TimeoutAction,
};
pub use fsm::{FsmError, FsmTransition, StateMachine, StateMachineBuilder};
