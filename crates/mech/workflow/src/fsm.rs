//! Declarative typed finite state machine backed by deterministic `BTreeMap`/`BTreeSet`
//! ordering (zero-Tokio, zero-I/O pure core).

use core::fmt::Debug;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use svrkit_core::EpochMs;

/// Errors produced when building or applying transitions in a [`StateMachine`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FsmError<S, A> {
    #[error("duplicate transition rule for ({from:?}, {action:?})")]
    DuplicateRule { from: S, action: A },
    #[error("state {state:?} is terminal and accepts no further transitions")]
    TerminalState { state: S },
    #[error("no transition defined from {from:?} on action {action:?}")]
    InvalidTransition { from: S, action: A },
    #[error("transition guard rejected action: {reason}")]
    GuardRejected { reason: String },
}

impl<S, A> From<FsmError<S, A>> for svrkit_core::ApplicationError
where
    S: core::fmt::Debug + Send + Sync + 'static,
    A: core::fmt::Debug + Send + Sync + 'static,
{
    fn from(err: FsmError<S, A>) -> Self {
        match &err {
            FsmError::DuplicateRule { .. } => Self::internal_with_source(err),
            FsmError::TerminalState { .. }
            | FsmError::InvalidTransition { .. }
            | FsmError::GuardRejected { .. } => {
                Self::conflict("WORKFLOW_INVALID_TRANSITION", err.to_string()).with_source(err)
            }
        }
    }
}

/// Deterministic audit record emitted when a [`StateMachine`] applies a valid transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsmTransition<S, A> {
    from: S,
    action: A,
    to: S,
    occurred_at: EpochMs,
}

impl<S, A> FsmTransition<S, A> {
    #[must_use]
    pub const fn from_state(&self) -> &S {
        &self.from
    }

    #[must_use]
    pub const fn action(&self) -> &A {
        &self.action
    }

    #[must_use]
    pub const fn to_state(&self) -> &S {
        &self.to
    }

    #[must_use]
    pub const fn occurred_at(&self) -> EpochMs {
        self.occurred_at
    }
}

/// Builder for a validated, deterministically ordered [`StateMachine`].
#[derive(Debug, Clone)]
pub struct StateMachineBuilder<S, A> {
    rules: BTreeMap<S, BTreeMap<A, S>>,
    terminals: BTreeSet<S>,
}

impl<S, A> Default for StateMachineBuilder<S, A>
where
    S: Ord,
    A: Ord,
{
    fn default() -> Self {
        Self {
            rules: BTreeMap::new(),
            terminals: BTreeSet::new(),
        }
    }
}

impl<S, A> StateMachineBuilder<S, A>
where
    S: Clone + Ord + Debug,
    A: Clone + Ord + Debug,
{
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Declares a transition `from --action--> to`, failing on duplicate `(from, action)` keys.
    pub fn transition(mut self, from: S, action: A, to: S) -> Result<Self, FsmError<S, A>> {
        let edges = self.rules.entry(from.clone()).or_default();
        if edges.contains_key(&action) {
            return Err(FsmError::DuplicateRule { from, action });
        }
        edges.insert(action, to);
        Ok(self)
    }

    /// Marks `state` as terminal (no outgoing transitions permitted).
    #[must_use]
    pub fn terminal(mut self, state: S) -> Self {
        self.terminals.insert(state);
        self
    }

    /// Finalizes the [`StateMachine`], verifying that no terminal state defines outgoing rules.
    pub fn build(self) -> Result<StateMachine<S, A>, FsmError<S, A>> {
        for from in self.rules.keys() {
            if self.terminals.contains(from) {
                return Err(FsmError::TerminalState {
                    state: from.clone(),
                });
            }
        }
        Ok(StateMachine {
            rules: self.rules,
            terminals: self.terminals,
        })
    }
}

/// Immutable, pure table-driven finite state machine with deterministic `Ord` traversal.
#[derive(Debug, Clone)]
pub struct StateMachine<S, A> {
    rules: BTreeMap<S, BTreeMap<A, S>>,
    terminals: BTreeSet<S>,
}

impl<S, A> StateMachine<S, A>
where
    S: Clone + Ord + Debug,
    A: Clone + Ord + Debug,
{
    #[must_use]
    pub fn builder() -> StateMachineBuilder<S, A> {
        StateMachineBuilder::new()
    }

    /// Returns `true` if `state` was marked terminal.
    #[must_use]
    pub fn is_terminal(&self, state: &S) -> bool {
        self.terminals.contains(state)
    }

    /// Returns all actions permitted from `current` in deterministic ascending `Ord` order.
    #[must_use]
    pub fn allowed_actions(&self, current: &S) -> Vec<A> {
        if self.terminals.contains(current) {
            return Vec::new();
        }
        self.rules
            .get(current)
            .map(|edges| edges.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Evaluates `current --action--> next` without an extra guard predicate.
    pub fn apply(
        &self,
        current: &S,
        action: A,
        occurred_at: EpochMs,
    ) -> Result<FsmTransition<S, A>, FsmError<S, A>> {
        self.apply_with_guard(current, action, occurred_at, |_, _| Ok(()))
    }

    /// Evaluates `current --action--> next`, invoking a pure `guard(&from, &to)` before committing.
    pub fn apply_with_guard<G>(
        &self,
        current: &S,
        action: A,
        occurred_at: EpochMs,
        guard: G,
    ) -> Result<FsmTransition<S, A>, FsmError<S, A>>
    where
        G: FnOnce(&S, &S) -> Result<(), String>,
    {
        if self.terminals.contains(current) {
            return Err(FsmError::TerminalState {
                state: current.clone(),
            });
        }
        let Some(to) = self.rules.get(current).and_then(|edges| edges.get(&action)) else {
            return Err(FsmError::InvalidTransition {
                from: current.clone(),
                action,
            });
        };
        if let Err(reason) = guard(current, to) {
            return Err(FsmError::GuardRejected { reason });
        }
        Ok(FsmTransition {
            from: current.clone(),
            action,
            to: to.clone(),
            occurred_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum OrderState {
        Draft,
        Submitted,
        Approved,
        Cancelled,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum OrderAction {
        Approve,
        Cancel,
        Submit,
    }

    #[test]
    fn enforces_valid_transitions_deterministic_ordering_guards_and_terminals()
    -> Result<(), Box<dyn std::error::Error>> {
        let fsm = StateMachine::builder().transition(
            OrderState::Draft,
            OrderAction::Submit,
            OrderAction::Cancel.into_dummy_state_override(),
        );
        let _ = fsm;

        let fsm = StateMachine::builder()
            .transition(
                OrderState::Draft,
                OrderAction::Submit,
                OrderState::Submitted,
            )?
            .transition(
                OrderState::Draft,
                OrderAction::Cancel,
                OrderState::Cancelled,
            )?
            .transition(
                OrderState::Submitted,
                OrderAction::Approve,
                OrderState::Approved,
            )?
            .terminal(OrderState::Approved)
            .terminal(OrderState::Cancelled)
            .build()?;

        // Deterministic Ord ordering: Cancel < Submit regardless of insertion order.
        assert_eq!(
            fsm.allowed_actions(&OrderState::Draft),
            vec![OrderAction::Cancel, OrderAction::Submit]
        );

        let now = EpochMs::from_millis(1_700_000_000_000);
        let t1 = fsm.apply(&OrderState::Draft, OrderAction::Submit, now)?;
        assert_eq!(t1.to_state(), &OrderState::Submitted);

        let rejected = fsm.apply_with_guard(t1.to_state(), OrderAction::Approve, now, |_, _| {
            Err("budget exceeded".to_owned())
        });
        assert_eq!(
            rejected,
            Err(FsmError::GuardRejected {
                reason: "budget exceeded".to_owned()
            })
        );

        let t2 = fsm.apply(t1.to_state(), OrderAction::Approve, now)?;
        assert_eq!(t2.to_state(), &OrderState::Approved);
        assert!(fsm.is_terminal(t2.to_state()));
        assert!(fsm.allowed_actions(t2.to_state()).is_empty());
        Ok(())
    }

    impl OrderAction {
        const fn into_dummy_state_override(self) -> OrderState {
            match self {
                Self::Approve => OrderState::Approved,
                Self::Cancel => OrderState::Cancelled,
                Self::Submit => OrderState::Submitted,
            }
        }
    }

    #[test]
    fn rejects_duplicate_rules_and_outgoing_from_terminal() -> Result<(), Box<dyn std::error::Error>>
    {
        let dup = StateMachine::builder()
            .transition(
                OrderState::Draft,
                OrderAction::Submit,
                OrderState::Submitted,
            )?
            .transition(OrderState::Draft, OrderAction::Submit, OrderState::Approved);
        assert!(matches!(dup, Err(FsmError::DuplicateRule { .. })));

        let bad_terminal = StateMachine::builder()
            .transition(
                OrderState::Draft,
                OrderAction::Submit,
                OrderState::Submitted,
            )?
            .terminal(OrderState::Draft)
            .build();
        assert!(matches!(bad_terminal, Err(FsmError::TerminalState { .. })));
        Ok(())
    }
}
