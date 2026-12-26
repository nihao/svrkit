//! In-memory reference [`WorkflowStore`] and shared backend-agnostic contract suite.

use std::collections::BTreeMap;
use std::sync::Mutex;

use svrkit_core::EpochMs;

use crate::approval::{ApprovalEvent, ApprovalInstance, ApprovalStatus, ApprovalTransition};
use crate::port::{WorkflowStore, WorkflowStoreError};

#[derive(Debug, Default)]
struct MemoryWorkflowState {
    instances: BTreeMap<String, ApprovalInstance>,
    events: BTreeMap<String, Vec<ApprovalEvent>>,
}

/// Thread-safe in-memory reference implementation of [`WorkflowStore`].
#[derive(Debug, Default)]
pub struct MemoryWorkflowStore {
    state: Mutex<MemoryWorkflowState>,
}

impl MemoryWorkflowStore {
    /// Creates an empty [`MemoryWorkflowStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, MemoryWorkflowState>, WorkflowStoreError> {
        self.state
            .lock()
            .map_err(|_| WorkflowStoreError::internal("in-memory workflow store mutex poisoned"))
    }
}

impl WorkflowStore for MemoryWorkflowStore {
    async fn create_instance(
        &self,
        created: &ApprovalTransition,
    ) -> Result<(), WorkflowStoreError> {
        let mut guard = self.lock()?;
        let id = created.next.instance_id.clone();
        if guard.instances.contains_key(&id) {
            return Err(WorkflowStoreError::AlreadyExists { instance_id: id });
        }
        guard.instances.insert(id.clone(), created.next.clone());
        guard.events.insert(id, vec![created.event.clone()]);
        Ok(())
    }

    async fn commit_transition(
        &self,
        expected_version: u64,
        transition: &ApprovalTransition,
    ) -> Result<(), WorkflowStoreError> {
        let mut guard = self.lock()?;
        let id = &transition.next.instance_id;
        let Some(current) = guard.instances.get(id) else {
            return Err(WorkflowStoreError::VersionConflict {
                instance_id: id.clone(),
                expected_version,
            });
        };
        if current.version != expected_version {
            return Err(WorkflowStoreError::VersionConflict {
                instance_id: id.clone(),
                expected_version,
            });
        }
        guard.instances.insert(id.clone(), transition.next.clone());
        guard
            .events
            .entry(id.clone())
            .or_default()
            .push(transition.event.clone());
        Ok(())
    }

    async fn load_instance(
        &self,
        instance_id: &str,
    ) -> Result<Option<ApprovalInstance>, WorkflowStoreError> {
        let guard = self.lock()?;
        Ok(guard.instances.get(instance_id).cloned())
    }

    async fn list_events(
        &self,
        instance_id: &str,
    ) -> Result<Vec<ApprovalEvent>, WorkflowStoreError> {
        let guard = self.lock()?;
        Ok(guard.events.get(instance_id).cloned().unwrap_or_default())
    }

    async fn list_overdue_instance_ids(
        &self,
        now: EpochMs,
        limit: usize,
    ) -> Result<Vec<String>, WorkflowStoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let guard = self.lock()?;
        let mut overdue: Vec<(EpochMs, String)> = guard
            .instances
            .values()
            .filter_map(|inst| {
                let deadline = inst.step_deadline_at?;
                if inst.status == ApprovalStatus::Pending && deadline <= now {
                    Some((deadline, inst.instance_id.clone()))
                } else {
                    None
                }
            })
            .collect();
        overdue.sort();
        Ok(overdue.into_iter().take(limit).map(|(_, id)| id).collect())
    }
}

/// Shared contract suite executed against memory, SQLite, and PostgreSQL [`WorkflowStore`]
/// implementations.
pub mod contract {
    use core::fmt;

    use svrkit_core::EpochMs;

    use crate::approval::{
        ApprovalCommand, ApprovalEventKind, ApprovalInstance, ApprovalPolicy, ApprovalStatus,
        ApprovalStepMode, ApprovalStepSpec, TimeoutAction,
    };
    use crate::port::{WorkflowStore, WorkflowStoreError};

    fn check(cond: bool, msg: impl Into<String>) -> Result<(), String> {
        if cond { Ok(()) } else { Err(msg.into()) }
    }

    fn check_eq<T: PartialEq + fmt::Debug>(a: &T, b: &T, ctx: &str) -> Result<(), String> {
        if a == b {
            Ok(())
        } else {
            Err(format!("{ctx}: expected {b:?}, got {a:?}"))
        }
    }

    /// Runs the shared workflow persistence contract (create, load, overdue query, CAS conflict,
    /// transition commit, and ordered event audit trail).
    pub async fn run_workflow_contract<S: WorkflowStore>(store: &S) -> Result<(), String> {
        let t0 = EpochMs::from_millis(1_700_000_000_000);
        let policy = ApprovalPolicy::new(vec![ApprovalStepSpec {
            name: "review".to_owned(),
            approvers: vec!["bob".to_owned()],
            mode: ApprovalStepMode::AnyOf,
            timeout_ms: Some(30_000),
            on_timeout: TimeoutAction::Expire,
        }]);

        let started =
            ApprovalInstance::start("wf-contract-1", "expense", "exp-1", "alice", policy, t0)
                .map_err(|e| e.to_string())?;
        store
            .create_instance(&started)
            .await
            .map_err(|e| format!("create_instance failed: {e}"))?;

        let overdue_before = store
            .list_overdue_instance_ids(t0.saturating_add(10_000), 10)
            .await
            .map_err(|e| format!("list_overdue before failed: {e}"))?;
        check(
            overdue_before.is_empty(),
            "must not be overdue before deadline",
        )?;

        let overdue_due = store
            .list_overdue_instance_ids(t0.saturating_add(30_000), 10)
            .await
            .map_err(|e| format!("list_overdue due failed: {e}"))?;
        check_eq(
            &overdue_due,
            &vec!["wf-contract-1".to_owned()],
            "overdue at deadline",
        )?;

        let loaded = store
            .load_instance("wf-contract-1")
            .await
            .map_err(|e| format!("load_instance failed: {e}"))?
            .ok_or_else(|| "instance missing after create".to_owned())?;
        check_eq(
            &loaded.status,
            &ApprovalStatus::Pending,
            "loaded pending status",
        )?;

        let approved = loaded
            .apply(ApprovalCommand::Approve {
                actor_id: "bob".to_owned(),
                comment: Some("lgtm".to_owned()),
                now: t0.saturating_add(5_000),
            })
            .map_err(|e| e.to_string())?;

        let conflict = store.commit_transition(99, &approved).await;
        check(
            matches!(
                conflict,
                Err(WorkflowStoreError::VersionConflict {
                    expected_version: 99,
                    ..
                })
            ),
            format!("stale expected_version must fail with VersionConflict, got {conflict:?}"),
        )?;

        store
            .commit_transition(loaded.version, &approved)
            .await
            .map_err(|e| format!("commit_transition failed: {e}"))?;

        let final_inst = store
            .load_instance("wf-contract-1")
            .await
            .map_err(|e| format!("reload failed: {e}"))?
            .ok_or_else(|| "instance missing after approve".to_owned())?;
        check_eq(
            &final_inst.status,
            &ApprovalStatus::Approved,
            "final approved status",
        )?;

        let events = store
            .list_events("wf-contract-1")
            .await
            .map_err(|e| format!("list_events failed: {e}"))?;
        check_eq(&events.len(), &2, "event trail len")?;
        let e0 = events.first().ok_or_else(|| "missing event 0".to_owned())?;
        let e1 = events.get(1).ok_or_else(|| "missing event 1".to_owned())?;
        check_eq(&e0.kind, &ApprovalEventKind::Created, "event 0 kind")?;
        check_eq(&e1.kind, &ApprovalEventKind::Approved, "event 1 kind")?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    use super::{MemoryWorkflowStore, contract};

    fn block_on_ready<F: Future>(future: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut future = pin!(future);
        loop {
            if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
                return out;
            }
        }
    }

    #[test]
    fn memory_workflow_store_passes_shared_contract() {
        let store = MemoryWorkflowStore::new();
        block_on_ready(contract::run_workflow_contract(&store))
            .expect("memory workflow store must pass shared contract");
    }
}
