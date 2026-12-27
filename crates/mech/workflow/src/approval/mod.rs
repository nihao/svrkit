//! Pure multi-mode sequential approval engine (zero-Tokio, zero-I/O DOP + FCIS core).
//!
//! Invariants enforced at construction and transition boundaries:
//! - 100% private state/policy/config fields with SemVer-safe accessors
//! - Fail-closed separation of duties (`allow_self_approval = false` by default) with upfront
//!   deadlock rejection whenever the initiator would be required to meet quorum
//! - `(subject_version, content_sha256)` binding via RFC 8785 canonical JSON SHA-256 preventing
//!   stale or mutated-content approvals
//! - Per-escalation `step_round` vote isolation and renewed `step_deadline_at`
//! - Bounded comment/reason lengths ([`MAX_APPROVAL_COMMENT_LEN`]) and bounded JSON cursor paging

mod engine;
mod types;

pub use engine::ApprovalInstance;
#[cfg(feature = "postgres")]
pub(crate) use engine::ReconstructedInstanceFields;
pub use types::{
    ApprovalCommand, ApprovalDecisionKind, ApprovalError, ApprovalEvent, ApprovalEventCursor,
    ApprovalEventKind, ApprovalPolicy, ApprovalStatus, ApprovalStepMode, ApprovalStepSpec,
    ApprovalTransition, MAX_APPROVAL_COMMENT_LEN, PendingApprovalSummary, RecordedApproval,
    SubjectBinding, TimeoutAction, WORKFLOW_ACTIVE_APPROVERS_TABLE, WORKFLOW_EVENTS_TABLE,
    WORKFLOW_INSTANCES_TABLE,
};
#[cfg(feature = "postgres")]
pub(crate) use types::{PendingApprovalRow, PersistedApprovalEvent};

#[cfg(test)]
mod tests {
    use serde_json::json;
    use svrkit_core::EpochMs;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn rejects_self_approval_deadlock_and_enforces_subject_binding()
    -> Result<(), Box<dyn std::error::Error>> {
        let t0 = EpochMs::from_millis(1_760_000_000_000);
        let subject = SubjectBinding::from_json(1, &json!({"amount": 500, "currency": "USD"}))?;
        let id = Uuid::from_u128(1);

        let deadlock_all_of = ApprovalPolicy::new(vec![ApprovalStepSpec::new(
            "review",
            ApprovalStepMode::AllOf,
            vec!["alice".into(), "bob".into()],
        )]);
        assert!(matches!(
            ApprovalInstance::start(
                id,
                "po",
                "po-1",
                subject.clone(),
                "alice",
                deadlock_all_of,
                t0
            ),
            Err(ApprovalError::SelfApprovalDeadlock { .. })
        ));

        let deadlock_quorum = ApprovalPolicy::new(vec![ApprovalStepSpec::new(
            "review",
            ApprovalStepMode::Quorum { required: 2 },
            vec!["alice".into(), "bob".into()],
        )]);
        assert!(matches!(
            ApprovalInstance::start(
                id,
                "po",
                "po-1",
                subject.clone(),
                "alice",
                deadlock_quorum,
                t0
            ),
            Err(ApprovalError::SelfApprovalDeadlock { .. })
        ));

        let policy = ApprovalPolicy::new(vec![ApprovalStepSpec::new(
            "review",
            ApprovalStepMode::Quorum { required: 2 },
            vec!["alice".into(), "bob".into(), "carol".into()],
        )]);
        let created =
            ApprovalInstance::start(id, "po", "po-1", subject.clone(), "alice", policy, t0)?;

        let stale = SubjectBinding::new(2, subject.content_sha256())?;
        assert!(matches!(
            created.next().apply(ApprovalCommand::Approve {
                actor_id: "bob".into(),
                expected_subject: stale,
                comment: None,
                now: t0,
            }),
            Err(ApprovalError::StaleSubjectVersion {
                expected: 2,
                actual: 1
            })
        ));

        let mutated = SubjectBinding::from_json(1, &json!({"amount": 999, "currency": "USD"}))?;
        assert!(matches!(
            created.next().apply(ApprovalCommand::Approve {
                actor_id: "bob".into(),
                expected_subject: mutated,
                comment: None,
                now: t0,
            }),
            Err(ApprovalError::SubjectContentMismatch)
        ));

        assert!(matches!(
            created.next().apply(ApprovalCommand::Approve {
                actor_id: "bob".into(),
                expected_subject: subject,
                comment: Some("x".repeat(MAX_APPROVAL_COMMENT_LEN + 1)),
                now: t0,
            }),
            Err(ApprovalError::CommentTooLong { .. })
        ));
        Ok(())
    }

    #[test]
    fn escalation_increments_step_round_isolates_prior_votes_and_sets_new_deadline()
    -> Result<(), Box<dyn std::error::Error>> {
        let t0 = EpochMs::from_millis(1_760_000_000_000);
        let subject = SubjectBinding::from_json(1, &json!({"po": 42}))?;
        let id = Uuid::from_u128(2);

        let policy = ApprovalPolicy::new(vec![
            ApprovalStepSpec::new(
                "board",
                ApprovalStepMode::Quorum { required: 2 },
                vec!["bob".into(), "carol".into()],
            )
            .with_timeout(
                10_000,
                TimeoutAction::EscalateTo {
                    approvers: vec!["dave".into(), "erin".into()],
                },
            ),
        ]);

        let t_start =
            ApprovalInstance::start(id, "po", "po-42", subject.clone(), "alice", policy, t0)?;
        assert_eq!(t_start.next().step_round(), 0);
        assert_eq!(
            t_start.next().step_deadline_at(),
            Some(EpochMs::from_millis(1_760_000_010_000))
        );

        let t_bob = t_start.next().apply(ApprovalCommand::Approve {
            actor_id: "bob".into(),
            expected_subject: subject.clone(),
            comment: Some("ok".into()),
            now: EpochMs::from_millis(1_760_000_002_000),
        })?;
        assert_eq!(t_bob.next().status(), ApprovalStatus::Pending);

        let t_esc_time = EpochMs::from_millis(1_760_000_010_000);
        let t_esc = t_bob
            .next()
            .apply(ApprovalCommand::EvaluateTimeout { now: t_esc_time })?;
        assert_eq!(t_esc.next().step_round(), 1);
        assert_eq!(t_esc.event().step_round(), 1);
        assert_eq!(t_esc.event().kind(), ApprovalEventKind::Escalated);
        assert_eq!(
            t_esc.next().step_deadline_at(),
            Some(EpochMs::from_millis(1_760_000_020_000))
        );

        let t_dave = t_esc.next().apply(ApprovalCommand::Approve {
            actor_id: "dave".into(),
            expected_subject: subject.clone(),
            comment: None,
            now: EpochMs::from_millis(1_760_000_011_000),
        })?;
        assert_eq!(t_dave.next().status(), ApprovalStatus::Pending);
        assert_eq!(t_dave.event().kind(), ApprovalEventKind::StepApproved);

        let t_erin = t_dave.next().apply(ApprovalCommand::Approve {
            actor_id: "erin".into(),
            expected_subject: subject,
            comment: None,
            now: EpochMs::from_millis(1_760_000_012_000),
        })?;
        assert_eq!(t_erin.next().status(), ApprovalStatus::Approved);
        assert_eq!(t_erin.event().kind(), ApprovalEventKind::Approved);
        Ok(())
    }
}
