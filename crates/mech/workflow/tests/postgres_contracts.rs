//! Real-PostgreSQL `CatalogOnly` (`SET search_path = pg_catalog`) contract tests for
//! `svrkit-workflow`'s `PgWorkflowTxExt` blanket extension.

#![cfg(feature = "postgres")]

use serde_json::json;
use sqlx::Executor as _;
use svrkit_core::{Clock as _, EpochMs, PageLimit};
use svrkit_pg::{PgPoolConfig, PgPoolHandle, PgSchema, apply_migrations};
use svrkit_runtime::EpochClock;
use svrkit_workflow::{
    ApprovalCommand, ApprovalPolicy, ApprovalStatus, ApprovalStepMode, ApprovalStepSpec,
    PgWorkflowTxExt as _, SubjectBinding, TimeoutAction, workflow_migration,
};

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn workflow_pg_tx_ext_runs_normalized_schema_under_catalog_only()
-> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("SVRKIT_TEST_PG_URL")?;
    let suffix = uuid::Uuid::now_v7().simple().to_string();
    let schema_name = format!("svrkit_wf_t_{}", suffix.get(..12).unwrap_or("test"));
    let schema = PgSchema::parse(&schema_name)?;
    let clock = EpochClock::fixed(EpochMs::from_millis(1_760_000_000_000));

    let pool = PgPoolHandle::connect(
        &url,
        PgPoolConfig::hardened(4, schema.clone()).with_clock(clock.clone()),
    )
    .await?;

    let create_schema = format!("CREATE SCHEMA {}", schema.quoted());
    pool.pool().execute(create_schema.as_str()).await?;

    let test_result: Result<(), Box<dyn std::error::Error>> = async {
        let migs = vec![workflow_migration(&schema, 1)?];
        let report = apply_migrations(&pool, &schema, &migs).await?;
        assert_eq!(report.newly_applied, vec![1]);

        let subject = SubjectBinding::from_json(1, &json!({"po": "PO-100", "total": 2500}))?;
        let policy = ApprovalPolicy::new(vec![
            ApprovalStepSpec::new(
                "finance",
                ApprovalStepMode::Quorum { required: 2 },
                vec!["bob".into(), "carol".into()],
            )
            .with_timeout(
                30_000,
                TimeoutAction::EscalateTo {
                    approvers: vec!["dave".into(), "erin".into()],
                },
            ),
        ]);

        let mut tx = pool.begin().await?;
        let created = tx
            .workflow()
            .create_instance("purchase_order", "po-100", subject.clone(), "alice", policy)
            .await?;
        let id = created.next().instance_id();

        let inbox = tx
            .workflow()
            .list_pending_for_approver("bob", PageLimit::new(10)?)
            .await?;
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox.first().map(|s| s.instance_id()), Some(id));

        let t1 = tx
            .workflow()
            .submit_decision(
                id,
                1,
                ApprovalCommand::Approve {
                    actor_id: "bob".into(),
                    expected_subject: subject.clone(),
                    comment: Some("looks good".into()),
                    now: clock.now_ms(),
                },
            )
            .await?;
        assert_eq!(t1.next().status(), ApprovalStatus::Pending);

        let t2 = tx
            .workflow()
            .submit_decision(
                id,
                2,
                ApprovalCommand::Approve {
                    actor_id: "carol".into(),
                    expected_subject: subject,
                    comment: None,
                    now: clock.now_ms(),
                },
            )
            .await?;
        assert_eq!(t2.next().status(), ApprovalStatus::Approved);

        let loaded = tx
            .workflow()
            .load_instance(id)
            .await?
            .ok_or("missing persisted instance")?;
        assert_eq!(loaded.status(), ApprovalStatus::Approved);
        assert_eq!(loaded.records().len(), 2);

        let page1 = tx
            .workflow()
            .list_events_page(id, None, PageLimit::new(2)?)
            .await?;
        assert_eq!(page1.items.len(), 2);
        assert!(page1.next_cursor.is_some());

        let page2 = tx
            .workflow()
            .list_events_page(id, page1.next_cursor.as_deref(), PageLimit::new(2)?)
            .await?;
        assert_eq!(page2.items.len(), 1);
        assert!(page2.next_cursor.is_none());

        tx.commit().await?;
        Ok(())
    }
    .await;

    let drop_schema = format!("DROP SCHEMA IF EXISTS {} CASCADE", schema.quoted());
    let _ = pool.pool().execute(drop_schema.as_str()).await;
    pool.close().await;
    test_result
}
