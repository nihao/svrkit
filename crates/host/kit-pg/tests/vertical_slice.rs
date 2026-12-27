//! End-to-end vertical walking skeleton tests for `svrkit-kit-pg`:
//! 1. Bare `axum::Router` fail-closed RFC 9457 rendering vs `RequestContextLayer` re-rendering &
//!    once-only redacted `5xx` logging (zero `tokio::task_local!`).
//! 2. Per-`.await` suspension-point `Future` drop cancel-safety matrix (`CancelMatrixPoll`)
//!    verifying RAII permits and `RequestContextHook` drop guards release cleanly at every
//!    `Poll::Pending` boundary `0..N`.
//! 3. `#[ignore]` real-PostgreSQL `CatalogOnly` (`SET search_path = pg_catalog`) contract test
//!    exercising `PgTxContext` + `tx.workflow()` + `idempotent_write_tx` (`40001` retry & replay)
//!    atomically inside a single transaction.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Extension;
use axum::http::{HeaderValue, Request, StatusCode, header};
use axum::routing::get;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Executor as _;
use svrkit_axum::middleware::admission::ConcurrencyBudget;
use svrkit_axum::observation::{
    HEADER_CORRELATION_ID, HEADER_REQUEST_ID, RequestCompletion, RequestContext,
    RequestContextConfig, RequestContextHook, RequestOutcome,
};
use svrkit_axum::{ApiError, HttpPolicyConfig, RouterPolicyExt as _};
use svrkit_core::{
    ApplicationError, Clock as _, CommitPhase, DeterministicIdGenerator, DiagnosticRedactor,
    EpochMs, IdempotencyPolicy, IdempotencyReceipt, IdempotentExecution, PageLimit, PrincipalId,
    RetryClass, SafeDiagnosticError,
};
use svrkit_http::ProblemPolicy;
use svrkit_kit_pg::PgTxContext;
use svrkit_pg::{
    IdempotencyPrincipal, IdempotentTxConfig, IdempotentTxRequest, PgError, PgPoolConfig,
    PgPoolHandle, PgSchema, apply_migrations, idempotency_migration, idempotent_write_tx,
};
use svrkit_runtime::EpochClock;
use svrkit_workflow::{
    ApprovalCommand, ApprovalPolicy, ApprovalStatus, ApprovalStepMode, ApprovalStepSpec,
    PgWorkflowTxExt as _, SubjectBinding, workflow_migration,
};
use tower::ServiceExt as _;

#[derive(Debug)]
struct SecretDbCause;

impl fmt::Display for SecretDbCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("postgres://admin:super_secret_pw@10.0.0.9/prod")
    }
}

impl std::error::Error for SecretDbCause {}

fn redact_db(err: &(dyn std::error::Error + 'static)) -> Option<String> {
    err.is::<SecretDbCause>()
        .then(|| "redacted_pg_fault".to_owned())
}

struct ErrorLogCapture {
    error_count: AtomicUsize,
    messages: Mutex<Vec<String>>,
}

impl ErrorLogCapture {
    fn new() -> Self {
        Self {
            error_count: AtomicUsize::new(0),
            messages: Mutex::new(Vec::new()),
        }
    }
}

#[derive(Default)]
struct FieldRecorder(String);

impl tracing::field::Visit for FieldRecorder {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        self.0.push_str(&format!("{}={value:?} ", field.name()));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.push_str(&format!("{}={value} ", field.name()));
    }
}

impl tracing::Subscriber for ErrorLogCapture {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        if *event.metadata().level() == tracing::Level::ERROR {
            self.error_count.fetch_add(1, Ordering::SeqCst);
            let mut visitor = FieldRecorder::default();
            event.record(&mut visitor);
            if let Ok(mut msgs) = self.messages.lock() {
                msgs.push(visitor.0);
            }
        }
    }

    fn enter(&self, _span: &tracing::span::Id) {}
    fn exit(&self, _span: &tracing::span::Id) {}
}

#[tokio::test]
async fn end_to_end_bare_router_fail_closed_and_request_context_rerendering()
-> Result<(), Box<dyn std::error::Error>> {
    let bare = Router::new().route(
        "/boom",
        get(|| async {
            Err::<&'static str, ApiError>(ApiError::new(
                ApplicationError::internal("SQL_SECRET", "raw internal host")
                    .with_detail("secret_password=12345")
                    .with_source(SecretDbCause),
            ))
        }),
    );

    // 1. Bare axum::Router without outer middleware STILL renders fail-closed RFC 9457 JSON.
    let bare_resp = bare
        .clone()
        .oneshot(Request::builder().uri("/boom").body(Body::empty())?)
        .await?;
    assert_eq!(bare_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        bare_resp.headers().get(header::CONTENT_TYPE),
        Some(&HeaderValue::from_static("application/problem+json"))
    );
    let bare_bytes = to_bytes(bare_resp.into_body(), 4096).await?;
    let bare_text = std::str::from_utf8(&bare_bytes)?;
    assert!(!bare_text.contains("secret_password"));
    assert!(!bare_text.contains("super_secret_pw"));
    let bare_json: Value = serde_json::from_slice(&bare_bytes)?;
    assert_eq!(
        bare_json.get("code").and_then(Value::as_str),
        Some("INTERNAL_ERROR")
    );
    assert!(bare_json.get("detail").is_none());

    // 2. Wrapped with RouterPolicyExt + RequestContextLayer: re-renders with app ProblemPolicy
    //    and request correlationId, and logs redacted 5xx diagnostic EXACTLY ONCE.
    let capture = Arc::new(ErrorLogCapture::new());
    let policy = ProblemPolicy::new("urn:kit-pg:problem:")
        .with_include_request_id(true)
        .with_fallback_5xx_title("Kit PG Safe Error");

    let clock = EpochClock::fixed(EpochMs::from_millis(1_760_000_000_000));
    let id_gen = Arc::new(DeterministicIdGenerator::new(99));

    let wrapped = bare
        .route(
            "/ctx",
            get(|Extension(ctx): Extension<RequestContext>| async move {
                ctx.correlation_id().to_owned()
            }),
        )
        .with_http_policy(
            HttpPolicyConfig::default().with_request_context(Some(
                RequestContextConfig::new()
                    .with_clock(clock)
                    .with_id_generator(id_gen)
                    .with_problem_policy(policy)
                    .with_diagnostic_redactor(DiagnosticRedactor::new(redact_db)),
            )),
        );

    let dispatch = tracing::Dispatch::new(Arc::clone(&capture));
    let _guard = tracing::dispatcher::set_default(&dispatch);

    let wrapped_resp = wrapped
        .clone()
        .oneshot(
            Request::builder()
                .uri("/boom")
                .header(HEADER_CORRELATION_ID, "corr-kit-500")
                .header(HEADER_REQUEST_ID, "req-kit-500")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(wrapped_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        wrapped_resp.headers().get(HEADER_CORRELATION_ID),
        Some(&HeaderValue::from_static("corr-kit-500"))
    );
    assert_eq!(
        wrapped_resp.headers().get(HEADER_REQUEST_ID),
        Some(&HeaderValue::from_static("req-kit-500"))
    );

    let bytes = to_bytes(wrapped_resp.into_body(), 4096).await?;
    let json: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(
        json.get("type").and_then(Value::as_str),
        Some("urn:kit-pg:problem:internal_error")
    );
    assert_eq!(
        json.get("title").and_then(Value::as_str),
        Some("Kit PG Safe Error")
    );
    assert_eq!(
        json.get("correlationId").and_then(Value::as_str),
        Some("corr-kit-500")
    );
    assert_eq!(
        json.get("requestId").and_then(Value::as_str),
        Some("req-kit-500")
    );
    assert!(json.get("detail").is_none());

    // Logged 5xx EXACTLY ONCE with redacted diagnostic and zero secret leakage.
    assert_eq!(capture.error_count.load(Ordering::SeqCst), 1);
    let logged = capture
        .messages
        .lock()
        .map_err(|_| "lock poisoned")?
        .clone();
    let msg = logged.first().ok_or("missing error log")?;
    assert!(msg.contains("redacted_pg_fault"));
    assert!(msg.contains("corr-kit-500"));
    assert!(!msg.contains("super_secret_pw"));
    assert!(!msg.contains("secret_password"));
    Ok(())
}

/// Deterministic yield-once future creating an explicit `.await` suspension boundary.
struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

/// Per-`.await` suspension-point cancel-safety matrix driver.
///
/// Polls `fut` manually using a noop waker and drops it immediately after observing
/// `drop_after_pending` `Poll::Pending` transitions (`None` polls to completion).
struct CancelMatrixPoll;

impl CancelMatrixPoll {
    fn run<F: Future>(fut: F, drop_after_pending: Option<usize>) -> (Option<F::Output>, usize) {
        let mut pinned = Box::pin(fut);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut pending_seen = 0_usize;

        loop {
            match pinned.as_mut().poll(&mut cx) {
                Poll::Ready(out) => return (Some(out), pending_seen),
                Poll::Pending => {
                    pending_seen += 1;
                    if drop_after_pending.is_some_and(|target| pending_seen >= target) {
                        drop(pinned);
                        return (None, pending_seen);
                    }
                }
            }
        }
    }
}

#[test]
fn per_await_cancel_safety_matrix_releases_all_raii_permits_and_hooks()
-> Result<(), Box<dyn std::error::Error>> {
    #[derive(Default)]
    struct OutcomeHook(Mutex<Vec<RequestOutcome>>);
    impl RequestContextHook for OutcomeHook {
        fn on_finish(&self, completion: &RequestCompletion<'_>) {
            if let Ok(mut guard) = self.0.lock() {
                guard.push(completion.outcome);
            }
        }
    }

    let budget = ConcurrencyBudget::new(1);
    let hook = Arc::new(OutcomeHook::default());
    let active_guards = Arc::new(AtomicUsize::new(0));

    struct ActiveGuard(Arc<AtomicUsize>);
    impl ActiveGuard {
        fn enter(counter: &Arc<AtomicUsize>) -> Self {
            counter.fetch_add(1, Ordering::SeqCst);
            Self(Arc::clone(counter))
        }
    }
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    let make_app = || {
        let counter = Arc::clone(&active_guards);
        Router::new()
            .route(
                "/multi-await",
                get(move |Extension(ctx): Extension<RequestContext>| {
                    let counter = Arc::clone(&counter);
                    async move {
                        let _raii = ActiveGuard::enter(&counter);
                        // 4 distinct .await suspension points simulating DB begin/query/update/commit.
                        YieldOnce(false).await;
                        YieldOnce(false).await;
                        YieldOnce(false).await;
                        YieldOnce(false).await;
                        ctx.correlation_id().to_owned()
                    }
                }),
            )
            .with_concurrency_budget(budget.clone(), None)
            .with_request_context(
                RequestContextConfig::new()
                    .with_http_trace(false)
                    .with_hook(Arc::clone(&hook) as Arc<dyn RequestContextHook>),
            )
    };

    // Baseline: run to full completion and count exact Poll::Pending suspension points N.
    let (completed, total_pending) = CancelMatrixPoll::run(
        make_app().oneshot(
            Request::builder()
                .uri("/multi-await")
                .header(HEADER_CORRELATION_ID, "corr-complete")
                .body(Body::empty())?,
        ),
        None,
    );
    assert!(total_pending >= 4, "expected >= 4 suspension points");
    let resp = completed.ok_or("expected completed response")??;
    assert_eq!(resp.status(), StatusCode::OK);
    drop(resp);
    assert_eq!(budget.available_permits(), 1);
    assert_eq!(active_guards.load(Ordering::SeqCst), 0);

    // Exhaustive cancel matrix: drop Future at EVERY Poll::Pending point 1..=total_pending!
    for drop_point in 1..=total_pending {
        hook.0.lock().map_err(|_| "lock poisoned")?.clear();

        let (res, seen) = CancelMatrixPoll::run(
            make_app().oneshot(
                Request::builder()
                    .uri("/multi-await")
                    .header(HEADER_CORRELATION_ID, format!("corr-drop-{drop_point}"))
                    .body(Body::empty())?,
            ),
            Some(drop_point),
        );
        assert!(res.is_none(), "expected drop at pending point {drop_point}");
        assert_eq!(seen, drop_point);

        // RAII invariants MUST hold immediately after drop at every suspension point!
        assert_eq!(
            budget.available_permits(),
            1,
            "concurrency permit leaked at drop point {drop_point}"
        );
        assert_eq!(
            active_guards.load(Ordering::SeqCst),
            0,
            "handler RAII guard leaked at drop point {drop_point}"
        );
        let outcomes = hook.0.lock().map_err(|_| "lock poisoned")?.clone();
        assert_eq!(
            outcomes,
            vec![RequestOutcome::Dropped],
            "RequestContextHook did not record Dropped at drop point {drop_point}"
        );
    }

    Ok(())
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct StartApprovalCmd {
    subject_id: String,
    amount: u64,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct StartApprovalResp {
    instance_id: uuid::Uuid,
    status: String,
}

#[derive(Debug)]
enum VerticalErr {
    SimulatedTransient,
    Pg(PgError),
    Workflow(svrkit_workflow::WorkflowPgError),
}

impl fmt::Display for VerticalErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SimulatedTransient => f.write_str("simulated 40001 serialization conflict"),
            Self::Pg(e) => write!(f, "{e}"),
            Self::Workflow(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for VerticalErr {}

impl From<PgError> for VerticalErr {
    fn from(err: PgError) -> Self {
        Self::Pg(err)
    }
}

impl From<svrkit_workflow::WorkflowPgError> for VerticalErr {
    fn from(err: svrkit_workflow::WorkflowPgError) -> Self {
        Self::Workflow(err)
    }
}

impl SafeDiagnosticError for VerticalErr {
    fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        match self {
            Self::SimulatedTransient => RetryClass::Transient,
            Self::Pg(e) => e.retry_class(phase),
            Self::Workflow(e) => e.retry_class(phase),
        }
    }
}

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn real_pg_catalog_only_pg_tx_context_workflow_and_idempotent_retry()
-> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("SVRKIT_TEST_PG_URL")?;
    let suffix = uuid::Uuid::now_v7().simple().to_string();
    let schema_name = format!("svrkit_kit_t_{}", suffix.get(..12).unwrap_or("test"));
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
        // Verify strict CatalogOnly search_path = pg_catalog.
        let sp: String = sqlx::query_scalar("SELECT pg_catalog.current_setting('search_path')")
            .fetch_one(pool.pool())
            .await?;
        assert_eq!(sp, "pg_catalog");

        // Run infra idempotency migration + mechanism workflow migration.
        let migs = vec![
            idempotency_migration(&schema, 1)?,
            workflow_migration(&schema, 2)?,
        ];
        let report = apply_migrations(&pool, &schema, &migs).await?;
        assert_eq!(report.newly_applied, vec![1, 2]);

        let actor = PrincipalId::parse("alice")?;
        let key = IdempotencyPolicy::REQUIRED_160_SAFE.parse_key("wf-start-1")?;
        let cmd = StartApprovalCmd {
            subject_id: "po-77".to_owned(),
            amount: 5_000,
        };
        let subject = SubjectBinding::from_json(1, &cmd)?;

        let req = IdempotentTxRequest::new(
            &schema,
            IdempotencyPrincipal::Authenticated(&actor),
            "workflow.start",
            &cmd,
        )
        .with_idempotency_key(Some(&key))
        .with_config(
            IdempotentTxConfig::new()
                .with_max_attempts(3)
                .with_ttl(Duration::from_secs(300)),
        )
        .with_correlation_id(Some("corr-vertical-1"));

        // First call simulates a 40001 transient abort on attempt 1, then succeeds on attempt 2!
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_cl = Arc::clone(&attempts);
        let subject_cl = subject.clone();
        let exec1 = idempotent_write_tx(&pool, &req, async move |tx| {
            let n = attempts_cl.fetch_add(1, Ordering::SeqCst);
            let policy = ApprovalPolicy::new(vec![ApprovalStepSpec::new(
                "review",
                ApprovalStepMode::AnyOf,
                vec!["bob".into()],
            )]);
            let created = tx
                .workflow()
                .create_instance(
                    "purchase_order",
                    "po-77",
                    subject_cl.clone(),
                    "alice",
                    policy,
                )
                .await?;
            if n == 0 {
                // Trigger rollback + re-entry!
                return Err(VerticalErr::SimulatedTransient);
            }
            Ok(IdempotencyReceipt::with_code(
                201,
                StartApprovalResp {
                    instance_id: created.next().instance_id(),
                    status: created.next().status().as_str().to_owned(),
                },
            ))
        })
        .await?;

        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        let IdempotentExecution::Executed(receipt1) = exec1 else {
            return Err("expected Executed on first call".into());
        };
        let instance_id = receipt1.payload.instance_id;

        // Second call with same principal + key + payload -> Replayed cleanly!
        let exec2 = idempotent_write_tx(&pool, &req, async |_tx| {
            Err::<IdempotencyReceipt<StartApprovalResp>, VerticalErr>(
                VerticalErr::SimulatedTransient,
            )
        })
        .await?;
        let IdempotentExecution::Replayed(receipt2) = exec2 else {
            return Err("expected Replayed on duplicate call".into());
        };
        assert_eq!(receipt2.payload.instance_id, instance_id);

        // Use PgTxContext directly to approve the workflow and read cursor-paginated events.
        let mut ctx = PgTxContext::begin(&pool).await?;
        let inbox = ctx
            .workflow()
            .list_pending_for_approver("bob", PageLimit::new(10)?)
            .await?;
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox.first().map(|s| s.instance_id()), Some(instance_id));

        let approved = ctx
            .workflow()
            .submit_decision(
                instance_id,
                1,
                ApprovalCommand::Approve {
                    actor_id: "bob".into(),
                    expected_subject: subject,
                    comment: Some("approved in PgTxContext".into()),
                    now: clock.now_ms(),
                },
            )
            .await?;
        assert_eq!(approved.next().status(), ApprovalStatus::Approved);

        let events = ctx
            .workflow()
            .list_events_page(instance_id, None, PageLimit::new(10)?)
            .await?;
        assert_eq!(events.items.len(), 2);
        ctx.commit().await?;
        let _ = json!({});
        Ok(())
    }
    .await;

    let drop_schema = format!("DROP SCHEMA IF EXISTS {} CASCADE", schema.quoted());
    let _ = pool.pool().execute(drop_schema.as_str()).await;
    pool.close().await;
    test_result
}

/// Compile-verified multi-mechanism single-transaction ACID composition helper demonstrating
/// `tx.iam()`, `tx.workflow()`, `tx.ledger()`, `tx.payment()`, `tx.outbox()`, `tx.audit()`,
/// and `svrkit_notify::PgNotifyOutboxExt` (`tx.enqueue_notification`) operating seamlessly over
/// the **same `&mut PgTxContext<'_>`** without any normal `mech` dependency in `svrkit-kit-pg`.
async fn execute_multi_mechanism_acid_tx(
    tx: &mut PgTxContext<'_>,
    actor: PrincipalId,
    now: EpochMs,
) -> Result<(uuid::Uuid, uuid::Uuid, uuid::Uuid), Box<dyn std::error::Error>> {
    use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
    use svrkit_iam::{PgIamTxExt as _, PrincipalKind};
    use svrkit_ledger::{
        AccountBalancePolicy, JournalDraft, NormalBalance, PgLedgerTxExt as _, PostingLine,
    };
    use svrkit_notify::{NotificationMessage, PgNotifyOutboxExt as _};
    use svrkit_outbox::{OutboxJobSpec, OutboxTopic, PgOutboxTxExt as _};
    use svrkit_payment::PgPaymentTxExt as _;
    use svrkit_pg::{AuditEntryDraft, PgAuditTxExt as _, PgTxEnv as _};

    // 1. IAM: create actor account inside the shared transaction.
    let _acct = tx
        .iam()
        .create_account(actor.clone(), PrincipalKind::User)
        .await?;

    // 2. Workflow: start an approval instance bound to the payment command.
    let subject = SubjectBinding::from_json(1, &json!({ "order_id": "ord-900", "cents": 15_000 }))?;
    let policy = ApprovalPolicy::new(vec![ApprovalStepSpec::new(
        "finance",
        ApprovalStepMode::AnyOf,
        vec!["approver-1".into()],
    )]);
    let wf = tx
        .workflow()
        .create_instance("payout", "ord-900", subject, actor.as_str(), policy)
        .await?;
    let workflow_id = wf.next().instance_id();

    // 3. Ledger: open two USD accounts and post a balanced double-entry journal.
    let usd = CurrencyCode::parse("USD")?;
    let cash = tx
        .ledger()
        .open_account(
            usd,
            NormalBalance::Debit,
            AccountBalancePolicy::Unrestricted,
        )
        .await?;
    let revenue = tx
        .ledger()
        .open_account(
            usd,
            NormalBalance::Credit,
            AccountBalancePolicy::Unrestricted,
        )
        .await?;
    let amount = NonNegativeMinorAmount::new(15_000)?;
    let journal_id = tx.id_generator().next_uuid_v7(now);
    let draft = JournalDraft::new(
        journal_id,
        "journal-ord-900",
        usd,
        vec![
            PostingLine::debit(cash.account_id(), amount)?,
            PostingLine::credit(revenue.account_id(), amount)?,
        ],
        now,
    )?;
    let _posted = tx.ledger().post_journal(&draft).await?;

    // 4. Payment: create an idempotent payment intent in the same transaction.
    let payment = tx
        .payment()
        .create_payment_intent("ord-900", "demo-gateway", usd, amount)
        .await?;

    // 5. Outbox: enqueue a domain event job directly via `tx.outbox()`.
    let domain_job = OutboxJobSpec::new(
        OutboxTopic::parse("orders.created")?,
        json!({ "order_id": "ord-900", "payment_id": payment.intent_id() }),
        now,
    );
    let (outbox_job_id, _) = tx.outbox().enqueue(&domain_job).await?;

    // 6. Notify: enqueue a dual-body notification atomically via `PgNotifyOutboxExt`.
    let notif = NotificationMessage::new(
        "notif-ord-900",
        "finance@example.com",
        "Payout pending approval",
        "Order ord-900 requires finance approval",
        now,
    )?;
    let _ = tx
        .enqueue_notification(OutboxTopic::parse("notify.email")?, &notif, now)
        .await?;

    // 7. Audit: append a tamper-evident hash-chained audit entry via `tx.audit()`.
    let audit_draft = AuditEntryDraft::new(
        "orders",
        "order.created",
        "order",
        "ord-900",
        json!({
            "workflow_id": workflow_id,
            "journal_id": journal_id,
            "payment_id": payment.intent_id(),
            "outbox_job_id": outbox_job_id,
        }),
    )?;
    let _audit_entry = tx.audit().append(&audit_draft).await?;

    Ok((workflow_id, payment.intent_id(), outbox_job_id))
}

#[test]
fn multi_mechanism_single_tx_composition_signature_compiles() {
    // Compile-time proof that `execute_multi_mechanism_acid_tx` type-checks all 7 blanket
    // extensions over `&mut PgTxContext<'_>` even when `SVRKIT_TEST_PG_URL` is unset.
    let _fn_ptr = execute_multi_mechanism_acid_tx;
}

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn real_pg_multi_mechanism_single_tx_acid_composition()
-> Result<(), Box<dyn std::error::Error>> {
    use svrkit_iam::iam_migration;
    use svrkit_ledger::ledger_migration;
    use svrkit_outbox::pg_outbox_migration;
    use svrkit_payment::payment_migration;
    use svrkit_pg::audit_migration;

    let url = std::env::var("SVRKIT_TEST_PG_URL")?;
    let suffix = uuid::Uuid::now_v7().simple().to_string();
    let schema_name = format!("svrkit_multi_{}", suffix.get(..12).unwrap_or("test"));
    let schema = PgSchema::parse(&schema_name)?;
    let now = EpochMs::from_millis(1_760_000_000_000);
    let clock = EpochClock::fixed(now);

    let pool = PgPoolHandle::connect(
        &url,
        PgPoolConfig::hardened(4, schema.clone()).with_clock(clock),
    )
    .await?;
    let create_schema = format!("CREATE SCHEMA {}", schema.quoted());
    pool.pool().execute(create_schema.as_str()).await?;

    let test_result: Result<(), Box<dyn std::error::Error>> = async {
        let sp: String = sqlx::query_scalar("SELECT pg_catalog.current_setting('search_path')")
            .fetch_one(pool.pool())
            .await?;
        assert_eq!(sp, "pg_catalog");

        let migrations = vec![
            idempotency_migration(&schema, 1)?,
            pg_outbox_migration(&schema, 2)?,
            audit_migration(&schema, 3)?,
            iam_migration(&schema, 4)?,
            workflow_migration(&schema, 5)?,
            ledger_migration(&schema, 6)?,
            payment_migration(&schema, 7)?,
        ];
        let report = apply_migrations(&pool, &schema, &migrations).await?;
        assert_eq!(report.newly_applied, vec![1, 2, 3, 4, 5, 6, 7]);

        let actor = PrincipalId::parse("multi-mech-actor")?;
        let mut tx = PgTxContext::begin(&pool).await?;
        let (wf_id, pay_id, outbox_id) =
            execute_multi_mechanism_acid_tx(&mut tx, actor, now).await?;
        tx.commit().await?;

        assert!(!wf_id.is_nil());
        assert!(!pay_id.is_nil());
        assert!(!outbox_id.is_nil());
        Ok(())
    }
    .await;

    let drop_schema = format!("DROP SCHEMA IF EXISTS {} CASCADE", schema.quoted());
    let _ = pool.pool().execute(drop_schema.as_str()).await;
    pool.close().await;
    test_result
}
