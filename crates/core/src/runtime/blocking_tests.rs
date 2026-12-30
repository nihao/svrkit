use std::sync::{Barrier as StdBarrier, Mutex};

use tokio::sync::oneshot;
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

use super::*;

#[tokio::test]
async fn dropping_run_notifies_checkpoint_and_retains_permit_until_closure_exits() {
    let executor = BlockingExecutor::new(1);
    let (started_tx, started_rx) = oneshot::channel::<()>();
    let (observed_cancel_tx, observed_cancel_rx) = oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let (exited_tx, exited_rx) = oneshot::channel::<()>();

    let fut = executor.run(move |ctx| {
        let _ = started_tx.send(());
        // Spin-wait cooperatively on std::thread::yield_now until drop triggers checkpoint.
        while ctx.checkpoint().is_ok() {
            std::thread::yield_now();
        }
        let _ = observed_cancel_tx.send(());
        // Remain blocked until test verifies permit has NOT been released early.
        let _ = release_rx.recv();
        let _ = exited_tx.send(());
    });

    let mut fut = Box::pin(fut);
    // Poll the future until the blocking closure has started and holds the permit.
    tokio::select! {
        _ = &mut fut => panic!("blocking closure must still be running"),
        res = started_rx => res.expect("closure started"),
    }

    assert_eq!(executor.available_permits(), 0);
    assert_eq!(executor.stats().in_flight, 1);

    // Drop the caller future: CancelOnDrop must flip checkpoint immediately,
    // yet the permit must remain held until the real blocking closure exits.
    drop(fut);
    observed_cancel_rx
        .await
        .expect("blocking closure must observe checkpoint cancellation after drop");

    assert_eq!(
        executor.available_permits(),
        0,
        "permit must not be released while blocking closure is still running"
    );
    assert_eq!(executor.stats().in_flight, 1);
    assert_eq!(
        executor.try_run(|_| 42_usize).await,
        Err(BlockingError::PoolBusy),
        "must prevent concurrency over-subscription while dropped task winds down"
    );

    // Release the blocking closure and confirm permit + in_flight return cleanly (no thread leak).
    release_tx.send(()).expect("release blocking thread");
    exited_rx.await.expect("blocking closure exited");

    // Waiting on `run` synchronizes on semaphore permit release without busy spinning.
    assert_eq!(executor.run(|_| 99_usize).await, Ok(99));
    assert_eq!(executor.available_permits(), 1);
    assert_eq!(executor.stats().in_flight, 0);
}

#[tokio::test]
async fn caller_cancel_during_execution_signals_checkpoint_and_prevents_oversubscription() {
    let executor = BlockingExecutor::new(1);
    let caller_cancel = CancellationToken::new();
    let (started_tx, started_rx) = oneshot::channel::<()>();
    let (observed_tx, observed_rx) = oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let (exited_tx, exited_rx) = oneshot::channel::<()>();

    let executor_c = executor.clone();
    let token_c = caller_cancel.clone();
    let task = tokio::spawn(async move {
        executor_c
            .run_with(BlockingOptions::new().with_cancel(token_c), move |ctx| {
                let _ = started_tx.send(());
                while ctx.checkpoint().is_ok() {
                    std::thread::yield_now();
                }
                let _ = observed_tx.send(());
                let _ = release_rx.recv();
                let _ = exited_tx.send(());
            })
            .await
    });

    started_rx.await.expect("closure started");
    caller_cancel.cancel();

    assert_eq!(task.await.expect("join"), Err(BlockingError::Cancelled));
    observed_rx
        .await
        .expect("closure observed cancellation checkpoint");

    // Permit must remain held while the blocking closure is still winding down.
    assert_eq!(executor.available_permits(), 0);
    assert_eq!(
        executor.try_run(|_| 1_u8).await,
        Err(BlockingError::PoolBusy)
    );

    release_tx.send(()).expect("release blocking closure");
    exited_rx.await.expect("blocking closure exited");

    assert_eq!(executor.run(|_| 2_u8).await, Ok(2));
    assert_eq!(executor.available_permits(), 1);
    assert_eq!(executor.stats().in_flight, 0);
    assert_eq!(executor.stats().cancelled_total, 1);
}

#[tokio::test]
async fn panic_in_blocking_closure_releases_permit_and_reports_panicked() {
    let executor = BlockingExecutor::new(1);
    let err = executor
        .run(|_ctx| -> usize {
            panic!("blocking worker panic");
        })
        .await
        .expect_err("panic must surface as BlockingError::Panicked");

    assert_eq!(err, BlockingError::Panicked);
    assert_eq!(executor.available_permits(), 1);
    let stats = executor.stats();
    assert_eq!(stats.in_flight, 0);
    assert_eq!(stats.panicked_total, 1);

    // Executor remains healthy and usable after panic unwind.
    assert_eq!(executor.run(|_| 7_u32).await, Ok(7));
}

#[tokio::test(start_paused = true)]
async fn acquire_timeout_deadline_caller_cancel_and_queue_wait_stats() {
    let mut cfg = BlockingExecutorConfig::new(1);
    cfg.default_acquire_timeout = Some(Duration::from_millis(50));
    let executor = BlockingExecutor::with_config(cfg);
    let (started_tx, started_rx) = oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

    let executor_holder = executor.clone();
    let holder = tokio::spawn(async move {
        executor_holder
            .run(move |_| {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
                1_u8
            })
            .await
    });
    started_rx.await.expect("holder acquired permit");

    // 1. Default acquire_timeout fires after 50ms virtual time.
    let executor_t = executor.clone();
    let timeout_task = tokio::spawn(async move { executor_t.run(|_| 2_u8).await });
    while executor.stats().queued == 0 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_millis(50)).await;
    let timeout_err = timeout_task
        .await
        .expect("timeout task join")
        .expect_err("must time out waiting for permit");
    assert_eq!(
        timeout_err,
        BlockingError::AcquireTimeout {
            timeout: Duration::from_millis(50)
        }
    );

    // 2. Caller CancellationToken cancels a queued waiter cleanly.
    let caller_cancel = CancellationToken::new();
    let executor_c = executor.clone();
    let cc = caller_cancel.clone();
    let queued_task = tokio::spawn(async move {
        executor_c
            .run_with(
                BlockingOptions::new()
                    .with_cancel(cc)
                    .with_acquire_timeout(Duration::from_secs(10)),
                |_| 3_u8,
            )
            .await
    });
    while executor.stats().queued == 0 {
        tokio::task::yield_now().await;
    }
    caller_cancel.cancel();
    assert_eq!(
        queued_task.await.expect("join"),
        Err(BlockingError::Cancelled),
        "queued task must exit on caller cancel"
    );
    assert_eq!(executor.stats().queued, 0);

    // 3. Queued waiter succeeds once holder releases and records exact virtual queue wait.
    // Use a dedicated executor with no acquire_timeout so start_paused auto-advance does not
    // race with the blocking OS thread releasing the permit.
    let wait_executor = BlockingExecutor::new(1);
    let (h2_started_tx, h2_started_rx) = oneshot::channel::<()>();
    let (h2_release_tx, h2_release_rx) = std::sync::mpsc::channel::<()>();
    let we1 = wait_executor.clone();
    let holder2 = tokio::spawn(async move {
        we1.run(move |_| {
            let _ = h2_started_tx.send(());
            let _ = h2_release_rx.recv();
            1_u8
        })
        .await
    });
    h2_started_rx.await.expect("holder2 acquired permit");

    let we2 = wait_executor.clone();
    let waiter = tokio::spawn(async move { we2.run(|_| 4_u8).await });
    while wait_executor.stats().queued == 0 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_millis(25)).await;
    h2_release_tx.send(()).expect("release holder2");

    assert_eq!(holder2.await.expect("holder2 join"), Ok(1));
    assert_eq!(waiter.await.expect("waiter join"), Ok(4));

    let wait_stats = wait_executor.stats();
    assert_eq!(wait_stats.in_flight, 0);
    assert_eq!(wait_stats.queued, 0);
    assert_eq!(wait_stats.queue_wait_samples, 2);
    assert_eq!(wait_stats.queue_wait_micros_max, 25_000);
    assert_eq!(wait_stats.avg_queue_wait_micros(), 12_500);

    // Release first holder cleanly before checking stats.
    release_tx.send(()).expect("release holder");
    assert_eq!(holder.await.expect("holder join"), Ok(1));

    let stats = executor.stats();
    assert_eq!(stats.in_flight, 0);
    assert_eq!(stats.queued, 0);
    assert_eq!(stats.acquire_timeouts_total, 1);
    assert_eq!(stats.cancelled_total, 1);
}

#[tokio::test(start_paused = true)]
async fn deadline_exceeded_cancels_blocking_checkpoint_and_reclaims_permit() {
    let executor = BlockingExecutor::new(1);
    let (dl_started_tx, dl_started_rx) = oneshot::channel::<()>();
    let (dl_cancelled_tx, dl_cancelled_rx) = oneshot::channel::<()>();
    let executor_dl = executor.clone();
    let dl_task = tokio::spawn(async move {
        executor_dl
            .run_with(
                BlockingOptions::new().with_deadline(Duration::from_millis(30)),
                move |ctx| {
                    let _ = dl_started_tx.send(());
                    while ctx.checkpoint().is_ok() {
                        std::thread::yield_now();
                    }
                    let _ = dl_cancelled_tx.send(());
                },
            )
            .await
    });
    dl_started_rx.await.expect("dl task started");
    tokio::time::advance(Duration::from_millis(30)).await;
    assert_eq!(
        dl_task.await.expect("dl join"),
        Err(BlockingError::DeadlineExceeded {
            deadline: Duration::from_millis(30)
        })
    );
    dl_cancelled_rx
        .await
        .expect("deadline expiry must signal blocking checkpoint");
    assert_eq!(executor.run(|_| 1_u8).await, Ok(1));
    assert_eq!(executor.available_permits(), 1);
    assert_eq!(executor.stats().in_flight, 0);
    assert_eq!(executor.stats().deadline_exceeded_total, 1);
}

#[tokio::test]
async fn concurrency_limit_try_run_with_and_close_are_enforced() {
    let executor = BlockingExecutor::new(2);
    let barrier = Arc::new(StdBarrier::new(2));
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));

    let mut tasks = Vec::new();
    for _ in 0..2 {
        let ex = executor.clone();
        let b = Arc::clone(&barrier);
        let rx = Arc::clone(&release_rx);
        tasks.push(tokio::spawn(async move {
            ex.run(move |_| {
                b.wait();
                let _ = rx.lock().expect("lock").recv();
            })
            .await
        }));
    }

    while executor.available_permits() > 0 {
        tokio::task::yield_now().await;
    }
    assert_eq!(executor.try_run(|_| ()).await, Err(BlockingError::PoolBusy));

    let pre_cancelled = CancellationToken::new();
    pre_cancelled.cancel();
    assert_eq!(
        executor
            .try_run_with(BlockingOptions::new().with_cancel(pre_cancelled), |_| ())
            .await,
        Err(BlockingError::Cancelled)
    );

    // Release both blocking threads cleanly.
    release_tx.send(()).expect("release 1");
    release_tx.send(()).expect("release 2");
    for task in tasks {
        task.await.expect("join").expect("ok");
    }
    assert_eq!(executor.available_permits(), 2);

    executor.close();
    assert_eq!(executor.run(|_| ()).await, Err(BlockingError::Closed));
    assert_eq!(executor.try_run(|_| ()).await, Err(BlockingError::Closed));
}

#[test]
fn blocking_error_retry_class_and_application_error_snapshot_are_phase_aware() {
    use crate::{
        CommitPhase, ErrorExposure, ErrorKind, RetryClass, SafeDiagnosticError as _,
        classify_application_error_in_phase,
    };

    let cases: &[(BlockingError, ErrorKind, RetryClass, RetryClass)] = &[
        (
            BlockingError::PoolBusy,
            ErrorKind::Unavailable,
            RetryClass::Transient,
            RetryClass::Transient,
        ),
        (
            BlockingError::AcquireTimeout {
                timeout: Duration::from_millis(50),
            },
            ErrorKind::Unavailable,
            RetryClass::Transient,
            RetryClass::Transient,
        ),
        (
            BlockingError::DeadlineExceeded {
                deadline: Duration::from_secs(1),
            },
            ErrorKind::GatewayTimeout,
            RetryClass::Transient,
            RetryClass::UnknownOutcome,
        ),
        (
            BlockingError::Cancelled,
            ErrorKind::Internal,
            RetryClass::Permanent,
            RetryClass::UnknownOutcome,
        ),
        (
            BlockingError::Panicked,
            ErrorKind::Internal,
            RetryClass::Permanent,
            RetryClass::UnknownOutcome,
        ),
        (
            BlockingError::Closed,
            ErrorKind::Internal,
            RetryClass::Permanent,
            RetryClass::Permanent,
        ),
    ];

    for (err, expected_kind, expected_before, expected_during) in cases {
        assert_eq!(
            err.retry_class(CommitPhase::BeforeCommit),
            *expected_before,
            "BeforeCommit retry_class for {err:?}"
        );
        assert_eq!(
            err.retry_class(CommitPhase::DuringCommit),
            *expected_during,
            "DuringCommit retry_class for {err:?}"
        );

        let app_err = ApplicationError::from(err.clone());
        assert_eq!(app_err.kind(), *expected_kind);
        assert_eq!(app_err.exposure(), ErrorExposure::RedactedInternal);
        assert_eq!(
            classify_application_error_in_phase(&app_err, CommitPhase::BeforeCommit),
            *expected_before
        );
        assert_eq!(
            classify_application_error_in_phase(&app_err, CommitPhase::DuringCommit),
            *expected_during
        );
    }
}

#[derive(Default)]
struct RecordingState {
    next_id: AtomicU64,
    spans: Mutex<Vec<(&'static Metadata<'static>, Id)>>,
    events_in_span: Mutex<Vec<(std::thread::ThreadId, Option<&'static str>, &'static str)>>,
    current_spans: Mutex<
        std::collections::HashMap<std::thread::ThreadId, Vec<(Id, &'static Metadata<'static>)>>,
    >,
}

#[derive(Clone, Default)]
struct RecordingSubscriber(Arc<RecordingState>);

impl Subscriber for RecordingSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let raw = self.0.next_id.fetch_add(1, Ordering::AcqRel) + 1;
        let id = Id::from_u64(raw);
        self.0
            .spans
            .lock()
            .expect("lock")
            .push((span.metadata(), id.clone()));
        id
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let tid = std::thread::current().id();
        let active = self
            .0
            .current_spans
            .lock()
            .expect("lock")
            .get(&tid)
            .and_then(|stack| stack.last().map(|(_, meta)| meta.name()));
        self.0
            .events_in_span
            .lock()
            .expect("lock")
            .push((tid, active, event.metadata().name()));
    }

    fn enter(&self, span: &Id) {
        let meta = self
            .0
            .spans
            .lock()
            .expect("lock")
            .iter()
            .find(|(_, id)| id == span)
            .map(|(meta, _)| *meta);
        if let Some(meta) = meta {
            self.0
                .current_spans
                .lock()
                .expect("lock")
                .entry(std::thread::current().id())
                .or_default()
                .push((span.clone(), meta));
        }
    }

    fn exit(&self, _span: &Id) {
        let tid = std::thread::current().id();
        if let Some(stack) = self.0.current_spans.lock().expect("lock").get_mut(&tid) {
            stack.pop();
        }
    }

    fn current_span(&self) -> tracing_core::span::Current {
        let tid = std::thread::current().id();
        let guard = self.0.current_spans.lock().expect("lock");
        match guard.get(&tid).and_then(|stack| stack.last()) {
            Some((id, meta)) => tracing_core::span::Current::new(id.clone(), meta),
            None => tracing_core::span::Current::none(),
        }
    }
}

#[tokio::test]
async fn propagates_tracing_dispatch_and_span_into_blocking_thread() {
    use tracing::Instrument as _;
    use tracing::instrument::WithSubscriber as _;

    let subscriber = RecordingSubscriber::default();
    let dispatch = tracing::Dispatch::new(subscriber.clone());
    let executor = BlockingExecutor::new(1);
    let caller_thread = std::thread::current().id();

    let blocking_thread = async {
        let span = tracing::info_span!("blocking_parent_span");
        executor
            .run(|_ctx| {
                tracing::info!("inside_blocking_closure");
                std::thread::current().id()
            })
            .instrument(span)
            .await
    }
    .with_subscriber(dispatch)
    .await
    .expect("blocking task succeeds");

    assert_ne!(
        caller_thread, blocking_thread,
        "work must execute on a blocking OS thread"
    );

    let events = subscriber.0.events_in_span.lock().expect("lock").clone();
    assert!(
        events
            .iter()
            .any(|(tid, span, _)| *tid == blocking_thread && *span == Some("blocking_parent_span")),
        "expected event on blocking thread inside propagated `blocking_parent_span`, got {events:?}"
    );
}

#[tokio::test]
async fn extreme_duration_max_deadlines_never_panic() {
    let executor = BlockingExecutor::new(1);
    let opts = BlockingOptions::new()
        .with_acquire_timeout(Duration::MAX)
        .with_deadline(Duration::MAX);
    let out = executor
        .run_with(opts.clone(), |ctx| {
            assert!(ctx.remaining().is_some());
            7_u32
        })
        .await
        .expect("extreme deadline must clamp cleanly without panic");
    assert_eq!(out, 7);

    let out_try = executor
        .try_run_with(opts, |_| 9_u32)
        .await
        .expect("try_run_with extreme deadline must clamp cleanly");
    assert_eq!(out_try, 9);
}

#[tokio::test]
async fn drain_waits_for_in_flight_work_and_times_out_when_stuck() {
    let executor = BlockingExecutor::new(2);
    let (started_tx, started_rx) = oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

    let exec_c = executor.clone();
    let handle = tokio::spawn(async move {
        exec_c
            .run(move |_| {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
                42_u32
            })
            .await
    });

    started_rx.await.expect("started");
    let exec_d = executor.clone();
    let drain_task = tokio::spawn(async move { exec_d.drain(Duration::from_secs(2)).await });
    tokio::task::yield_now().await;

    // New submissions rejected while draining.
    assert_eq!(executor.try_run(|_| 1_u8).await, Err(BlockingError::Closed));
    release_tx.send(()).expect("release");

    assert_eq!(handle.await.expect("join"), Ok(42));
    assert_eq!(drain_task.await.expect("drain join"), Ok(()));

    // Stuck worker times out drain cleanly.
    let stuck_exec = BlockingExecutor::new(1);
    let (s2_tx, s2_rx) = oneshot::channel::<()>();
    let (r2_tx, r2_rx) = std::sync::mpsc::channel::<()>();
    let se_c = stuck_exec.clone();
    let h2 = tokio::spawn(async move {
        se_c.run(move |_| {
            let _ = s2_tx.send(());
            let _ = r2_rx.recv();
        })
        .await
    });
    s2_rx.await.expect("started 2");
    let err = stuck_exec
        .drain(Duration::from_millis(20))
        .await
        .expect_err("must time out");
    assert_eq!(err.in_flight(), 1);
    assert_eq!(err.timeout(), Duration::from_millis(20));
    let _ = r2_tx.send(());
    let _ = h2.await;
}
