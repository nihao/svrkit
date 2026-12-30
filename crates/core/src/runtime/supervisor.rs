//! Background task supervisor with tiered task classes (`spawn_critical`, `spawn_one_shot`,
//! `spawn_periodic`), early-exit notification, and abort-on-drop semantics.

use std::any::Any;
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use crate::{ApplicationError, DataIntegrityError, DiagnosticRedactor, SafeDiagnostic};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, interval_at};

use crate::runtime::lifecycle::{Lifecycle, ShutdownSignal};
use crate::runtime::timer::{MAX_TIMER_DURATION, checked_deadline, clamp_timer_duration};

type TaskErrorFormatter<E> = fn(&E, Option<DiagnosticRedactor>) -> String;

fn format_any_task_error<E: 'static>(err: &E, redactor: Option<DiagnosticRedactor>) -> String {
    let any: &dyn Any = err;
    if let Some(boxed) = any.downcast_ref::<Box<dyn Error + Send + Sync + 'static>>() {
        return SafeDiagnostic::new(boxed.as_ref(), redactor).to_string();
    }
    if let Some(boxed) = any.downcast_ref::<Box<dyn Error + 'static>>() {
        return SafeDiagnostic::new(boxed.as_ref(), redactor).to_string();
    }
    if let Some(arc) = any.downcast_ref::<Arc<dyn Error + Send + Sync + 'static>>() {
        return SafeDiagnostic::new(arc.as_ref(), redactor).to_string();
    }
    if let Some(app_err) = any.downcast_ref::<ApplicationError>() {
        return SafeDiagnostic::new(app_err, redactor).to_string();
    }
    if let Some(fact) = any.downcast_ref::<DataIntegrityError>() {
        return SafeDiagnostic::new(fact, redactor).to_string();
    }
    if let Some(io_err) = any.downcast_ref::<std::io::Error>() {
        return SafeDiagnostic::new(io_err, redactor).to_string();
    }
    crate::error::DEFAULT_SAFE_DIAGNOSTIC_FALLBACK.to_owned()
}

fn format_typed_error_diagnostic<E: Error + 'static>(
    err: &E,
    redactor: Option<DiagnosticRedactor>,
) -> String {
    SafeDiagnostic::new(err, redactor).to_string()
}

/// Error returned when one or more supervised background tasks fail or panic.
#[derive(Debug, thiserror::Error)]
pub enum TaskSupervisionError<E = String> {
    #[error("supervised background task failed: {0}")]
    Task(E),
    #[error("supervised background task panicked or was cancelled: {0}")]
    Join(#[from] tokio::task::JoinError),
    #[error("multiple ({count}) supervised background tasks failed", count = .0.len())]
    Multiple(Vec<TaskSupervisionError<E>>),
}

impl<E> TaskSupervisionError<E> {
    /// Returns the number of aggregated task failures represented by this error.
    #[must_use]
    pub fn failure_count(&self) -> usize {
        match self {
            Self::Task(_) | Self::Join(_) => 1,
            Self::Multiple(errors) => errors.len(),
        }
    }
}

/// Failure handling policy for [`TaskSupervisor::spawn_one_shot_with_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OneShotFailurePolicy {
    /// Emit an error log, trigger [`TaskSupervisor::early_exit`] (and attached
    /// [`Lifecycle::begin_shutdown`]), and surface the error from [`TaskSupervisor::join_all`].
    #[default]
    TriggerEarlyExit,
    /// Emit an error log without triggering [`TaskSupervisor::early_exit`] or shutdown.
    ///
    /// Returned `Err` values are logged and swallowed; panics still surface from
    /// [`TaskSupervisor::join_all`] as [`TaskSupervisionError::Join`].
    LogOnly,
}

/// Configuration and runner for a non-overlapping periodic background task.
///
/// Uses [`MissedTickBehavior::Skip`] so slow ticks never burst catch-up invocations or
/// overlap each other, and exits cleanly when its [`ShutdownSignal`] triggers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeriodicTask {
    name: String,
    interval: Duration,
    initial_delay: Duration,
    run_immediately: bool,
    stop_on_error: bool,
    cancel_in_flight_on_shutdown: bool,
}

impl PeriodicTask {
    /// Creates a [`PeriodicTask`] running every `interval`.
    ///
    /// A zero `interval` is clamped to `1ns`, and excessively large durations are clamped to
    /// 30 years so the underlying Tokio timer never panics.
    #[must_use]
    pub fn new(name: impl Into<String>, interval: Duration) -> Self {
        Self {
            name: name.into(),
            interval: interval.clamp(Duration::from_nanos(1), MAX_TIMER_DURATION),
            initial_delay: Duration::ZERO,
            run_immediately: true,
            stop_on_error: true,
            cancel_in_flight_on_shutdown: false,
        }
    }

    /// Delays the first tick by an explicit `delay`.
    #[must_use]
    pub const fn with_initial_delay(mut self, delay: Duration) -> Self {
        self.initial_delay = clamp_timer_duration(delay);
        self
    }

    /// Applies a deterministic initial jitter in `[0, max_jitter]` derived from `seed` and task name.
    #[must_use]
    pub fn with_initial_jitter(mut self, max_jitter: Duration, seed: u64) -> Self {
        self.initial_delay =
            deterministic_jitter(&self.name, clamp_timer_duration(max_jitter), seed);
        self
    }

    /// Controls whether the first tick fires immediately after `initial_delay` (`true`, default)
    /// or waits an additional `interval` (`false`).
    #[must_use]
    pub const fn with_run_immediately(mut self, run_immediately: bool) -> Self {
        self.run_immediately = run_immediately;
        self
    }

    /// Controls whether returning `Err(e)` stops the loop and propagates `Err(e)` (`true`, default)
    /// or logs a warning and continues ticking until shutdown (`false`).
    #[must_use]
    pub const fn with_stop_on_error(mut self, stop_on_error: bool) -> Self {
        self.stop_on_error = stop_on_error;
        self
    }

    /// Controls whether an in-flight tick future is dropped immediately on shutdown (`true`)
    /// or allowed to complete before exiting the loop (`false`, default).
    #[must_use]
    pub const fn with_cancel_in_flight_on_shutdown(mut self, cancel: bool) -> Self {
        self.cancel_in_flight_on_shutdown = cancel;
        self
    }

    /// Returns the task's diagnostic name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the tick interval.
    #[must_use]
    pub const fn interval(&self) -> Duration {
        self.interval
    }

    /// Returns the configured initial delay / jitter.
    #[must_use]
    pub const fn initial_delay(&self) -> Duration {
        self.initial_delay
    }

    /// Runs the periodic loop until `shutdown` triggers or a tick returns `Err` (when `stop_on_error`).
    pub async fn run<F, Fut, E>(&self, shutdown: ShutdownSignal, job: F) -> Result<(), E>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<(), E>>,
        E: 'static,
    {
        self.run_from_with_diagnostic(
            Instant::now(),
            shutdown,
            job,
            format_any_task_error::<E>,
            None,
        )
        .await
    }

    async fn run_from_with_diagnostic<F, Fut, E>(
        &self,
        started_at: Instant,
        shutdown: ShutdownSignal,
        mut job: F,
        format_err: TaskErrorFormatter<E>,
        redactor: Option<DiagnosticRedactor>,
    ) -> Result<(), E>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<(), E>>,
    {
        if shutdown.is_shutting_down() {
            return Ok(());
        }

        let first_offset = if self.run_immediately {
            self.initial_delay
        } else {
            self.initial_delay.saturating_add(self.interval)
        };
        let first_tick = checked_deadline(started_at, first_offset);
        let mut ticker = interval_at(first_tick, self.interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    tracing::debug!(task = %self.name, "periodic task stopped on shutdown");
                    return Ok(());
                }
                _ = ticker.tick() => {
                    if shutdown.is_shutting_down() {
                        return Ok(());
                    }
                    let outcome = if self.cancel_in_flight_on_shutdown {
                        tokio::select! {
                            biased;
                            () = shutdown.cancelled() => {
                                tracing::debug!(task = %self.name, "periodic task cancelled in-flight on shutdown");
                                return Ok(());
                            }
                            res = job() => res,
                        }
                    } else {
                        job().await
                    };

                    if let Err(err) = outcome {
                        if self.cancel_in_flight_on_shutdown && shutdown.is_shutting_down() {
                            tracing::debug!(task = %self.name, "periodic task error ignored during shutdown");
                            return Ok(());
                        }
                        let diag = format_err(&err, redactor);
                        if self.stop_on_error {
                            tracing::error!(
                                task = %self.name,
                                error = %diag,
                                "periodic task tick failed; stopping"
                            );
                            return Err(err);
                        }
                        tracing::warn!(
                            task = %self.name,
                            error = %diag,
                            "periodic task tick failed; continuing"
                        );
                    }
                }
            }
        }
    }
}

fn deterministic_jitter(name: &str, max_jitter: Duration, seed: u64) -> Duration {
    if max_jitter.is_zero() {
        return Duration::ZERO;
    }
    let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
    for byte in name.bytes() {
        state = state
            .wrapping_mul(0xbf58_476d_1ce4_e5b9)
            .wrapping_add(u64::from(byte));
    }
    state ^= state >> 30;
    state = state.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    state ^= state >> 27;
    state = state.wrapping_mul(0x94d0_49bb_1331_11eb);
    state ^= state >> 31;

    let max_nanos = max_jitter.as_nanos();
    let span = max_nanos.saturating_add(1);
    let offset_nanos = u128::from(state) % span;
    let secs = u64::try_from(offset_nanos / 1_000_000_000).unwrap_or(u64::MAX);
    let subsec_nanos = u32::try_from(offset_nanos % 1_000_000_000).unwrap_or(0);
    Duration::new(secs, subsec_nanos).min(max_jitter)
}

/// Supervises background tasks using a [`JoinSet`] bound to a shared [`Lifecycle`] from birth,
/// with early-exit notification, failure aggregation, and automatic abort-on-drop semantics.
pub struct TaskSupervisor<E: 'static = String> {
    tasks: JoinSet<Result<(), E>>,
    exited_tx: Arc<watch::Sender<bool>>,
    exited_rx: watch::Receiver<bool>,
    lifecycle: Arc<Lifecycle>,
    diagnostic_redactor: Option<DiagnosticRedactor>,
    format_task_error: TaskErrorFormatter<E>,
}

impl<E: 'static> fmt::Debug for TaskSupervisor<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TaskSupervisor")
            .field("tasks_len", &self.tasks.len())
            .field("lifecycle", &self.lifecycle)
            .field("diagnostic_redactor", &self.diagnostic_redactor)
            .finish_non_exhaustive()
    }
}

impl<E: 'static> TaskSupervisor<E> {
    /// Creates an empty [`TaskSupervisor`] bound to `lifecycle` from birth so every spawned task
    /// shares shutdown escalation consistently.
    #[must_use]
    pub fn new(lifecycle: Arc<Lifecycle>) -> Self {
        let (exited_tx, exited_rx) = watch::channel(false);
        Self {
            tasks: JoinSet::new(),
            exited_tx: Arc::new(exited_tx),
            exited_rx,
            lifecycle,
            diagnostic_redactor: None,
            format_task_error: format_any_task_error::<E>,
        }
    }

    /// Attaches an optional [`DiagnosticRedactor`] for fail-closed structured failure logging
    /// across [`Self::spawn_critical`], [`Self::spawn_one_shot_with_policy`],
    /// [`Self::spawn_periodic`], and [`Self::join_all`].
    ///
    /// Automatically unwraps `Box<dyn Error + Send + Sync>`, `Box<dyn Error>`,
    /// `Arc<dyn Error + Send + Sync>`, [`ApplicationError`], [`DataIntegrityError`], and
    /// [`std::io::Error`]. For arbitrary custom `E: std::error::Error`, prefer
    /// [`Self::with_typed_diagnostic_redactor`].
    #[must_use]
    pub const fn with_diagnostic_redactor(mut self, redactor: DiagnosticRedactor) -> Self {
        self.diagnostic_redactor = Some(redactor);
        self
    }

    /// Returns the bound [`Lifecycle`].
    #[must_use]
    pub const fn lifecycle(&self) -> &Arc<Lifecycle> {
        &self.lifecycle
    }

    /// Returns `true` if no tasks are currently tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    /// Returns the number of tracked background tasks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tasks.len()
    }

    /// Returns a future that resolves as soon as a triggering supervised task exits or panics.
    pub fn early_exit(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut rx = self.exited_rx.clone();
        async move {
            if !*rx.borrow() {
                let _ = rx.wait_for(|v| *v).await;
            }
        }
    }

    /// Aborts all remaining supervised tasks immediately.
    pub fn abort_all(&mut self) {
        self.tasks.abort_all();
    }
}

impl<E: Error + 'static> TaskSupervisor<E> {
    /// Attaches a [`DiagnosticRedactor`] for any concrete `E: std::error::Error + 'static` so
    /// [`SafeDiagnostic`] inspects `E` directly on all task failure log paths.
    #[must_use]
    pub const fn with_typed_diagnostic_redactor(mut self, redactor: DiagnosticRedactor) -> Self {
        self.diagnostic_redactor = Some(redactor);
        self.format_task_error = format_typed_error_diagnostic::<E>;
        self
    }
}

struct TaskExitGuard {
    name: String,
    kind: &'static str,
    escalate_on_failure: bool,
    exited_tx: Arc<watch::Sender<bool>>,
    lifecycle: Arc<Lifecycle>,
    completed: bool,
}

impl TaskExitGuard {
    fn trigger_escalation(&self) {
        if self.escalate_on_failure {
            self.lifecycle.begin_shutdown();
            let _ = self.exited_tx.send(true);
        }
    }
}

impl Drop for TaskExitGuard {
    fn drop(&mut self) {
        if !self.completed && std::thread::panicking() {
            tracing::error!(task = %self.name, kind = self.kind, "supervised task panicked");
            self.trigger_escalation();
        }
    }
}

impl<E: Send + 'static> TaskSupervisor<E> {
    /// Spawns a critical long-lived task.
    ///
    /// Any panic, error return, or premature `Ok(())` exit while not shutting down logs
    /// promptly, triggers [`TaskSupervisor::early_exit`], and escalates to
    /// [`Lifecycle::begin_shutdown`] when a lifecycle is attached.
    pub fn spawn_critical<F>(&mut self, name: impl Into<String>, future: F)
    where
        F: Future<Output = Result<(), E>> + Send + 'static,
    {
        let name = name.into();
        let exited_tx = Arc::clone(&self.exited_tx);
        let lifecycle = self.lifecycle.clone();
        let redactor = self.diagnostic_redactor;
        let format_err = self.format_task_error;
        self.tasks.spawn(async move {
            let mut guard = TaskExitGuard {
                name,
                kind: "critical",
                escalate_on_failure: true,
                exited_tx,
                lifecycle,
                completed: false,
            };
            let result = future.await;
            guard.completed = true;
            let shutting_down = guard.lifecycle.signal().is_shutting_down();

            match &result {
                Ok(()) if shutting_down => {
                    tracing::debug!(task = %guard.name, "critical supervised task stopped on shutdown");
                }
                Ok(()) => {
                    tracing::warn!(
                        task = %guard.name,
                        "critical supervised task exited unexpectedly before shutdown"
                    );
                    guard.trigger_escalation();
                }
                Err(err) => {
                    let diag = format_err(err, redactor);
                    tracing::error!(
                        task = %guard.name,
                        error = %diag,
                        "critical supervised task failed"
                    );
                    guard.trigger_escalation();
                }
            }
            result
        });
    }

    /// Spawns a finite one-shot task using [`OneShotFailurePolicy::TriggerEarlyExit`].
    ///
    /// Normal completion (`Ok(())`) does **not** trigger [`TaskSupervisor::early_exit`];
    /// only `Err` or panic triggers escalation.
    pub fn spawn_one_shot<F>(&mut self, name: impl Into<String>, future: F)
    where
        F: Future<Output = Result<(), E>> + Send + 'static,
    {
        self.spawn_one_shot_with_policy(name, OneShotFailurePolicy::TriggerEarlyExit, future);
    }

    /// Spawns a finite one-shot task with an explicit [`OneShotFailurePolicy`].
    pub fn spawn_one_shot_with_policy<F>(
        &mut self,
        name: impl Into<String>,
        policy: OneShotFailurePolicy,
        future: F,
    ) where
        F: Future<Output = Result<(), E>> + Send + 'static,
    {
        let name = name.into();
        let exited_tx = Arc::clone(&self.exited_tx);
        let lifecycle = self.lifecycle.clone();
        let redactor = self.diagnostic_redactor;
        let format_err = self.format_task_error;
        self.tasks.spawn(async move {
            let mut guard = TaskExitGuard {
                name,
                kind: "one-shot",
                escalate_on_failure: matches!(policy, OneShotFailurePolicy::TriggerEarlyExit),
                exited_tx,
                lifecycle,
                completed: false,
            };
            let result = future.await;
            guard.completed = true;

            match result {
                Ok(()) => {
                    tracing::debug!(task = %guard.name, "one-shot supervised task completed");
                    Ok(())
                }
                Err(err) => {
                    let diag = format_err(&err, redactor);
                    tracing::error!(
                        task = %guard.name,
                        error = %diag,
                        "one-shot supervised task failed"
                    );
                    guard.trigger_escalation();
                    match policy {
                        OneShotFailurePolicy::TriggerEarlyExit => Err(err),
                        OneShotFailurePolicy::LogOnly => Ok(()),
                    }
                }
            }
        });
    }

    /// Spawns a [`PeriodicTask`] driven by `shutdown`.
    ///
    /// Clean exit upon `shutdown` returns `Ok(())` without firing [`TaskSupervisor::early_exit`].
    /// Tick errors (when `stop_on_error` is `true`) and panics fire [`TaskSupervisor::early_exit`]
    /// promptly and propagate from [`TaskSupervisor::join_all`].
    pub fn spawn_periodic<F, Fut>(&mut self, task: PeriodicTask, shutdown: ShutdownSignal, job: F)
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), E>> + Send + 'static,
    {
        let exited_tx = Arc::clone(&self.exited_tx);
        let lifecycle = self.lifecycle.clone();
        let name = task.name().to_owned();
        let started_at = Instant::now();
        let redactor = self.diagnostic_redactor;
        let format_err = self.format_task_error;
        self.tasks.spawn(async move {
            let mut guard = TaskExitGuard {
                name,
                kind: "periodic",
                escalate_on_failure: true,
                exited_tx,
                lifecycle,
                completed: false,
            };
            let result = task
                .run_from_with_diagnostic(started_at, shutdown.clone(), job, format_err, redactor)
                .await;
            guard.completed = true;

            match &result {
                Ok(()) if shutdown.is_shutting_down() => {}
                Ok(()) => {
                    tracing::warn!(
                        task = %guard.name,
                        "periodic supervised task exited unexpectedly before shutdown"
                    );
                    guard.trigger_escalation();
                }
                Err(_) => {
                    guard.trigger_escalation();
                }
            }
            result
        });
    }

    /// Waits for all supervised tasks to complete, aggregating every task or join error instead
    /// of silently dropping secondary failures.
    pub async fn join_all(&mut self) -> Result<(), TaskSupervisionError<E>> {
        let mut errors: Vec<TaskSupervisionError<E>> = Vec::new();
        while let Some(joined) = self.tasks.join_next().await {
            match joined {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    errors.push(TaskSupervisionError::Task(err));
                }
                Err(join_err) => {
                    let diag = SafeDiagnostic::new(&join_err, self.diagnostic_redactor);
                    tracing::error!(error = %diag, "supervised background task join error");
                    errors.push(TaskSupervisionError::Join(join_err));
                }
            }
        }
        match errors.len() {
            0 => Ok(()),
            1 => {
                if let Some(single) = errors.into_iter().next() {
                    Err(single)
                } else {
                    Ok(())
                }
            }
            _ => Err(TaskSupervisionError::Multiple(errors)),
        }
    }
}

impl<E: 'static> Drop for TaskSupervisor<E> {
    fn drop(&mut self) {
        self.tasks.abort_all();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::{Notify, oneshot};

    use super::*;

    #[tokio::test]
    async fn spawn_critical_notifies_early_exit_and_propagates_errors() {
        let lifecycle = Arc::new(Lifecycle::default());
        let mut supervisor = TaskSupervisor::<String>::new(Arc::clone(&lifecycle));
        assert!(supervisor.is_empty());

        let early = supervisor.early_exit();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        supervisor.spawn_critical("failing-worker", async move {
            let _ = release_rx.await;
            Err("worker crashed".to_owned())
        });
        assert_eq!(supervisor.len(), 1);

        let _ = release_tx.send(());
        early.await;
        assert!(
            lifecycle.is_shutting_down(),
            "error in critical task must escalate to lifecycle immediately"
        );

        let err = supervisor.join_all().await.expect_err("task failed");
        assert!(matches!(err, TaskSupervisionError::Task(ref msg) if msg == "worker crashed"));
    }

    #[tokio::test]
    async fn spawn_one_shot_ok_does_not_trigger_early_exit_while_err_and_panic_do() {
        let lifecycle = Arc::new(Lifecycle::default());
        let mut supervisor = TaskSupervisor::<String>::new(Arc::clone(&lifecycle));
        let early = supervisor.early_exit();
        tokio::pin!(early);

        let (done_tx, done_rx) = oneshot::channel::<()>();
        supervisor.spawn_one_shot("warmup", async move {
            let _ = done_tx.send(());
            Ok(())
        });

        done_rx.await.expect("one-shot completed");
        tokio::task::yield_now().await;
        assert!(
            !lifecycle.signal().is_shutting_down(),
            "healthy one-shot must not trigger shutdown"
        );
        // Poll early_exit once without blocking to verify it has NOT fired.
        let mut fired = false;
        tokio::select! {
            biased;
            () = &mut early => { fired = true; }
            () = tokio::task::yield_now() => {}
        }
        assert!(!fired, "healthy one-shot must not trigger early_exit");

        // LogOnly error does not fire early_exit or fail join_all.
        let (log_only_tx, log_only_rx) = oneshot::channel::<()>();
        supervisor.spawn_one_shot_with_policy(
            "best-effort",
            OneShotFailurePolicy::LogOnly,
            async move {
                let _ = log_only_tx.send(());
                Err("non-fatal".to_owned())
            },
        );
        log_only_rx.await.expect("log-only ran");
        tokio::task::yield_now().await;
        assert!(!lifecycle.signal().is_shutting_down());

        supervisor.join_all().await.expect("no fatal errors");

        // Failing one-shot triggers early_exit + shutdown + join_all error.
        let lifecycle2 = Arc::new(Lifecycle::default());
        let mut supervisor2 = TaskSupervisor::<String>::new(Arc::clone(&lifecycle2));
        let early2 = supervisor2.early_exit();
        supervisor2.spawn_one_shot("migration", async { Err("schema mismatch".to_owned()) });
        early2.await;
        assert!(lifecycle2.signal().is_shutting_down());
        let err = supervisor2.join_all().await.expect_err("must propagate");
        assert!(matches!(err, TaskSupervisionError::Task(ref m) if m == "schema mismatch"));

        // Panicking one-shot triggers early_exit + shutdown + join_all JoinError.
        let lifecycle3 = Arc::new(Lifecycle::default());
        let mut supervisor3 = TaskSupervisor::<String>::new(Arc::clone(&lifecycle3));
        let early3 = supervisor3.early_exit();
        supervisor3.spawn_one_shot("panicking-migration", async {
            panic!("one-shot boom");
        });
        early3.await;
        assert!(lifecycle3.is_shutting_down());
        let err = supervisor3
            .join_all()
            .await
            .expect_err("must propagate panic");
        assert!(matches!(err, TaskSupervisionError::Join(ref je) if je.is_panic()));
    }

    #[tokio::test]
    async fn spawn_critical_reports_panic_and_unexpected_exit_promptly() {
        let lifecycle = Arc::new(Lifecycle::default());
        let mut supervisor = TaskSupervisor::<String>::new(Arc::clone(&lifecycle));
        let early = supervisor.early_exit();
        let peer_shutdown = lifecycle.signal();

        // Keep a sibling task running until shutdown so we prove early_exit fires BEFORE join_all.
        let sibling_done = Arc::new(Notify::new());
        let sibling_done_clone = Arc::clone(&sibling_done);
        supervisor.spawn_critical("sibling", async move {
            peer_shutdown.cancelled().await;
            sibling_done_clone.notify_one();
            Ok(())
        });

        let (trigger_tx, trigger_rx) = oneshot::channel::<()>();
        supervisor.spawn_critical("panicking-worker", async move {
            let _ = trigger_rx.await;
            panic!("boom");
        });

        let _ = trigger_tx.send(());
        early.await;
        assert!(
            lifecycle.signal().is_shutting_down(),
            "panic in critical task must escalate to lifecycle immediately"
        );
        sibling_done.notified().await;

        let err = supervisor.join_all().await.expect_err("must report panic");
        assert!(matches!(err, TaskSupervisionError::Join(ref je) if je.is_panic()));
    }

    #[tokio::test]
    async fn spawn_critical_premature_ok_triggers_early_exit_but_shutdown_ok_does_not() {
        let lifecycle = Arc::new(Lifecycle::default());
        let mut supervisor = TaskSupervisor::<String>::new(Arc::clone(&lifecycle));
        let early = supervisor.early_exit();

        supervisor.spawn_critical("premature", async { Ok(()) });
        early.await;
        assert!(lifecycle.is_shutting_down());
        supervisor.join_all().await.expect("Ok exit has no error");

        // Exiting Ok(()) after lifecycle shutdown must NOT trigger early_exit.
        let lifecycle2 = Arc::new(Lifecycle::default());
        let mut supervisor2 = TaskSupervisor::<String>::new(Arc::clone(&lifecycle2));
        let early2 = supervisor2.early_exit();
        tokio::pin!(early2);

        let shutdown = lifecycle2.signal();
        let (done_tx, done_rx) = oneshot::channel::<()>();
        supervisor2.spawn_critical("graceful", async move {
            shutdown.cancelled().await;
            let _ = done_tx.send(());
            Ok(())
        });

        lifecycle2.begin_shutdown();
        done_rx.await.expect("graceful critical task ran");
        supervisor2.join_all().await.expect("graceful ok");

        let mut fired = false;
        tokio::select! {
            biased;
            () = &mut early2 => { fired = true; }
            () = tokio::task::yield_now() => {}
        }
        assert!(
            !fired,
            "critical task exiting cleanly after shutdown must not fire early_exit"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn periodic_task_respects_initial_jitter_skip_non_overlap_and_shutdown() {
        let lifecycle = Arc::new(Lifecycle::default());
        let mut supervisor = TaskSupervisor::<String>::new(Arc::clone(&lifecycle));

        let ticks = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));

        let (t1_start_tx, t1_start_rx) = oneshot::channel::<()>();
        let (t2_done_tx, t2_done_rx) = oneshot::channel::<()>();
        let (t3_done_tx, t3_done_rx) = oneshot::channel::<()>();
        let t1_start_tx = Arc::new(std::sync::Mutex::new(Some(t1_start_tx)));
        let t2_done_tx = Arc::new(std::sync::Mutex::new(Some(t2_done_tx)));
        let t3_done_tx = Arc::new(std::sync::Mutex::new(Some(t3_done_tx)));

        let task = PeriodicTask::new("sync-job", Duration::from_secs(10))
            .with_initial_jitter(Duration::from_secs(5), 42);
        let delay = task.initial_delay();
        assert!(delay <= Duration::from_secs(5));
        assert!(delay > Duration::ZERO);

        let ticks_c = Arc::clone(&ticks);
        let active_c = Arc::clone(&active);
        let max_active_c = Arc::clone(&max_active);

        supervisor.spawn_periodic(task, lifecycle.signal(), move || {
            let ticks = Arc::clone(&ticks_c);
            let active = Arc::clone(&active_c);
            let max_active = Arc::clone(&max_active_c);
            let t1_start_tx = Arc::clone(&t1_start_tx);
            let t2_done_tx = Arc::clone(&t2_done_tx);
            let t3_done_tx = Arc::clone(&t3_done_tx);
            async move {
                let cur = active.fetch_add(1, Ordering::AcqRel) + 1;
                max_active.fetch_max(cur, Ordering::AcqRel);
                let n = ticks.fetch_add(1, Ordering::AcqRel) + 1;
                if n == 1 {
                    if let Some(tx) = t1_start_tx.lock().expect("lock").take() {
                        let _ = tx.send(());
                    }
                    // Take 35s (> 3 intervals) to exercise MissedTickBehavior::Skip & non-overlap.
                    tokio::time::sleep(Duration::from_secs(35)).await;
                }
                active.fetch_sub(1, Ordering::AcqRel);
                if n == 2
                    && let Some(tx) = t2_done_tx.lock().expect("lock").take()
                {
                    let _ = tx.send(());
                }
                if n == 3
                    && let Some(tx) = t3_done_tx.lock().expect("lock").take()
                {
                    let _ = tx.send(());
                }
                Ok(())
            }
        });

        // Let the spawned periodic task poll once to register its timer at t = 0.
        tokio::task::yield_now().await;

        // Before initial jitter elapses, 0 ticks have run.
        let safe_before = delay.saturating_sub(Duration::from_millis(5));
        tokio::time::advance(safe_before).await;
        tokio::task::yield_now().await;
        assert_eq!(ticks.load(Ordering::Acquire), 0);

        // Advance past `delay` (with margin for Tokio's 1ms timer wheel): tick 1 starts.
        tokio::time::advance(Duration::from_millis(10)).await;
        t1_start_rx.await.expect("tick 1 started");
        assert_eq!(ticks.load(Ordering::Acquire), 1);

        // Advance past 35s: tick 1 finishes; MissedTickBehavior::Skip runs one overdue tick (tick 2)
        // instead of bursting 3 missed ticks, and never overlaps executions.
        tokio::time::advance(Duration::from_secs(35) + Duration::from_millis(5)).await;
        t2_done_rx.await.expect("tick 2 completed");
        tokio::task::yield_now().await;
        assert_eq!(ticks.load(Ordering::Acquire), 2);
        assert_eq!(max_active.load(Ordering::Acquire), 1);

        // Next scheduled tick is aligned to 40s after `delay` (~4.99s remaining).
        tokio::time::advance(Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
        assert_eq!(ticks.load(Ordering::Acquire), 2);

        tokio::time::advance(Duration::from_secs(3)).await;
        t3_done_rx.await.expect("tick 3 completed");
        assert_eq!(ticks.load(Ordering::Acquire), 3);

        // Shut down cleanly: no extra ticks, join_all returns Ok(()).
        lifecycle.begin_shutdown();
        tokio::time::advance(Duration::from_secs(30)).await;
        supervisor
            .join_all()
            .await
            .expect("periodic task exits cleanly on shutdown");
        assert_eq!(ticks.load(Ordering::Acquire), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn periodic_task_supports_continue_on_error_cancel_in_flight_and_panic_escalation() {
        // 1. stop_on_error(false) + run_immediately(false) continues after Err and cancels in-flight on shutdown.
        let lifecycle = Arc::new(Lifecycle::default());
        let mut supervisor = TaskSupervisor::<String>::new(Arc::clone(&lifecycle));
        let count = Arc::new(AtomicUsize::new(0));
        let count_c = Arc::clone(&count);
        let (in_flight_tx, in_flight_rx) = oneshot::channel::<()>();
        let in_flight_tx = Arc::new(std::sync::Mutex::new(Some(in_flight_tx)));

        let task = PeriodicTask::new("resilient-job", Duration::from_secs(5))
            .with_run_immediately(false)
            .with_stop_on_error(false)
            .with_cancel_in_flight_on_shutdown(true);

        supervisor.spawn_periodic(task, lifecycle.signal(), move || {
            let count = Arc::clone(&count_c);
            let in_flight_tx = Arc::clone(&in_flight_tx);
            async move {
                let n = count.fetch_add(1, Ordering::AcqRel) + 1;
                if n == 1 {
                    return Err("transient blip".to_owned());
                }
                if n == 2 {
                    if let Some(tx) = in_flight_tx.lock().expect("lock").take() {
                        let _ = tx.send(());
                    }
                    std::future::pending::<()>().await;
                }
                Ok(())
            }
        });

        // run_immediately(false) waits full 5s before tick 1.
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(4)).await;
        assert_eq!(count.load(Ordering::Acquire), 0);

        // Tick 1 fails, loop continues; tick 2 enters pending future at t = 10s.
        tokio::time::advance(Duration::from_secs(6) + Duration::from_millis(5)).await;
        in_flight_rx.await.expect("tick 2 entered in-flight");
        assert_eq!(count.load(Ordering::Acquire), 2);
        assert!(!lifecycle.is_shutting_down());

        // Shutdown cancels in-flight tick 2 immediately and exits cleanly.
        lifecycle.begin_shutdown();
        supervisor
            .join_all()
            .await
            .expect("cancelled in-flight periodic task exits cleanly");

        // 2. Panic inside periodic job triggers early_exit + lifecycle shutdown immediately.
        let lifecycle2 = Arc::new(Lifecycle::default());
        let mut supervisor2 = TaskSupervisor::<String>::new(Arc::clone(&lifecycle2));
        let early2 = supervisor2.early_exit();
        supervisor2.spawn_periodic(
            PeriodicTask::new("panicking-job", Duration::from_secs(5)),
            lifecycle2.signal(),
            || async {
                panic!("periodic panic");
                #[expect(
                    unreachable_code,
                    reason = "test intentionally panics inside periodic job"
                )]
                Ok(())
            },
        );
        early2.await;
        assert!(lifecycle2.is_shutting_down());
        let err = supervisor2.join_all().await.expect_err("panic propagates");
        assert!(matches!(err, TaskSupervisionError::Join(ref je) if je.is_panic()));
    }

    #[tokio::test(start_paused = true)]
    async fn periodic_task_propagates_error_and_triggers_early_exit() {
        let lifecycle = Arc::new(Lifecycle::default());
        let mut supervisor = TaskSupervisor::<String>::new(Arc::clone(&lifecycle));
        let early = supervisor.early_exit();

        let count = Arc::new(AtomicUsize::new(0));
        let count_c = Arc::clone(&count);
        supervisor.spawn_periodic(
            PeriodicTask::new("failing-job", Duration::from_secs(5)),
            lifecycle.signal(),
            move || {
                let count = Arc::clone(&count_c);
                async move {
                    if count.fetch_add(1, Ordering::AcqRel) == 1 {
                        Err("upstream failed".to_owned())
                    } else {
                        Ok(())
                    }
                }
            },
        );

        tokio::time::advance(Duration::from_secs(5)).await;
        early.await;
        assert!(lifecycle.signal().is_shutting_down());

        let err = supervisor
            .join_all()
            .await
            .expect_err("periodic error must propagate");
        assert!(matches!(err, TaskSupervisionError::Task(ref m) if m == "upstream failed"));
    }

    #[tokio::test(start_paused = true)]
    async fn periodic_task_clamps_zero_and_extreme_durations_without_panicking() {
        let lifecycle = Arc::new(Lifecycle::default());
        let mut supervisor = TaskSupervisor::<String>::new(Arc::clone(&lifecycle));

        let zero_task = PeriodicTask::new("zero-interval", Duration::ZERO)
            .with_run_immediately(false)
            .with_cancel_in_flight_on_shutdown(true);
        assert_eq!(zero_task.interval(), Duration::from_nanos(1));

        let huge_task = PeriodicTask::new("huge-interval", Duration::MAX)
            .with_initial_delay(Duration::MAX)
            .with_run_immediately(false)
            .with_cancel_in_flight_on_shutdown(true);
        assert_eq!(huge_task.interval(), MAX_TIMER_DURATION);
        assert_eq!(huge_task.initial_delay(), MAX_TIMER_DURATION);

        supervisor.spawn_periodic(huge_task, lifecycle.signal(), || async { Ok(()) });
        tokio::task::yield_now().await;
        lifecycle.begin_shutdown();
        supervisor
            .join_all()
            .await
            .expect("extreme periodic task exits cleanly on shutdown");
    }

    #[tokio::test]
    async fn join_all_aggregates_all_task_failures() {
        let lifecycle = Arc::new(Lifecycle::default());
        let mut supervisor = TaskSupervisor::<String>::new(Arc::clone(&lifecycle));
        supervisor.spawn_one_shot("fail-1", async { Err("err-1".to_owned()) });
        supervisor.spawn_one_shot("fail-2", async { Err("err-2".to_owned()) });
        let err = supervisor.join_all().await.expect_err("multiple errors");
        assert_eq!(err.failure_count(), 2);
        assert!(matches!(err, TaskSupervisionError::Multiple(ref errs) if errs.len() == 2));
    }

    #[tokio::test]
    async fn diagnostic_redactor_formats_task_failure_logs_for_all_spawn_classes() {
        use std::sync::Mutex;

        static CAPTURED: Mutex<Vec<String>> = Mutex::new(Vec::new());

        #[derive(Debug, thiserror::Error)]
        #[error("raw secret: {secret}")]
        struct SecretWorkerError {
            code: &'static str,
            secret: &'static str,
        }

        fn redact_worker_err(err: &(dyn Error + 'static)) -> Option<String> {
            let worker = err.downcast_ref::<SecretWorkerError>()?;
            let redacted = format!("worker_code={}", worker.code);
            CAPTURED.lock().expect("lock").push(redacted.clone());
            Some(redacted)
        }

        let redactor = DiagnosticRedactor::new(redact_worker_err);

        // Verify direct formatting across concrete Error, BoxError, ApplicationError, and String.
        type BoxErr = Box<dyn Error + Send + Sync + 'static>;
        let sample_boxed: BoxErr = Box::new(SecretWorkerError {
            code: "E_DIRECT",
            secret: "super-secret-direct",
        });
        let direct_diag = format_any_task_error(&sample_boxed, Some(redactor));
        assert_eq!(direct_diag, "worker_code=E_DIRECT");
        assert!(!direct_diag.contains("super-secret"));

        let app_err = ApplicationError::internal("INTERNAL_ERROR", "Internal Server Error")
            .with_source(SecretWorkerError {
                code: "E_APP",
                secret: "super-secret-app",
            });
        assert_eq!(
            format_any_task_error(&app_err, Some(redactor)),
            "worker_code=E_APP"
        );
        assert_eq!(
            format_any_task_error(&"raw-secret-string".to_owned(), Some(redactor)),
            crate::error::DEFAULT_SAFE_DIAGNOSTIC_FALLBACK
        );

        CAPTURED.lock().expect("lock").clear();

        // 1. Concrete error type across critical and one-shot tasks.
        let lifecycle = Arc::new(Lifecycle::default());
        let mut supervisor = TaskSupervisor::<SecretWorkerError>::new(Arc::clone(&lifecycle))
            .with_typed_diagnostic_redactor(redactor);

        supervisor.spawn_one_shot_with_policy(
            "oneshot-task",
            OneShotFailurePolicy::LogOnly,
            async {
                Err(SecretWorkerError {
                    code: "E_ONESHOT",
                    secret: "super-secret-oneshot",
                })
            },
        );
        supervisor.spawn_critical("critical-task", async {
            Err(SecretWorkerError {
                code: "E_CRITICAL",
                secret: "super-secret-critical",
            })
        });
        let _ = supervisor.join_all().await;

        // 2. Type-erased Box<dyn Error + Send + Sync> (matching RuntimeScope::supervisor::<BoxError>()).
        let lifecycle2 = Arc::new(Lifecycle::default());
        let mut boxed_sup = TaskSupervisor::<BoxErr>::new(Arc::clone(&lifecycle2))
            .with_diagnostic_redactor(redactor);
        let tick_count = Arc::new(AtomicUsize::new(0));
        let tick_count_c = Arc::clone(&tick_count);
        let lifecycle2_c = Arc::clone(&lifecycle2);
        boxed_sup.spawn_periodic(
            PeriodicTask::new("periodic-continue", Duration::from_millis(1))
                .with_stop_on_error(false),
            lifecycle2.signal(),
            move || {
                let n = tick_count_c.fetch_add(1, Ordering::AcqRel);
                let lc = Arc::clone(&lifecycle2_c);
                async move {
                    if n == 0 {
                        return Err(Box::new(SecretWorkerError {
                            code: "E_PERIODIC_WARN",
                            secret: "super-secret-periodic-warn",
                        }) as BoxErr);
                    }
                    lc.begin_shutdown();
                    Ok(())
                }
            },
        );
        let _ = boxed_sup.join_all().await;

        let lifecycle3 = Arc::new(Lifecycle::default());
        let mut boxed_sup3 = TaskSupervisor::<BoxErr>::new(Arc::clone(&lifecycle3))
            .with_diagnostic_redactor(redactor);
        boxed_sup3.spawn_periodic(
            PeriodicTask::new("periodic-stop", Duration::from_millis(5)),
            lifecycle3.signal(),
            || async {
                Err(Box::new(SecretWorkerError {
                    code: "E_PERIODIC_STOP",
                    secret: "super-secret-periodic-stop",
                }) as BoxErr)
            },
        );
        let _ = boxed_sup3.join_all().await;

        let recorded = CAPTURED.lock().expect("lock").clone();
        for expected in [
            "worker_code=E_ONESHOT",
            "worker_code=E_CRITICAL",
            "worker_code=E_PERIODIC_WARN",
            "worker_code=E_PERIODIC_STOP",
        ] {
            assert!(
                recorded.iter().any(|entry| entry == expected),
                "missing redacted diagnostic `{expected}` in {recorded:?}"
            );
        }
        for entry in &recorded {
            assert!(
                !entry.contains("super-secret"),
                "raw secret leaked into diagnostic: {entry}"
            );
        }
    }
}
