//! Concurrent cooperative async outbox worker with `Semaphore` slot-bounded claiming, `JoinSet`
//! per-job independent lease-renewal heartbeats, immediate abort on lease loss, intra-process
//! [`OutboxWakeup`] notification, and read-only idle probing (`has_due_jobs`).

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use svrkit_core::config::{ConfigIssues, ValidateConfig};
use svrkit_core::runtime::{EpochClock, ShutdownSignal, clamp_timer_duration};
use svrkit_core::{Clock as _, DiagnosticRedactor, EpochMs, RetryClass, SafeDiagnostic};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;

use crate::shared::outbox::model::{
    OutboxBatchSummary, OutboxDispatchOutcome, OutboxFailureAction, OutboxJob, OutboxRetryPolicy,
    OutboxValidationError, validate_outbox_owner,
};

/// Default per-job execution timeout enforced by [`OutboxWorker`] (`60s`).
pub const DEFAULT_OUTBOX_JOB_TIMEOUT: Duration = Duration::from_secs(60);

/// Intra-process wakeup signal that allows producers to wake a sleeping [`OutboxWorker`] with
/// near-zero latency immediately after `tx.commit().await?`.
#[derive(Debug, Clone, Default)]
pub struct OutboxWakeup {
    notify: Arc<Notify>,
}

impl OutboxWakeup {
    /// Creates a new [`OutboxWakeup`] handle shared between enqueue callers and [`OutboxWorker`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Signals waiting workers that new due outbox jobs are available.
    pub fn notify(&self) {
        self.notify.notify_one();
    }

    async fn notified(&self) {
        self.notify.notified().await;
    }
}

/// Configuration for [`OutboxWorker`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxWorkerConfig {
    /// Worker owner identifier stamped onto claimed outbox leases.
    pub worker_id: String,
    /// Maximum number of jobs claimed per poll (`>= 1`, clamped at runtime).
    pub batch_size: usize,
    /// Maximum number of jobs executing concurrently (`>= 1`, clamped at runtime).
    pub max_concurrency: usize,
    /// Idle poll interval when no wakeup arrives (clamped to `>= 1ms` at runtime).
    pub poll_interval: Duration,
    /// Maximum per-job execution wall timeout (clamped to `>= 1ms` at runtime).
    pub job_timeout: Duration,
    /// Retry/backoff/lease policy for failed jobs.
    pub retry_policy: OutboxRetryPolicy,
}

impl Default for OutboxWorkerConfig {
    fn default() -> Self {
        Self {
            worker_id: "outbox-worker".to_owned(),
            batch_size: 16,
            max_concurrency: 16,
            poll_interval: Duration::from_secs(1),
            job_timeout: DEFAULT_OUTBOX_JOB_TIMEOUT,
            retry_policy: OutboxRetryPolicy::default(),
        }
    }
}

impl OutboxWorkerConfig {
    /// Creates a validated worker configuration with sensible defaults (`batch_size = 16`,
    /// `max_concurrency = 16`, `poll_interval = 1s`, `job_timeout = 60s`).
    pub fn try_new(worker_id: impl Into<String>) -> Result<Self, OutboxValidationError> {
        let worker_id = worker_id.into();
        validate_outbox_owner(&worker_id)?;
        Ok(Self {
            worker_id,
            ..Self::default()
        })
    }

    /// Validates `worker_id`.
    pub fn validate(&self) -> Result<(), OutboxValidationError> {
        validate_outbox_owner(&self.worker_id).map(|_| ())
    }

    fn normalized(mut self) -> Self {
        self.batch_size = self.batch_size.max(1);
        self.max_concurrency = self.max_concurrency.max(1);
        self.poll_interval = clamp_timer_duration(self.poll_interval.max(Duration::from_millis(1)));
        self.job_timeout = clamp_timer_duration(self.job_timeout.max(Duration::from_millis(1)));
        self
    }
}

impl ValidateConfig for OutboxWorkerConfig {
    fn validate(&self, issues: &mut ConfigIssues) {
        if let Err(err) = validate_outbox_owner(&self.worker_id) {
            issues.push("outbox.worker_id", err.to_string());
        }
        if self.batch_size == 0 {
            issues.push("outbox.batch_size", "batch_size must be at least 1");
        }
        if self.max_concurrency == 0 {
            issues.push(
                "outbox.max_concurrency",
                "max_concurrency must be at least 1",
            );
        }
        if self.poll_interval.is_zero() {
            issues.push(
                "outbox.poll_interval",
                "poll_interval must be greater than zero",
            );
        }
        if self.job_timeout.is_zero() {
            issues.push(
                "outbox.job_timeout",
                "job_timeout must be greater than zero",
            );
        }
    }
}

/// Zero-allocation RPITIT storage contract consumed by [`OutboxWorker`].
pub trait OutboxStore: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    /// Lightweight optional pre-check indicating whether at least one due or lease-expired job
    /// exists as of `now`.
    ///
    /// SQLite adapters override this using the concurrent read-only reader pool so idle poll
    /// ticks never contend on `BEGIN IMMEDIATE` write locks. Defaults to `Ok(true)`.
    fn has_due_jobs(&self, now: EpochMs) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        let _ = now;
        async { Ok(true) }
    }

    fn claim_batch(
        &self,
        owner: &str,
        limit: usize,
        lease_duration: Duration,
        now: EpochMs,
    ) -> impl Future<Output = Result<Vec<OutboxJob>, Self::Error>> + Send;

    fn ack(
        &self,
        job_id: &str,
        owner: &str,
        now: EpochMs,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send;

    fn fail(
        &self,
        job_id: &str,
        owner: &str,
        reason: &str,
        retry_class: RetryClass,
        policy: OutboxRetryPolicy,
        now: EpochMs,
    ) -> impl Future<Output = Result<OutboxFailureAction, Self::Error>> + Send;

    /// Extends the lease on an in-flight job owned by `owner` by `lease_duration` from `now`.
    ///
    /// Returns `Ok(true)` when the lease was renewed or `Ok(false)` when ownership was lost.
    fn renew_lease(
        &self,
        job_id: &str,
        owner: &str,
        lease_duration: Duration,
        now: EpochMs,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        let _ = (job_id, owner, lease_duration, now);
        async { Ok(true) }
    }
}

impl<T: OutboxStore + ?Sized> OutboxStore for Arc<T> {
    type Error = T::Error;

    fn has_due_jobs(&self, now: EpochMs) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        (**self).has_due_jobs(now)
    }

    fn claim_batch(
        &self,
        owner: &str,
        limit: usize,
        lease_duration: Duration,
        now: EpochMs,
    ) -> impl Future<Output = Result<Vec<OutboxJob>, Self::Error>> + Send {
        (**self).claim_batch(owner, limit, lease_duration, now)
    }

    fn ack(
        &self,
        job_id: &str,
        owner: &str,
        now: EpochMs,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        (**self).ack(job_id, owner, now)
    }

    fn fail(
        &self,
        job_id: &str,
        owner: &str,
        reason: &str,
        retry_class: RetryClass,
        policy: OutboxRetryPolicy,
        now: EpochMs,
    ) -> impl Future<Output = Result<OutboxFailureAction, Self::Error>> + Send {
        (**self).fail(job_id, owner, reason, retry_class, policy, now)
    }

    fn renew_lease(
        &self,
        job_id: &str,
        owner: &str,
        lease_duration: Duration,
        now: EpochMs,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        (**self).renew_lease(job_id, owner, lease_duration, now)
    }
}

enum JobExecutionOutcome {
    Completed(OutboxDispatchOutcome),
    LeaseLost,
}

enum JobRecordResult {
    Acked,
    Retried,
    DeadLettered,
    LeaseLost,
}

/// Concurrent cooperative outbox worker that claims only up to available concurrency slots,
/// dispatches jobs concurrently via `JoinSet`, runs independent lease-renewal heartbeats per
/// in-flight job, immediately aborts a job future if its lease is lost, and supports zero-latency
/// intra-process [`OutboxWakeup`] signals.
pub struct OutboxWorker<S, H> {
    store: Arc<S>,
    handler: Arc<H>,
    clock: EpochClock,
    config: OutboxWorkerConfig,
    diagnostic_redactor: Option<DiagnosticRedactor>,
    wakeup: Option<OutboxWakeup>,
}

impl<S, H> OutboxWorker<S, H> {
    #[must_use]
    pub fn new(store: S, handler: H, clock: EpochClock, config: OutboxWorkerConfig) -> Self {
        Self {
            store: Arc::new(store),
            handler: Arc::new(handler),
            clock,
            config: config.normalized(),
            diagnostic_redactor: None,
            wakeup: None,
        }
    }

    /// Attaches an optional [`DiagnosticRedactor`] used when logging redacted store errors.
    #[must_use]
    pub const fn with_diagnostic_redactor(mut self, redactor: DiagnosticRedactor) -> Self {
        self.diagnostic_redactor = Some(redactor);
        self
    }

    /// Attaches an intra-process [`OutboxWakeup`] handle for immediate post-commit wakeups.
    #[must_use]
    pub fn with_wakeup(mut self, wakeup: OutboxWakeup) -> Self {
        self.wakeup = Some(wakeup);
        self
    }

    #[must_use]
    pub const fn config(&self) -> &OutboxWorkerConfig {
        &self.config
    }
}

impl<S, H, Fut> OutboxWorker<S, H>
where
    S: OutboxStore + 'static,
    H: Fn(OutboxJob) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = OutboxDispatchOutcome> + Send + 'static,
{
    /// Claims and concurrently processes at most one batch of due outbox jobs (capped by
    /// `min(batch_size, max_concurrency)`).
    pub async fn run_once(&self) -> Result<OutboxBatchSummary, S::Error> {
        self.run_once_with_shutdown(None).await
    }

    /// Claims and concurrently processes at most one batch of due outbox jobs, skipping claim if
    /// `shutdown` is active or `has_due_jobs` reports no due work.
    pub async fn run_once_with_shutdown(
        &self,
        shutdown: Option<&ShutdownSignal>,
    ) -> Result<OutboxBatchSummary, S::Error> {
        if shutdown.is_some_and(ShutdownSignal::is_shutting_down) {
            return Ok(OutboxBatchSummary::default());
        }

        let now = self.clock.now_ms();
        if !self.store.has_due_jobs(now).await? {
            return Ok(OutboxBatchSummary::default());
        }

        let claim_limit = self.config.batch_size.min(self.config.max_concurrency);
        let jobs = self
            .store
            .claim_batch(
                &self.config.worker_id,
                claim_limit,
                self.config.retry_policy.lease_duration(),
                now,
            )
            .await?;

        let mut summary = OutboxBatchSummary {
            claimed: jobs.len(),
            ..OutboxBatchSummary::default()
        };
        if jobs.is_empty() {
            return Ok(summary);
        }

        let mut in_flight: JoinSet<Result<JobRecordResult, S::Error>> = JoinSet::new();
        for job in jobs {
            let store = Arc::clone(&self.store);
            let handler = Arc::clone(&self.handler);
            let clock = self.clock.clone();
            let config = self.config.clone();
            let redactor = self.diagnostic_redactor;
            in_flight.spawn(async move {
                process_single_job(store, handler, clock, config, redactor, job).await
            });
        }

        let mut first_err: Option<S::Error> = None;
        while let Some(joined) = in_flight.join_next().await {
            match joined {
                Ok(Ok(outcome)) => record_summary(&mut summary, outcome),
                Ok(Err(err)) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Err(join_err) => {
                    tracing::error!(
                        worker_id = %self.config.worker_id,
                        error = %join_err,
                        "outbox job task panicked or was aborted"
                    );
                }
            }
        }

        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(summary)
    }

    /// Runs the concurrent polling & wakeup loop until `shutdown` triggers, claiming only up to
    /// currently available `max_concurrency` slots and draining already in-flight jobs before
    /// returning.
    pub async fn run_until_shutdown(&self, shutdown: ShutdownSignal) {
        let semaphore = Arc::new(Semaphore::new(self.config.max_concurrency));
        let mut in_flight: JoinSet<Result<JobRecordResult, S::Error>> = JoinSet::new();

        while !shutdown.is_shutting_down() {
            // Reap any already-completed jobs so permits are freed immediately.
            while let Some(joined) = in_flight.try_join_next() {
                self.log_task_result(joined);
            }

            let available = semaphore.available_permits();
            if available == 0 {
                // Concurrency saturated: wait for any in-flight job to complete or shutdown.
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    Some(joined) = in_flight.join_next() => {
                        self.log_task_result(joined);
                    }
                }
                continue;
            }

            let now = self.clock.now_ms();
            let has_due = match self.store.has_due_jobs(now).await {
                Ok(due) => due,
                Err(err) => {
                    self.log_poll_error(&err);
                    false
                }
            };

            let mut claimed_count = 0_usize;
            let claim_limit = available.min(self.config.batch_size);
            if has_due && !shutdown.is_shutting_down() {
                match self
                    .store
                    .claim_batch(
                        &self.config.worker_id,
                        claim_limit,
                        self.config.retry_policy.lease_duration(),
                        now,
                    )
                    .await
                {
                    Ok(jobs) => {
                        claimed_count = jobs.len();
                        for job in jobs {
                            let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                                break;
                            };
                            let store = Arc::clone(&self.store);
                            let handler = Arc::clone(&self.handler);
                            let clock = self.clock.clone();
                            let config = self.config.clone();
                            let redactor = self.diagnostic_redactor;
                            in_flight.spawn(async move {
                                let _permit = permit;
                                process_single_job(store, handler, clock, config, redactor, job)
                                    .await
                            });
                        }
                    }
                    Err(err) => {
                        self.log_poll_error(&err);
                    }
                }
            }

            if claimed_count >= claim_limit
                && semaphore.available_permits() > 0
                && !shutdown.is_shutting_down()
            {
                tokio::task::yield_now().await;
                continue;
            }

            // Wait for shutdown, wakeup, a completed job (freeing slots), or poll_interval.
            let sleep = tokio::time::sleep(self.config.poll_interval);
            tokio::pin!(sleep);
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                () = wait_wakeup(self.wakeup.as_ref()) => {}
                Some(joined) = in_flight.join_next(), if !in_flight.is_empty() => {
                    self.log_task_result(joined);
                }
                () = &mut sleep => {}
            }
        }

        // Drain already in-flight jobs cleanly before returning.
        while let Some(joined) = in_flight.join_next().await {
            self.log_task_result(joined);
        }
    }

    fn log_poll_error(&self, err: &S::Error) {
        let diagnostic = SafeDiagnostic::new(err, self.diagnostic_redactor);
        tracing::error!(
            worker_id = %self.config.worker_id,
            error = %diagnostic,
            "outbox worker poll iteration failed"
        );
    }

    fn log_task_result(
        &self,
        joined: Result<Result<JobRecordResult, S::Error>, tokio::task::JoinError>,
    ) {
        match joined {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                let diagnostic = SafeDiagnostic::new(&err, self.diagnostic_redactor);
                tracing::error!(
                    worker_id = %self.config.worker_id,
                    error = %diagnostic,
                    "outbox job state persistence failed"
                );
            }
            Err(join_err) => {
                tracing::error!(
                    worker_id = %self.config.worker_id,
                    error = %join_err,
                    "outbox job task panicked or was aborted"
                );
            }
        }
    }
}

async fn wait_wakeup(wakeup: Option<&OutboxWakeup>) {
    match wakeup {
        Some(w) => w.notified().await,
        None => std::future::pending::<()>().await,
    }
}

const fn record_summary(summary: &mut OutboxBatchSummary, outcome: JobRecordResult) {
    match outcome {
        JobRecordResult::Acked => summary.acked += 1,
        JobRecordResult::Retried => summary.retried += 1,
        JobRecordResult::DeadLettered => summary.dead_lettered += 1,
        JobRecordResult::LeaseLost => summary.lease_lost += 1,
    }
}

async fn process_single_job<S, H, Fut>(
    store: Arc<S>,
    handler: Arc<H>,
    clock: EpochClock,
    config: OutboxWorkerConfig,
    redactor: Option<DiagnosticRedactor>,
    job: OutboxJob,
) -> Result<JobRecordResult, S::Error>
where
    S: OutboxStore,
    H: Fn(OutboxJob) -> Fut + Send + Sync,
    Fut: Future<Output = OutboxDispatchOutcome> + Send,
{
    let job_id = job.id.clone();
    let outcome =
        execute_job_with_heartbeat(&*store, &*handler, &clock, &config, redactor, job).await;
    let done_at = clock.now_ms();
    match outcome {
        JobExecutionOutcome::LeaseLost => Ok(JobRecordResult::LeaseLost),
        JobExecutionOutcome::Completed(OutboxDispatchOutcome::Ack) => {
            if store.ack(&job_id, &config.worker_id, done_at).await? {
                Ok(JobRecordResult::Acked)
            } else {
                Ok(JobRecordResult::LeaseLost)
            }
        }
        JobExecutionOutcome::Completed(OutboxDispatchOutcome::Fail {
            reason,
            retry_class,
        }) => {
            let action = store
                .fail(
                    &job_id,
                    &config.worker_id,
                    &reason,
                    retry_class,
                    config.retry_policy,
                    done_at,
                )
                .await?;
            Ok(match action {
                OutboxFailureAction::RetryAt(_) => JobRecordResult::Retried,
                OutboxFailureAction::DeadLetter => JobRecordResult::DeadLettered,
                OutboxFailureAction::LeaseLost => JobRecordResult::LeaseLost,
            })
        }
        JobExecutionOutcome::Completed(OutboxDispatchOutcome::DeadLetter { reason }) => {
            let action = store
                .fail(
                    &job_id,
                    &config.worker_id,
                    &reason,
                    RetryClass::Permanent,
                    config.retry_policy,
                    done_at,
                )
                .await?;
            Ok(match action {
                OutboxFailureAction::LeaseLost => JobRecordResult::LeaseLost,
                OutboxFailureAction::DeadLetter | OutboxFailureAction::RetryAt(_) => {
                    JobRecordResult::DeadLettered
                }
            })
        }
    }
}

async fn execute_job_with_heartbeat<S, H, Fut>(
    store: &S,
    handler: &H,
    clock: &EpochClock,
    config: &OutboxWorkerConfig,
    redactor: Option<DiagnosticRedactor>,
    job: OutboxJob,
) -> JobExecutionOutcome
where
    S: OutboxStore,
    H: Fn(OutboxJob) -> Fut + Send + Sync,
    Fut: Future<Output = OutboxDispatchOutcome> + Send,
{
    let job_id = job.id.clone();
    let lease_duration = config.retry_policy.lease_duration();
    let renew_every = lease_duration
        .checked_div(3)
        .unwrap_or(Duration::from_secs(1))
        .max(Duration::from_millis(10));

    let handler_fut = tokio::time::timeout(config.job_timeout, handler(job));
    tokio::pin!(handler_fut);

    let mut heartbeat = tokio::time::interval(renew_every);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat.tick().await;

    loop {
        tokio::select! {
            biased;
            res = &mut handler_fut => {
                let outcome = match res {
                    Ok(outcome) => outcome,
                    Err(_) => OutboxDispatchOutcome::Fail {
                        reason: format!(
                            "outbox job timed out after {}ms",
                            config.job_timeout.as_millis()
                        ),
                        retry_class: RetryClass::Transient,
                    },
                };
                return JobExecutionOutcome::Completed(outcome);
            }
            _ = heartbeat.tick() => {
                let now = clock.now_ms();
                match store
                    .renew_lease(&job_id, &config.worker_id, lease_duration, now)
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        tracing::warn!(
                            worker_id = %config.worker_id,
                            job_id = %job_id,
                            "outbox lease ownership lost during heartbeat; aborting in-flight job"
                        );
                        return JobExecutionOutcome::LeaseLost;
                    }
                    Err(err) => {
                        let diag = SafeDiagnostic::new(&err, redactor);
                        tracing::warn!(
                            worker_id = %config.worker_id,
                            job_id = %job_id,
                            error = %diag,
                            "outbox lease renewal heartbeat failed"
                        );
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "worker_tests.rs"]
mod tests;
