//! Concurrent cooperative async outbox worker with `Semaphore` slot-bounded claiming, `JoinSet`
//! per-job independent lease-renewal heartbeats, immediate abort on lease loss, intra-process
//! [`OutboxWakeup`] notification, and read-only idle probing (`has_due_jobs`).

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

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
///
/// Fields are private to preserve worker ID, batch size, concurrency, timeout, and timer-clamp
/// invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxWorkerConfig {
    worker_id: String,
    batch_size: usize,
    max_concurrency: usize,
    poll_interval: Duration,
    job_timeout: Duration,
    retry_policy: OutboxRetryPolicy,
}

impl OutboxWorkerConfig {
    /// Creates a validated worker configuration with sensible defaults (`batch_size = 16`,
    /// `max_concurrency = 16`, `poll_interval = 1s`, `job_timeout = 60s`).
    pub fn new(worker_id: impl Into<String>) -> Result<Self, OutboxValidationError> {
        let worker_id = worker_id.into();
        validate_outbox_owner(&worker_id)?;
        Ok(Self {
            worker_id,
            batch_size: 16,
            max_concurrency: 16,
            poll_interval: Duration::from_secs(1),
            job_timeout: DEFAULT_OUTBOX_JOB_TIMEOUT,
            retry_policy: OutboxRetryPolicy::default(),
        })
    }

    /// Sets the maximum number of jobs claimed per poll (`>= 1`).
    #[must_use]
    pub const fn with_batch_size(mut self, batch_size: usize) -> Self {
        self.batch_size = if batch_size == 0 { 1 } else { batch_size };
        self
    }

    /// Sets the maximum number of jobs executing concurrently (`>= 1`).
    ///
    /// Claim calls are automatically capped by currently available concurrency permits so jobs
    /// are never over-claimed and left waiting in memory while leases tick down.
    #[must_use]
    pub const fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        self.max_concurrency = if max_concurrency == 0 {
            1
        } else {
            max_concurrency
        };
        self
    }

    #[must_use]
    pub fn with_poll_interval(mut self, poll_interval: Duration) -> Self {
        self.poll_interval = clamp_timer_duration(poll_interval.max(Duration::from_millis(1)));
        self
    }

    #[must_use]
    pub fn with_job_timeout(mut self, job_timeout: Duration) -> Self {
        self.job_timeout = clamp_timer_duration(job_timeout.max(Duration::from_millis(1)));
        self
    }

    #[must_use]
    pub const fn with_retry_policy(mut self, retry_policy: OutboxRetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    #[must_use]
    pub fn worker_id(&self) -> &str {
        &self.worker_id
    }

    #[must_use]
    pub const fn batch_size(&self) -> usize {
        self.batch_size
    }

    #[must_use]
    pub const fn max_concurrency(&self) -> usize {
        self.max_concurrency
    }

    #[must_use]
    pub const fn poll_interval(&self) -> Duration {
        self.poll_interval
    }

    #[must_use]
    pub const fn job_timeout(&self) -> Duration {
        self.job_timeout
    }

    #[must_use]
    pub const fn retry_policy(&self) -> OutboxRetryPolicy {
        self.retry_policy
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
            config,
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
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use svrkit_core::runtime::Lifecycle;

    use crate::shared::outbox::model::{
        OutboxJobSpec, OutboxStatus, OutboxTopic, decide_outbox_failure,
    };

    use super::*;

    #[derive(Default)]
    struct MemoryOutboxStore {
        jobs: Mutex<Vec<OutboxJob>>,
        renewals: AtomicUsize,
        claim_calls: AtomicUsize,
        probe_calls: AtomicUsize,
    }

    impl MemoryOutboxStore {
        fn push(&self, id: &str, spec: OutboxJobSpec, now: EpochMs) {
            let mut guard = self.jobs.lock().expect("lock");
            guard.push(OutboxJob {
                id: id.to_owned(),
                topic: spec.topic().clone(),
                dedup_key: spec.dedup_key().map(str::to_owned),
                payload: spec.payload().clone(),
                status: OutboxStatus::Pending,
                attempts: 0,
                max_attempts: spec.max_attempts(),
                available_at: spec.available_at(),
                lease_until: None,
                lease_owner: None,
                last_error: None,
                created_at: now,
                updated_at: now,
            });
        }
    }

    impl OutboxStore for MemoryOutboxStore {
        type Error = std::io::Error;

        async fn has_due_jobs(&self, now: EpochMs) -> Result<bool, Self::Error> {
            self.probe_calls.fetch_add(1, Ordering::AcqRel);
            let guard = self.jobs.lock().expect("lock");
            Ok(guard.iter().any(|job| {
                (job.status == OutboxStatus::Pending && job.available_at <= now)
                    || (job.status == OutboxStatus::Leased
                        && job.lease_until.is_some_and(|until| until <= now))
            }))
        }

        async fn claim_batch(
            &self,
            owner: &str,
            limit: usize,
            lease_duration: Duration,
            now: EpochMs,
        ) -> Result<Vec<OutboxJob>, Self::Error> {
            self.claim_calls.fetch_add(1, Ordering::AcqRel);
            let mut guard = self.jobs.lock().expect("lock");
            let mut claimed = Vec::new();
            for job in guard.iter_mut() {
                if claimed.len() >= limit {
                    break;
                }
                let due_pending = job.status == OutboxStatus::Pending && job.available_at <= now;
                let expired_lease = job.status == OutboxStatus::Leased
                    && job.lease_until.is_some_and(|until| until <= now);
                if due_pending || expired_lease {
                    job.status = OutboxStatus::Leased;
                    job.attempts = job.attempts.saturating_add(1);
                    job.lease_owner = Some(owner.to_owned());
                    job.lease_until = Some(now.saturating_add_duration(lease_duration));
                    job.updated_at = now;
                    claimed.push(job.clone());
                }
            }
            Ok(claimed)
        }

        async fn ack(&self, job_id: &str, owner: &str, now: EpochMs) -> Result<bool, Self::Error> {
            let mut guard = self.jobs.lock().expect("lock");
            if let Some(job) = guard
                .iter_mut()
                .find(|j| j.id == job_id && j.lease_owner.as_deref() == Some(owner))
            {
                job.status = OutboxStatus::Completed;
                job.lease_owner = None;
                job.lease_until = None;
                job.updated_at = now;
                return Ok(true);
            }
            Ok(false)
        }

        async fn fail(
            &self,
            job_id: &str,
            owner: &str,
            reason: &str,
            retry_class: RetryClass,
            policy: OutboxRetryPolicy,
            now: EpochMs,
        ) -> Result<OutboxFailureAction, Self::Error> {
            let mut guard = self.jobs.lock().expect("lock");
            let Some(job) = guard
                .iter_mut()
                .find(|j| j.id == job_id && j.lease_owner.as_deref() == Some(owner))
            else {
                return Ok(OutboxFailureAction::LeaseLost);
            };
            let action = decide_outbox_failure(
                &job.id,
                job.attempts,
                job.max_attempts,
                now,
                retry_class,
                policy,
            );
            job.lease_owner = None;
            job.lease_until = None;
            job.last_error = Some(reason.to_owned());
            job.updated_at = now;
            match action {
                OutboxFailureAction::RetryAt(at) => {
                    job.status = OutboxStatus::Pending;
                    job.available_at = at;
                }
                OutboxFailureAction::DeadLetter => {
                    job.status = OutboxStatus::DeadLettered;
                }
                OutboxFailureAction::LeaseLost => {}
            }
            Ok(action)
        }

        async fn renew_lease(
            &self,
            job_id: &str,
            owner: &str,
            lease_duration: Duration,
            now: EpochMs,
        ) -> Result<bool, Self::Error> {
            self.renewals.fetch_add(1, Ordering::AcqRel);
            let mut guard = self.jobs.lock().expect("lock");
            if let Some(job) = guard
                .iter_mut()
                .find(|j| j.id == job_id && j.lease_owner.as_deref() == Some(owner))
            {
                job.lease_until = Some(now.saturating_add_duration(lease_duration));
                job.updated_at = now;
                return Ok(true);
            }
            Ok(false)
        }
    }

    #[tokio::test]
    async fn worker_executes_jobs_concurrently_with_heartbeat_and_idle_probe_skip() {
        let store = Arc::new(MemoryOutboxStore::default());
        let now = EpochMs::from_millis(1_700_000_000_000);
        let clock = EpochClock::fixed(now);

        let worker = OutboxWorker::new(
            Arc::clone(&store),
            |job: OutboxJob| async move {
                match job.payload.get("op").and_then(serde_json::Value::as_str) {
                    Some("ack") => OutboxDispatchOutcome::Ack,
                    Some("retry") => OutboxDispatchOutcome::Fail {
                        reason: "upstream 503".to_owned(),
                        retry_class: RetryClass::Transient,
                    },
                    Some("slow") => {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        OutboxDispatchOutcome::Ack
                    }
                    _ => OutboxDispatchOutcome::DeadLetter {
                        reason: "bad payload".to_owned(),
                    },
                }
            },
            clock,
            OutboxWorkerConfig::new("worker-test")
                .expect("config")
                .with_batch_size(8)
                .with_max_concurrency(8)
                .with_poll_interval(Duration::from_millis(5))
                .with_job_timeout(Duration::from_millis(45))
                .with_retry_policy(
                    OutboxRetryPolicy::default().with_lease_duration(Duration::from_millis(30)),
                ),
        );

        // Idle probe returns false -> claim_batch is NEVER invoked!
        let idle = worker.run_once().await.expect("idle run_once");
        assert_eq!(idle, OutboxBatchSummary::default());
        assert_eq!(store.probe_calls.load(Ordering::Acquire), 1);
        assert_eq!(store.claim_calls.load(Ordering::Acquire), 0);

        let topic = OutboxTopic::parse("notify.webhook").expect("topic");
        store.push(
            "job-ack",
            OutboxJobSpec::new(topic.clone(), serde_json::json!({"op": "ack"}), now),
            now,
        );
        store.push(
            "job-retry",
            OutboxJobSpec::new(topic.clone(), serde_json::json!({"op": "retry"}), now)
                .with_max_attempts(3),
            now,
        );
        store.push(
            "job-dlq",
            OutboxJobSpec::new(topic.clone(), serde_json::json!({"op": "dlq"}), now),
            now,
        );
        store.push(
            "job-slow",
            OutboxJobSpec::new(topic, serde_json::json!({"op": "slow"}), now).with_max_attempts(3),
            now,
        );

        let summary = worker.run_once().await.expect("run_once");
        assert_eq!(
            summary,
            OutboxBatchSummary {
                claimed: 4,
                acked: 1,
                retried: 2,
                dead_lettered: 1,
                lease_lost: 0,
            }
        );
        assert!(store.renewals.load(Ordering::Acquire) >= 1);
    }

    #[tokio::test]
    async fn worker_runs_batch_concurrently_without_head_of_line_blocking_and_wakes_immediately() {
        let store = Arc::new(MemoryOutboxStore::default());
        let now = EpochMs::from_millis(1_700_000_000_000);
        let topic = OutboxTopic::parse("parallel.job").expect("topic");
        let wakeup = OutboxWakeup::new();
        let active = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));

        let active_cl = Arc::clone(&active);
        let max_seen_cl = Arc::clone(&max_seen);
        let completed_cl = Arc::clone(&completed);

        let worker = Arc::new(
            OutboxWorker::new(
                Arc::clone(&store),
                move |_job: OutboxJob| {
                    let active = Arc::clone(&active_cl);
                    let max_seen = Arc::clone(&max_seen_cl);
                    let completed = Arc::clone(&completed_cl);
                    async move {
                        let cur = active.fetch_add(1, Ordering::AcqRel) + 1;
                        max_seen.fetch_max(cur, Ordering::AcqRel);
                        tokio::time::sleep(Duration::from_millis(40)).await;
                        active.fetch_sub(1, Ordering::AcqRel);
                        completed.fetch_add(1, Ordering::AcqRel);
                        OutboxDispatchOutcome::Ack
                    }
                },
                EpochClock::fixed(now),
                OutboxWorkerConfig::new("parallel-worker")
                    .expect("cfg")
                    .with_batch_size(4)
                    .with_max_concurrency(4)
                    // Long poll interval proves wakeup (not polling) wakes the worker!
                    .with_poll_interval(Duration::from_secs(60)),
            )
            .with_wakeup(wakeup.clone()),
        );

        let lifecycle = Lifecycle::new();
        let w = Arc::clone(&worker);
        let shutdown = lifecycle.signal();
        let task = tokio::spawn(async move {
            w.run_until_shutdown(shutdown).await;
        });

        // Give worker time to settle into sleeping on poll_interval + wakeup.
        tokio::time::sleep(Duration::from_millis(20)).await;

        let started = tokio::time::Instant::now();
        for i in 0..4 {
            store.push(
                &format!("p-{i}"),
                OutboxJobSpec::new(topic.clone(), serde_json::json!({ "i": i }), now),
                now,
            );
        }
        wakeup.notify();

        tokio::time::timeout(Duration::from_millis(400), async {
            while completed.load(Ordering::Acquire) < 4 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("wakeup must dispatch all 4 jobs well before 60s poll interval");

        assert!(
            started.elapsed() < Duration::from_millis(300),
            "concurrent batch must complete well under 4x serial time"
        );
        assert!(
            max_seen.load(Ordering::Acquire) >= 2,
            "jobs must execute concurrently"
        );

        lifecycle.begin_shutdown();
        tokio::time::timeout(Duration::from_millis(300), task)
            .await
            .expect("worker exits cleanly")
            .expect("join");
    }

    #[tokio::test]
    async fn worker_aborts_inflight_job_and_skips_ack_when_renew_lease_returns_false() {
        struct LeaseLostStore {
            acks: AtomicUsize,
            fails: AtomicUsize,
            renews: AtomicUsize,
            job: OutboxJob,
        }

        impl OutboxStore for LeaseLostStore {
            type Error = std::io::Error;

            async fn claim_batch(
                &self,
                _owner: &str,
                _limit: usize,
                _lease_duration: Duration,
                _now: EpochMs,
            ) -> Result<Vec<OutboxJob>, Self::Error> {
                Ok(vec![self.job.clone()])
            }

            async fn ack(
                &self,
                _job_id: &str,
                _owner: &str,
                _now: EpochMs,
            ) -> Result<bool, Self::Error> {
                self.acks.fetch_add(1, Ordering::AcqRel);
                Ok(true)
            }

            async fn fail(
                &self,
                _job_id: &str,
                _owner: &str,
                _reason: &str,
                _retry_class: RetryClass,
                _policy: OutboxRetryPolicy,
                _now: EpochMs,
            ) -> Result<OutboxFailureAction, Self::Error> {
                self.fails.fetch_add(1, Ordering::AcqRel);
                Ok(OutboxFailureAction::DeadLetter)
            }

            async fn renew_lease(
                &self,
                _job_id: &str,
                _owner: &str,
                _lease_duration: Duration,
                _now: EpochMs,
            ) -> Result<bool, Self::Error> {
                self.renews.fetch_add(1, Ordering::AcqRel);
                Ok(false)
            }
        }

        struct DropSignal(Arc<AtomicBool>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let now = EpochMs::from_millis(1_700_000_000_000);
        let store = Arc::new(LeaseLostStore {
            acks: AtomicUsize::new(0),
            fails: AtomicUsize::new(0),
            renews: AtomicUsize::new(0),
            job: OutboxJob {
                id: "job-stolen".to_owned(),
                topic: OutboxTopic::parse("order.sync").expect("topic"),
                dedup_key: None,
                payload: serde_json::json!({}),
                status: OutboxStatus::Leased,
                attempts: 1,
                max_attempts: 3,
                available_at: now,
                lease_until: Some(now.saturating_add_duration(Duration::from_millis(30))),
                lease_owner: Some("worker-a".to_owned()),
                last_error: None,
                created_at: now,
                updated_at: now,
            },
        });

        let handler_dropped = Arc::new(AtomicBool::new(false));
        let handler_completed = Arc::new(AtomicBool::new(false));
        let dropped_clone = Arc::clone(&handler_dropped);
        let completed_clone = Arc::clone(&handler_completed);

        let policy = OutboxRetryPolicy::default().with_lease_duration(Duration::from_millis(30));
        let cfg = OutboxWorkerConfig::new("worker-a")
            .expect("config")
            .with_job_timeout(Duration::from_secs(5))
            .with_retry_policy(policy);

        let worker = OutboxWorker::new(
            Arc::clone(&store),
            move |_job: OutboxJob| {
                let dropped = Arc::clone(&dropped_clone);
                let completed = Arc::clone(&completed_clone);
                async move {
                    let _guard = DropSignal(dropped);
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    completed.store(true, Ordering::Release);
                    OutboxDispatchOutcome::Ack
                }
            },
            EpochClock::fixed(now),
            cfg,
        );

        let summary = tokio::time::timeout(Duration::from_millis(500), worker.run_once())
            .await
            .expect("must abort promptly on lease loss")
            .expect("run_once");

        assert_eq!(summary.claimed, 1);
        assert_eq!(summary.lease_lost, 1);
        assert_eq!(summary.acked, 0);
        assert!(handler_dropped.load(Ordering::Acquire));
        assert!(!handler_completed.load(Ordering::Acquire));
        assert_eq!(store.renews.load(Ordering::Acquire), 1);
        assert_eq!(store.acks.load(Ordering::Acquire), 0);
        assert_eq!(store.fails.load(Ordering::Acquire), 0);
    }
}
