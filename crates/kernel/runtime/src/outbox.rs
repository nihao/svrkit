//! Cooperative async outbox worker loop integrating with [`EpochClock`], [`ShutdownSignal`],
//! and [`crate::TaskSupervisor`].

use std::future::Future;
use std::time::Duration;

use svrkit_core::outbox::{
    OutboxBatchSummary, OutboxDispatchOutcome, OutboxFailureAction, OutboxJob, OutboxRetryPolicy,
    OutboxValidationError, validate_outbox_owner,
};
use svrkit_core::{BoxFuture, DiagnosticRedactor, EpochMs, RetryClass, SafeDiagnostic};

use crate::clamp_timer_duration;
use crate::clock::EpochClock;
use crate::lifecycle::ShutdownSignal;

/// Configuration for [`OutboxWorker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxWorkerConfig {
    pub worker_id: String,
    pub batch_size: usize,
    pub poll_interval: Duration,
    pub retry_policy: OutboxRetryPolicy,
}

impl OutboxWorkerConfig {
    /// Creates a validated worker configuration with sensible defaults (`batch_size = 16`,
    /// `poll_interval = 1s`).
    pub fn new(worker_id: impl Into<String>) -> Result<Self, OutboxValidationError> {
        let worker_id = worker_id.into();
        validate_outbox_owner(&worker_id)?;
        Ok(Self {
            worker_id,
            batch_size: 16,
            poll_interval: Duration::from_secs(1),
            retry_policy: OutboxRetryPolicy::default(),
        })
    }

    #[must_use]
    pub const fn with_batch_size(mut self, batch_size: usize) -> Self {
        self.batch_size = if batch_size == 0 { 1 } else { batch_size };
        self
    }

    #[must_use]
    pub fn with_poll_interval(mut self, poll_interval: Duration) -> Self {
        self.poll_interval = clamp_timer_duration(poll_interval.max(Duration::from_millis(1)));
        self
    }

    #[must_use]
    pub const fn with_retry_policy(mut self, retry_policy: OutboxRetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }
}

/// Primary zero-allocation RPITIT storage contract consumed by [`OutboxWorker`].
pub trait OutboxStore: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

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
}

/// Object-safe dynamic-dispatch wrapper for [`OutboxStore`] (`Arc<dyn DynOutboxStore<Error = E>>`).
pub trait DynOutboxStore: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    fn claim_batch<'a>(
        &'a self,
        owner: &'a str,
        limit: usize,
        lease_duration: Duration,
        now: EpochMs,
    ) -> BoxFuture<'a, Result<Vec<OutboxJob>, Self::Error>>;

    fn ack<'a>(
        &'a self,
        job_id: &'a str,
        owner: &'a str,
        now: EpochMs,
    ) -> BoxFuture<'a, Result<bool, Self::Error>>;

    fn fail<'a>(
        &'a self,
        job_id: &'a str,
        owner: &'a str,
        reason: &'a str,
        retry_class: RetryClass,
        policy: OutboxRetryPolicy,
        now: EpochMs,
    ) -> BoxFuture<'a, Result<OutboxFailureAction, Self::Error>>;
}

impl<T: OutboxStore + ?Sized> OutboxStore for std::sync::Arc<T> {
    type Error = T::Error;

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
}

impl<T: OutboxStore> DynOutboxStore for T {
    type Error = T::Error;

    fn claim_batch<'a>(
        &'a self,
        owner: &'a str,
        limit: usize,
        lease_duration: Duration,
        now: EpochMs,
    ) -> BoxFuture<'a, Result<Vec<OutboxJob>, Self::Error>> {
        Box::pin(OutboxStore::claim_batch(
            self,
            owner,
            limit,
            lease_duration,
            now,
        ))
    }

    fn ack<'a>(
        &'a self,
        job_id: &'a str,
        owner: &'a str,
        now: EpochMs,
    ) -> BoxFuture<'a, Result<bool, Self::Error>> {
        Box::pin(OutboxStore::ack(self, job_id, owner, now))
    }

    fn fail<'a>(
        &'a self,
        job_id: &'a str,
        owner: &'a str,
        reason: &'a str,
        retry_class: RetryClass,
        policy: OutboxRetryPolicy,
        now: EpochMs,
    ) -> BoxFuture<'a, Result<OutboxFailureAction, Self::Error>> {
        Box::pin(OutboxStore::fail(
            self,
            job_id,
            owner,
            reason,
            retry_class,
            policy,
            now,
        ))
    }
}

impl<E> OutboxStore for std::sync::Arc<dyn DynOutboxStore<Error = E>>
where
    E: std::error::Error + Send + Sync + 'static,
{
    type Error = E;

    async fn claim_batch(
        &self,
        owner: &str,
        limit: usize,
        lease_duration: Duration,
        now: EpochMs,
    ) -> Result<Vec<OutboxJob>, Self::Error> {
        (**self)
            .claim_batch(owner, limit, lease_duration, now)
            .await
    }

    async fn ack(&self, job_id: &str, owner: &str, now: EpochMs) -> Result<bool, Self::Error> {
        (**self).ack(job_id, owner, now).await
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
        (**self)
            .fail(job_id, owner, reason, retry_class, policy, now)
            .await
    }
}

/// Cooperative outbox worker that claims due jobs, invokes a caller-supplied async dispatcher,
/// and records ack/retry/dead-letter transitions until [`ShutdownSignal`] triggers.
pub struct OutboxWorker<S, H> {
    store: S,
    handler: H,
    clock: EpochClock,
    config: OutboxWorkerConfig,
    diagnostic_redactor: Option<DiagnosticRedactor>,
}

impl<S, H> OutboxWorker<S, H> {
    #[must_use]
    pub fn new(store: S, handler: H, clock: EpochClock, config: OutboxWorkerConfig) -> Self {
        Self {
            store,
            handler,
            clock,
            config,
            diagnostic_redactor: None,
        }
    }

    /// Attaches an optional [`DiagnosticRedactor`] used when logging redacted store poll errors.
    #[must_use]
    pub const fn with_diagnostic_redactor(mut self, redactor: DiagnosticRedactor) -> Self {
        self.diagnostic_redactor = Some(redactor);
        self
    }

    #[must_use]
    pub fn config(&self) -> &OutboxWorkerConfig {
        &self.config
    }
}

impl<S, H, Fut> OutboxWorker<S, H>
where
    S: OutboxStore,
    H: Fn(OutboxJob) -> Fut + Send + Sync,
    Fut: Future<Output = OutboxDispatchOutcome> + Send,
{
    /// Claims and processes at most one batch of due outbox jobs.
    pub async fn run_once(&self) -> Result<OutboxBatchSummary, S::Error> {
        let now = self.clock.now();
        let jobs = self
            .store
            .claim_batch(
                &self.config.worker_id,
                self.config.batch_size,
                self.config.retry_policy.lease_duration,
                now,
            )
            .await?;

        let mut summary = OutboxBatchSummary {
            claimed: jobs.len(),
            ..OutboxBatchSummary::default()
        };

        for job in jobs {
            let job_id = job.id.clone();
            let outcome = (self.handler)(job).await;
            let done_at = self.clock.now();
            match outcome {
                OutboxDispatchOutcome::Ack => {
                    if self
                        .store
                        .ack(&job_id, &self.config.worker_id, done_at)
                        .await?
                    {
                        summary.acked += 1;
                    }
                }
                OutboxDispatchOutcome::Fail {
                    reason,
                    retry_class,
                } => {
                    let action = self
                        .store
                        .fail(
                            &job_id,
                            &self.config.worker_id,
                            &reason,
                            retry_class,
                            self.config.retry_policy,
                            done_at,
                        )
                        .await?;
                    match action {
                        OutboxFailureAction::RetryAt(_) => summary.retried += 1,
                        OutboxFailureAction::DeadLetter => summary.dead_lettered += 1,
                    }
                }
                OutboxDispatchOutcome::DeadLetter { reason } => {
                    let _ = self
                        .store
                        .fail(
                            &job_id,
                            &self.config.worker_id,
                            &reason,
                            RetryClass::Permanent,
                            self.config.retry_policy,
                            done_at,
                        )
                        .await?;
                    summary.dead_lettered += 1;
                }
            }
        }

        Ok(summary)
    }

    /// Runs the polling loop until `shutdown` triggers.
    ///
    /// When a full batch (`claimed == batch_size`) is drained, immediately polls again without
    /// waiting for `poll_interval`; otherwise sleeps cooperatively until `poll_interval` or
    /// shutdown. Store errors are logged and retried after `poll_interval` so transient DB hiccups
    /// do not crash the worker loop.
    pub async fn run_until_shutdown(&self, shutdown: ShutdownSignal) {
        while !shutdown.is_shutting_down() {
            let drain_more = match self.run_once().await {
                Ok(summary) => summary.claimed >= self.config.batch_size,
                Err(err) => {
                    let diagnostic = SafeDiagnostic::new(&err, self.diagnostic_redactor);
                    tracing::error!(
                        worker_id = %self.config.worker_id,
                        error = %diagnostic,
                        "outbox worker poll iteration failed"
                    );
                    false
                }
            };

            if drain_more && !shutdown.is_shutting_down() {
                tokio::task::yield_now().await;
                continue;
            }

            tokio::select! {
                () = shutdown.cancelled() => break,
                () = tokio::time::sleep(self.config.poll_interval) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use svrkit_core::outbox::{OutboxJobSpec, OutboxStatus, OutboxTopic, decide_outbox_failure};

    use super::*;
    use crate::lifecycle::Lifecycle;

    #[derive(Default)]
    struct MemoryOutboxStore {
        jobs: Mutex<Vec<OutboxJob>>,
    }

    impl MemoryOutboxStore {
        fn push(&self, id: &str, spec: OutboxJobSpec, now: EpochMs) {
            let mut guard = self.jobs.lock().expect("lock");
            guard.push(OutboxJob {
                id: id.to_owned(),
                topic: spec.topic,
                dedup_key: spec.dedup_key,
                payload: spec.payload,
                status: OutboxStatus::Pending,
                attempts: 0,
                max_attempts: spec.max_attempts,
                available_at: spec.available_at,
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

        async fn claim_batch(
            &self,
            owner: &str,
            limit: usize,
            lease_duration: Duration,
            now: EpochMs,
        ) -> Result<Vec<OutboxJob>, Self::Error> {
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
                return Ok(OutboxFailureAction::DeadLetter);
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
            }
            Ok(action)
        }
    }

    #[tokio::test]
    async fn worker_drains_ack_retry_and_dead_letter_and_stops_on_shutdown() {
        let store = Arc::new(MemoryOutboxStore::default());
        let now = EpochMs::from_millis(1_700_000_000_000);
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
            OutboxJobSpec::new(topic, serde_json::json!({"op": "dlq"}), now),
            now,
        );

        let clock = EpochClock::fixed_millis(now.as_millis());
        let cfg = OutboxWorkerConfig::new("worker-test")
            .expect("config")
            .with_poll_interval(Duration::from_millis(5));
        let worker = OutboxWorker::new(
            Arc::clone(&store),
            |job: OutboxJob| async move {
                match job.payload.get("op").and_then(serde_json::Value::as_str) {
                    Some("ack") => OutboxDispatchOutcome::Ack,
                    Some("retry") => OutboxDispatchOutcome::Fail {
                        reason: "upstream 503".to_owned(),
                        retry_class: RetryClass::Transient,
                    },
                    _ => OutboxDispatchOutcome::DeadLetter {
                        reason: "bad payload".to_owned(),
                    },
                }
            },
            clock,
            cfg,
        );

        let summary = worker.run_once().await.expect("run_once");
        assert_eq!(
            summary,
            OutboxBatchSummary {
                claimed: 3,
                acked: 1,
                retried: 1,
                dead_lettered: 1,
            }
        );

        let lifecycle = Lifecycle::new();
        let shutdown = lifecycle.signal();
        lifecycle.begin_shutdown();
        worker.run_until_shutdown(shutdown).await;
    }
}
