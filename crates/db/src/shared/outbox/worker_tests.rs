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

    async fn ack(
        &self,
        job_id: &str,
        owner: &str,
        lease_generation: u32,
        now: EpochMs,
    ) -> Result<bool, Self::Error> {
        let mut guard = self.jobs.lock().expect("lock");
        if let Some(job) = guard.iter_mut().find(|j| {
            j.id == job_id
                && j.status == OutboxStatus::Leased
                && j.lease_owner.as_deref() == Some(owner)
                && j.attempts == lease_generation
        }) {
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
        lease_generation: u32,
        reason: &str,
        retry_class: RetryClass,
        policy: OutboxRetryPolicy,
        now: EpochMs,
    ) -> Result<OutboxFailureAction, Self::Error> {
        let mut guard = self.jobs.lock().expect("lock");
        let Some(job) = guard.iter_mut().find(|j| {
            j.id == job_id
                && j.status == OutboxStatus::Leased
                && j.lease_owner.as_deref() == Some(owner)
                && j.attempts == lease_generation
        }) else {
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
        lease_generation: u32,
        lease_duration: Duration,
        now: EpochMs,
    ) -> Result<bool, Self::Error> {
        self.renewals.fetch_add(1, Ordering::AcqRel);
        let mut guard = self.jobs.lock().expect("lock");
        if let Some(job) = guard.iter_mut().find(|j| {
            j.id == job_id
                && j.status == OutboxStatus::Leased
                && j.lease_owner.as_deref() == Some(owner)
                && j.attempts == lease_generation
        }) {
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
        {
            let mut cfg = OutboxWorkerConfig::try_new("worker-test").expect("config");
            cfg.batch_size = 8;
            cfg.max_concurrency = 8;
            cfg.poll_interval = Duration::from_millis(5);
            cfg.job_timeout = Duration::from_millis(45);
            cfg.retry_policy =
                OutboxRetryPolicy::default().with_lease_duration(Duration::from_millis(30));
            cfg
        },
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
            {
                let mut cfg = OutboxWorkerConfig::try_new("parallel-worker").expect("cfg");
                cfg.batch_size = 4;
                cfg.max_concurrency = 4;
                // Long poll interval proves wakeup (not polling) wakes the worker!
                cfg.poll_interval = Duration::from_secs(60);
                cfg
            },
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
            _lease_generation: u32,
            _now: EpochMs,
        ) -> Result<bool, Self::Error> {
            self.acks.fetch_add(1, Ordering::AcqRel);
            Ok(true)
        }

        async fn fail(
            &self,
            _job_id: &str,
            _owner: &str,
            _lease_generation: u32,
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
            _lease_generation: u32,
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
    let mut cfg = OutboxWorkerConfig::try_new("worker-a").expect("config");
    cfg.job_timeout = Duration::from_secs(5);
    cfg.retry_policy = policy;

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

#[test]
fn worker_config_validation_and_try_new_reject_invalid_worker_id_and_zero_lease() {
    let now = EpochMs::from_millis(1_700_000_000_000);
    let store = Arc::new(MemoryOutboxStore::default());

    let empty_id = OutboxWorkerConfig {
        worker_id: String::new(),
        ..OutboxWorkerConfig::default()
    };
    assert!(empty_id.validate_all().is_err());
    assert!(
        OutboxWorker::try_new(
            Arc::clone(&store),
            |_job: OutboxJob| async move { OutboxDispatchOutcome::Ack },
            EpochClock::fixed(now),
            empty_id.clone(),
        )
        .is_err()
    );

    // OutboxWorker::new never silently retains an empty/control worker_id.
    let fallback_worker = OutboxWorker::new(
        Arc::clone(&store),
        |_job: OutboxJob| async move { OutboxDispatchOutcome::Ack },
        EpochClock::fixed(now),
        empty_id,
    );
    assert_eq!(fallback_worker.config().worker_id, "outbox-worker");

    let zero_lease = OutboxWorkerConfig {
        retry_policy: OutboxRetryPolicy::default().with_lease_duration(Duration::ZERO),
        ..OutboxWorkerConfig::default()
    };
    assert!(zero_lease.validate_all().is_err());
    assert!(
        OutboxWorker::try_new(
            Arc::clone(&store),
            |_job: OutboxJob| async move { OutboxDispatchOutcome::Ack },
            EpochClock::fixed(now),
            zero_lease,
        )
        .is_err()
    );

    let sub_ms = OutboxWorkerConfig {
        poll_interval: Duration::from_nanos(500),
        job_timeout: Duration::from_nanos(500),
        retry_policy: OutboxRetryPolicy::default().with_lease_duration(Duration::from_nanos(500)),
        ..OutboxWorkerConfig::default()
    };
    let mut issues = ConfigIssues::new();
    ValidateConfig::validate(&sub_ms, &mut issues);
    assert_eq!(issues.len(), 3);

    // Deserialize round-trip with defaults & overrides.
    let parsed: OutboxWorkerConfig = serde_json::from_str(
        r#"{"worker_id":"cfg-worker","batch_size":32,"max_concurrency":8,"poll_interval_ms":250,"job_timeout_ms":5000,"lease_duration_ms":15000,"max_attempts":5}"#,
    )
    .expect("deserialize OutboxWorkerConfig");
    assert_eq!(parsed.worker_id, "cfg-worker");
    assert_eq!(parsed.batch_size, 32);
    assert_eq!(parsed.max_concurrency, 8);
    assert_eq!(parsed.poll_interval, Duration::from_millis(250));
    assert_eq!(parsed.job_timeout, Duration::from_secs(5));
    assert_eq!(
        parsed.retry_policy.lease_duration(),
        Duration::from_secs(15)
    );
    assert_eq!(parsed.retry_policy.max_attempts(), 5);
    assert!(parsed.validate_all().is_ok());
}

#[tokio::test]
async fn worker_shutdown_cancels_in_flight_heartbeats_immediately_during_drain() {
    let store = Arc::new(MemoryOutboxStore::default());
    let now = EpochMs::from_millis(1_700_000_000_000);
    let topic = OutboxTopic::parse("shutdown.hb").expect("topic");
    store.push(
        "hb-job",
        OutboxJobSpec::new(topic, serde_json::json!({}), now),
        now,
    );

    let started = Arc::new(Notify::new());
    let started_cl = Arc::clone(&started);
    let mut cfg = OutboxWorkerConfig::try_new("shutdown-worker").expect("cfg");
    cfg.poll_interval = Duration::from_millis(5);
    cfg.job_timeout = Duration::from_secs(2);
    cfg.retry_policy = OutboxRetryPolicy::default().with_lease_duration(Duration::from_millis(30));

    let worker = Arc::new(
        OutboxWorker::try_new(
            Arc::clone(&store),
            move |_job: OutboxJob| {
                let started = Arc::clone(&started_cl);
                async move {
                    started.notify_one();
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    OutboxDispatchOutcome::Ack
                }
            },
            EpochClock::fixed(now),
            cfg,
        )
        .expect("valid worker"),
    );

    let lifecycle = Lifecycle::new();
    let shutdown = lifecycle.signal();
    let w = Arc::clone(&worker);
    let task = tokio::spawn(async move {
        w.run_until_shutdown(shutdown).await;
    });

    started.notified().await;
    // Trigger shutdown immediately once job starts, before any heartbeat tick fires.
    lifecycle.begin_shutdown();
    let renewals_at_shutdown = store.renewals.load(Ordering::Acquire);

    tokio::time::timeout(Duration::from_millis(500), task)
        .await
        .expect("worker drains cleanly")
        .expect("join");

    // Heartbeat loop must not have issued further lease renewals after shutdown began.
    assert_eq!(store.renewals.load(Ordering::Acquire), renewals_at_shutdown);
}
