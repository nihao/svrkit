//! Tokio-backed concurrent [`ReadinessRegistry`] shell around pure [`ReadinessState`].
//!
//! Hot-path [`ReadinessRegistry::snapshot`] and [`ReadinessRegistry::is_ready`] execute completely
//! lock-free via atomic snapshot caching, while probe latencies are measured monotonically via
//! [`std::time::Instant`].

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, AtomicU8, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::Clock as _;
use tokio::task::JoinSet;

use crate::runtime::clock::EpochClock;
use crate::runtime::lifecycle::ShutdownSignal;
use crate::runtime::supervisor::{PeriodicTask, TaskSupervisor};

use super::state::{
    AtomicSnapshotSummary, DEFAULT_READINESS_MAX_AGE, DEFAULT_READINESS_REFRESH_INTERVAL,
    ProbeCheckResult, ProbeSpec, ReadinessCode, ReadinessRegistrationError, ReadinessReport,
    ReadinessSnapshot, ReadinessState, build_snapshot, higher_severity,
};

const DEGRADED_BIT: u8 = 0x80;

fn sanitize_refresh_interval(interval: Duration) -> Duration {
    if interval.is_zero() {
        tracing::warn!(
            fallback_secs = DEFAULT_READINESS_REFRESH_INTERVAL.as_secs(),
            "readiness refresh interval must be non-zero; falling back to default"
        );
        DEFAULT_READINESS_REFRESH_INTERVAL
    } else {
        crate::runtime::clamp_timer_duration(interval)
    }
}

type BoxProbeFuture = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'static>>;
type ProbeRunner = Arc<dyn Fn() -> BoxProbeFuture + Send + Sync + 'static>;

struct RegisteredProbe {
    name: String,
    timeout: Duration,
    runner: ProbeRunner,
}

struct AtomicReadinessCache {
    /// Low 7 bits: `ReadinessCode as u8`; high bit (`0x80`): `base_degraded`.
    packed_state: AtomicU8,
    earliest_critical_expiry_ms: AtomicI64,
    earliest_non_critical_expiry_ms: AtomicI64,
}

impl AtomicReadinessCache {
    fn new_empty() -> Self {
        Self {
            packed_state: AtomicU8::new(ReadinessCode::Ready as u8),
            earliest_critical_expiry_ms: AtomicI64::new(i64::MAX),
            earliest_non_critical_expiry_ms: AtomicI64::new(i64::MAX),
        }
    }

    fn store(&self, summary: AtomicSnapshotSummary) {
        self.earliest_critical_expiry_ms
            .store(summary.earliest_critical_expiry_ms, Ordering::Release);
        self.earliest_non_critical_expiry_ms
            .store(summary.earliest_non_critical_expiry_ms, Ordering::Release);
        let packed = (summary.base_code as u8)
            | if summary.base_degraded {
                DEGRADED_BIT
            } else {
                0
            };
        self.packed_state.store(packed, Ordering::Release);
    }

    fn evaluate_lock_free(&self, now_ms: i64, shutting_down: bool) -> ReadinessSnapshot {
        if shutting_down {
            return build_snapshot(true, None, false);
        }
        let packed = self.packed_state.load(Ordering::Acquire);
        let crit_exp = self.earliest_critical_expiry_ms.load(Ordering::Acquire);
        let non_crit_exp = self.earliest_non_critical_expiry_ms.load(Ordering::Acquire);

        let base_code = ReadinessCode::from_u8(packed & !DEGRADED_BIT);
        let base_degraded = (packed & DEGRADED_BIT) != 0;
        let degraded = base_degraded || now_ms > non_crit_exp;

        let mut worst_critical = match base_code {
            ReadinessCode::ProbeFailed
            | ReadinessCode::ProbeTimedOut
            | ReadinessCode::ProbeStale
            | ReadinessCode::ProbePending => Some(base_code),
            ReadinessCode::Ready | ReadinessCode::Degraded | ReadinessCode::ShuttingDown => None,
        };
        if now_ms > crit_exp {
            worst_critical = Some(match worst_critical {
                Some(prev) => higher_severity(prev, ReadinessCode::ProbeStale),
                None => ReadinessCode::ProbeStale,
            });
        }

        build_snapshot(false, worst_critical, degraded)
    }
}

struct ReadinessRegistryInner {
    probes: RwLock<BTreeMap<String, RegisteredProbe>>,
    state: RwLock<ReadinessState>,
    cache: AtomicReadinessCache,
    shutdown: ShutdownSignal,
    clock: EpochClock,
    refresh_interval: Duration,
}

/// Multi-dependency concurrent readiness registry backed by an explicit [`EpochClock`].
///
/// Each registered probe executes concurrently with its own independent timeout, no internal
/// locks are ever held across `.await` points, and [`Self::snapshot`] / [`Self::is_ready`] run
/// 100% lock-free.
#[derive(Clone)]
pub struct ReadinessRegistry {
    inner: Arc<ReadinessRegistryInner>,
}

impl fmt::Debug for ReadinessRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let probe_count = self.probe_count();
        f.debug_struct("ReadinessRegistry")
            .field("probe_count", &probe_count)
            .field("refresh_interval", &self.inner.refresh_interval)
            .field("shutting_down", &self.inner.shutdown.is_shutting_down())
            .finish()
    }
}

impl ReadinessRegistry {
    /// Creates a [`ReadinessRegistry`] using the system clock and default intervals.
    #[must_use]
    pub fn new(shutdown: ShutdownSignal) -> Self {
        Self::with_clock(
            shutdown,
            EpochClock::system(),
            DEFAULT_READINESS_REFRESH_INTERVAL,
            DEFAULT_READINESS_MAX_AGE,
        )
    }

    /// Creates a [`ReadinessRegistry`] using the system clock and custom intervals.
    #[must_use]
    pub fn with_intervals(
        shutdown: ShutdownSignal,
        refresh_interval: Duration,
        default_max_age: Duration,
    ) -> Self {
        Self::with_clock(
            shutdown,
            EpochClock::system(),
            refresh_interval,
            default_max_age,
        )
    }

    /// Creates a [`ReadinessRegistry`] using an explicit [`EpochClock`] and custom intervals.
    #[must_use]
    pub fn with_clock(
        shutdown: ShutdownSignal,
        clock: EpochClock,
        refresh_interval: Duration,
        default_max_age: Duration,
    ) -> Self {
        let refresh_interval = sanitize_refresh_interval(refresh_interval);
        Self {
            inner: Arc::new(ReadinessRegistryInner {
                probes: RwLock::new(BTreeMap::new()),
                state: RwLock::new(ReadinessState::new(default_max_age)),
                cache: AtomicReadinessCache::new_empty(),
                shutdown,
                clock,
                refresh_interval,
            }),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner
            .probes
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    }

    #[must_use]
    pub fn probe_count(&self) -> usize {
        self.inner
            .probes
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    #[must_use]
    pub fn refresh_interval(&self) -> Duration {
        self.inner.refresh_interval
    }

    /// Registers a named probe using an explicit [`ProbeSpec`].
    pub fn register_probe<F, Fut, E>(
        &self,
        spec: ProbeSpec,
        probe: F,
    ) -> Result<(), ReadinessRegistrationError>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), E>> + Send + 'static,
        E: fmt::Display + Send + 'static,
    {
        let trimmed = spec.name.trim();
        if trimmed.is_empty() {
            return Err(ReadinessRegistrationError::EmptyName);
        }
        let name = trimmed.to_owned();
        let timeout = spec.timeout;
        let normalized_spec = ProbeSpec {
            name: name.clone(),
            ..spec
        };

        let runner: ProbeRunner = Arc::new(move || {
            let fut = probe();
            Box::pin(async move { fut.await.map_err(|err| err.to_string()) })
        });

        let mut probes = self
            .inner
            .probes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if probes.contains_key(&name) {
            return Err(ReadinessRegistrationError::DuplicateProbe { name });
        }
        let mut state = self
            .inner
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.register(normalized_spec)?;
        self.inner.cache.store(state.atomic_summary());
        probes.insert(
            name.clone(),
            RegisteredProbe {
                name,
                timeout,
                runner,
            },
        );
        Ok(())
    }

    /// Registers a critical probe with an independent `timeout`.
    pub fn register_critical<F, Fut, E>(
        &self,
        name: impl Into<String>,
        timeout: Duration,
        probe: F,
    ) -> Result<(), ReadinessRegistrationError>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), E>> + Send + 'static,
        E: fmt::Display + Send + 'static,
    {
        self.register_probe(ProbeSpec::critical(name, timeout), probe)
    }

    /// Registers a non-critical probe with an independent `timeout`.
    pub fn register_non_critical<F, Fut, E>(
        &self,
        name: impl Into<String>,
        timeout: Duration,
        probe: F,
    ) -> Result<(), ReadinessRegistrationError>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), E>> + Send + 'static,
        E: fmt::Display + Send + 'static,
    {
        self.register_probe(ProbeSpec::non_critical(name, timeout), probe)
    }

    /// Returns the full internal [`ReadinessReport`] evaluated against the registry clock.
    #[must_use]
    pub fn report(&self) -> ReadinessReport {
        let now = self.inner.clock.now_ms();
        let shutting_down = self.inner.shutdown.is_shutting_down();
        self.inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .evaluate(now, shutting_down)
    }

    /// Lock-free sanitized [`ReadinessSnapshot`] safe for high-throughput `/health/ready` handlers.
    #[must_use]
    pub fn snapshot(&self) -> ReadinessSnapshot {
        let now_ms = self.inner.clock.now_ms().as_millis();
        let shutting_down = self.inner.shutdown.is_shutting_down();
        self.inner.cache.evaluate_lock_free(now_ms, shutting_down)
    }

    /// Lock-free readiness predicate.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.snapshot().ready
    }

    /// Concurrently executes every registered probe with its own independent timeout and monotonic
    /// latency measurement without holding any lock across `.await`.
    pub async fn refresh_all(&self) -> ReadinessReport {
        if self.inner.shutdown.is_shutting_down() {
            return self.report();
        }

        let snapshot_probes: Vec<(String, Duration, ProbeRunner)> = {
            let guard = self
                .inner
                .probes
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .values()
                .map(|p| (p.name.clone(), p.timeout, Arc::clone(&p.runner)))
                .collect()
        };

        if snapshot_probes.is_empty() {
            return self.report();
        }

        let mut join_set = JoinSet::new();
        let mut task_names = HashMap::with_capacity(snapshot_probes.len());

        for (name, timeout, runner) in snapshot_probes {
            let clock = self.inner.clock.clone();
            let probe_name = name.clone();
            let effective_timeout = crate::runtime::clamp_timer_duration(timeout);
            let abort_handle = join_set.spawn(async move {
                let started = Instant::now();
                let outcome = match tokio::time::timeout(effective_timeout, runner()).await {
                    Ok(Ok(())) => ProbeCheckResult::Healthy,
                    Ok(Err(err)) => ProbeCheckResult::Failed(err),
                    Err(_) => ProbeCheckResult::TimedOut(timeout),
                };
                let latency = started.elapsed();
                let finished = clock.now_ms();
                (probe_name, outcome, finished, latency)
            });
            task_names.insert(abort_handle.id(), name);
        }

        loop {
            let joined = tokio::select! {
                biased;
                () = self.inner.shutdown.cancelled() => {
                    join_set.abort_all();
                    break;
                }
                next = join_set.join_next() => match next {
                    Some(joined) => joined,
                    None => break,
                }
            };

            match joined {
                Ok((name, outcome, checked_at, latency)) => {
                    let is_healthy = matches!(outcome, ProbeCheckResult::Healthy);
                    {
                        let mut state = self
                            .inner
                            .state
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        state.record_result(&name, outcome, checked_at, latency);
                        self.inner.cache.store(state.atomic_summary());
                    }
                    let latency_micros = u64::try_from(latency.as_micros()).unwrap_or(u64::MAX);
                    if is_healthy {
                        tracing::debug!(
                            probe = %name,
                            latency_micros,
                            event_code = "SERVICE_READINESS_PROBE_SUCCEEDED",
                            "readiness probe succeeded"
                        );
                    } else {
                        tracing::warn!(
                            probe = %name,
                            latency_micros,
                            event_code = "SERVICE_READINESS_PROBE_FAILED",
                            "readiness probe failed"
                        );
                    }
                }
                Err(join_err) if join_err.is_panic() => {
                    if let Some(name) = task_names.get(&join_err.id()) {
                        let now = self.inner.clock.now_ms();
                        {
                            let mut state = self
                                .inner
                                .state
                                .write()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            state.record_result(
                                name,
                                ProbeCheckResult::Failed("probe task panicked".to_owned()),
                                now,
                                Duration::ZERO,
                            );
                            self.inner.cache.store(state.atomic_summary());
                        }
                        tracing::error!(
                            probe = %name,
                            event_code = "SERVICE_READINESS_PROBE_PANICKED",
                            "readiness probe task panicked"
                        );
                    }
                }
                Err(_) => {}
            }
        }

        self.report()
    }

    /// Runs [`Self::refresh_all`] and returns `Ok(())` when ready or `Err(code)` when unready.
    pub async fn refresh_and_check(&self) -> Result<(), ReadinessCode> {
        let report = self.refresh_all().await;
        if report.public.ready {
            Ok(())
        } else {
            Err(report.public.code)
        }
    }

    /// Spawns a periodic refresh loop onto `supervisor` using [`PeriodicTask`].
    pub fn spawn_refresh<E: Send + 'static>(&self, supervisor: &mut TaskSupervisor<E>) {
        let registry = self.clone();
        let shutdown = self.inner.shutdown.clone();
        let task = PeriodicTask::new("readiness-registry", self.inner.refresh_interval)
            .with_run_immediately(false)
            .with_cancel_in_flight_on_shutdown(true);
        supervisor.spawn_periodic(task, shutdown, move || {
            let registry = registry.clone();
            async move {
                let _ = registry.refresh_all().await;
                Ok(())
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use crate::EpochMs;
    use tokio::sync::Barrier;

    use crate::runtime::lifecycle::Lifecycle;
    use crate::runtime::readiness::ProbeOutcome;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn registry_runs_probes_concurrently_and_lock_free_snapshot_tracks_staleness() {
        let lifecycle = Arc::new(Lifecycle::default());
        let clock = EpochClock::fixed(EpochMs::from_secs(1_700_000_000));
        let registry = ReadinessRegistry::with_clock(
            lifecycle.signal(),
            clock.clone(),
            Duration::from_secs(5),
            Duration::from_secs(15),
        );

        let barrier = Arc::new(Barrier::new(2));
        let b1 = Arc::clone(&barrier);
        registry
            .register_critical("db", Duration::from_secs(5), move || {
                let b = Arc::clone(&b1);
                async move {
                    b.wait().await;
                    Ok::<(), &'static str>(())
                }
            })
            .expect("register db");

        let b2 = Arc::clone(&barrier);
        registry
            .register_non_critical("search", Duration::from_secs(2), move || {
                let b = Arc::clone(&b2);
                async move {
                    b.wait().await;
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    Ok::<(), &'static str>(())
                }
            })
            .expect("register search");

        let report = registry.refresh_all().await;
        assert!(report.public.ready);
        assert!(report.public.degraded);
        assert_eq!(registry.snapshot(), report.public);
        let search = report
            .probes
            .iter()
            .find(|p| p.name == "search")
            .expect("search diag");
        assert!(matches!(
            search.outcome,
            ProbeOutcome::TimedOut { timeout } if timeout == Duration::from_secs(2)
        ));

        clock.advance(Duration::from_secs(16));
        let stale = registry.snapshot();
        assert!(!stale.ready);
        assert_eq!(stale.code, ReadinessCode::ProbeStale);
        assert_eq!(stale, registry.report().public);

        lifecycle.begin_shutdown();
        let shutting = registry.snapshot();
        assert!(!shutting.ready);
        assert_eq!(shutting.code, ReadinessCode::ShuttingDown);
    }

    #[tokio::test(start_paused = true)]
    async fn registry_critical_failure_recovery_and_periodic_refresh() {
        let lifecycle = Arc::new(Lifecycle::default());
        let clock = EpochClock::fixed(EpochMs::from_secs(1_700_000_000));
        let registry = ReadinessRegistry::with_clock(
            lifecycle.signal(),
            clock.clone(),
            Duration::from_secs(7),
            Duration::from_secs(20),
        );

        let fail = Arc::new(AtomicBool::new(true));
        let runs = Arc::new(AtomicUsize::new(0));
        let fail_c = Arc::clone(&fail);
        let runs_c = Arc::clone(&runs);
        registry
            .register_critical("primary-db", Duration::from_secs(1), move || {
                let f = Arc::clone(&fail_c);
                let r = Arc::clone(&runs_c);
                async move {
                    r.fetch_add(1, Ordering::AcqRel);
                    if f.load(Ordering::Acquire) {
                        Err("postgres://secret down")
                    } else {
                        Ok(())
                    }
                }
            })
            .expect("register");

        assert_eq!(registry.snapshot().code, ReadinessCode::ProbePending);
        assert_eq!(
            registry.refresh_and_check().await,
            Err(ReadinessCode::ProbeFailed)
        );
        assert!(!registry.is_ready());

        fail.store(false, Ordering::Release);
        assert_eq!(registry.refresh_and_check().await, Ok(()));
        assert!(registry.is_ready());
        assert_eq!(runs.load(Ordering::Acquire), 2);

        let mut supervisor = TaskSupervisor::<String>::new(Arc::clone(&lifecycle));
        registry.spawn_refresh(&mut supervisor);
        tokio::task::yield_now().await;
        assert_eq!(runs.load(Ordering::Acquire), 2);

        clock.advance(Duration::from_secs(7));
        tokio::time::advance(Duration::from_secs(7) + Duration::from_millis(50)).await;
        while runs.load(Ordering::Acquire) < 3 {
            tokio::task::yield_now().await;
        }
        lifecycle.begin_shutdown();
        supervisor.join_all().await.expect("clean shutdown");
    }
}
