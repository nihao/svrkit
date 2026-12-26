//! Tokio-backed concurrent [`ReadinessRegistry`] shell around pure [`ReadinessState`].

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::task::JoinSet;

use crate::clock::EpochClock;
use crate::lifecycle::ShutdownSignal;
use crate::supervisor::{PeriodicTask, TaskSupervisor};

use super::state::{
    DEFAULT_READINESS_MAX_AGE, DEFAULT_READINESS_REFRESH_INTERVAL, ProbeCheckResult, ProbeSpec,
    ReadinessCode, ReadinessRegistrationError, ReadinessReport, ReadinessSnapshot, ReadinessState,
};

fn sanitize_refresh_interval(interval: Duration) -> Duration {
    if interval.is_zero() {
        tracing::warn!(
            fallback_secs = DEFAULT_READINESS_REFRESH_INTERVAL.as_secs(),
            "readiness refresh interval must be non-zero; falling back to default"
        );
        DEFAULT_READINESS_REFRESH_INTERVAL
    } else {
        crate::clamp_timer_duration(interval)
    }
}

type BoxProbeFuture = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'static>>;
type ProbeRunner = Arc<dyn Fn() -> BoxProbeFuture + Send + Sync + 'static>;

struct RegisteredProbe {
    name: String,
    timeout: Duration,
    runner: ProbeRunner,
}

struct ReadinessRegistryInner {
    probes: RwLock<BTreeMap<String, RegisteredProbe>>,
    state: RwLock<ReadinessState>,
    shutdown: ShutdownSignal,
    clock: EpochClock,
    refresh_interval: Duration,
}

/// Multi-dependency concurrent readiness registry backed by an explicit [`EpochClock`].
///
/// Each registered probe executes concurrently with its own independent timeout, and no
/// internal locks are ever held across `.await` points.
///
/// # Embedding into a host / supervisor
///
/// ```
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use std::sync::Arc;
/// use std::time::Duration;
/// use svrkit_runtime::{EpochClock, Lifecycle, ReadinessRegistry, TaskSupervisor};
///
/// let lifecycle = Arc::new(Lifecycle::default());
/// let registry = ReadinessRegistry::with_clock(
///     lifecycle.signal(),
///     EpochClock::fixed_secs(1_700_000_000),
///     Duration::from_secs(5),
///     Duration::from_secs(15),
/// );
/// assert!(registry.is_empty());
///
/// registry.register_critical("database", Duration::from_secs(2), || async {
///     Ok::<(), &'static str>(())
/// })?;
/// registry.register_non_critical("cache", Duration::from_secs(1), || async {
///     Err::<(), &'static str>("redis://internal:6379 timeout")
/// })?;
/// assert!(!registry.is_empty());
///
/// // Perform the initial startup refresh, then schedule periodic background refreshes.
/// // `spawn_refresh` waits one full `refresh_interval` before its first tick so startup
/// // does not immediately execute probes twice.
/// let report = registry.refresh_all().await;
/// assert!(report.public.ready);
/// assert!(report.public.degraded);
/// assert_eq!(report.public.reason, None);
///
/// let snap = registry.snapshot();
/// assert!(snap.ready);
/// assert!(snap.degraded);
///
/// let mut supervisor = TaskSupervisor::<String>::with_lifecycle(Arc::clone(&lifecycle));
/// registry.spawn_refresh(&mut supervisor);
/// lifecycle.begin_shutdown();
/// supervisor.join_all().await?;
/// assert!(!registry.is_ready());
/// # Ok(())
/// # }
/// ```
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
    ///
    /// A zero `refresh_interval` falls back to [`DEFAULT_READINESS_REFRESH_INTERVAL`], and
    /// excessively large intervals are clamped so timers never panic.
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
    ///
    /// A zero `refresh_interval` falls back to [`DEFAULT_READINESS_REFRESH_INTERVAL`], and
    /// excessively large intervals are clamped so timers never panic.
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
                shutdown,
                clock,
                refresh_interval,
            }),
        }
    }

    /// Returns `true` if no readiness probes are currently registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner
            .probes
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    }

    /// Returns the number of registered readiness probes.
    #[must_use]
    pub fn probe_count(&self) -> usize {
        self.inner
            .probes
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Returns the effective (sanitized) periodic refresh interval.
    #[must_use]
    pub fn refresh_interval(&self) -> Duration {
        self.inner.refresh_interval
    }

    /// Registers a named probe using an explicit [`ProbeSpec`].
    ///
    /// Rejects empty names and duplicate probe names with [`ReadinessRegistrationError`].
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

        // Lock ordering is always `probes` -> `state`; never held across `.await`.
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
        let now = self.inner.clock.now_micros();
        let shutting_down = self.inner.shutdown.is_shutting_down();
        self.inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .evaluate(now, shutting_down)
    }

    /// Returns the sanitized [`ReadinessSnapshot`] safe for external health endpoints.
    #[must_use]
    pub fn snapshot(&self) -> ReadinessSnapshot {
        self.report().public
    }

    /// Returns `true` iff the service is ready according to all critical probes and shutdown state.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.snapshot().ready
    }

    /// Concurrently executes every registered probe with its own independent timeout and updates
    /// the readiness state without holding any lock across `.await`.
    ///
    /// Aborts any in-flight probes promptly if shutdown is signalled while refreshing.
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
            let effective_timeout = crate::clamp_timer_duration(timeout);
            let abort_handle = join_set.spawn(async move {
                let started = clock.now_micros();
                let outcome = match tokio::time::timeout(effective_timeout, runner()).await {
                    Ok(Ok(())) => ProbeCheckResult::Healthy,
                    Ok(Err(err)) => ProbeCheckResult::Failed(err),
                    Err(_) => ProbeCheckResult::TimedOut(timeout),
                };
                let finished = clock.now_micros();
                let latency_micros =
                    u64::try_from(finished.saturating_sub(started).max(0)).unwrap_or(0);
                (probe_name, outcome, finished, latency_micros)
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
                Ok((name, outcome, checked_at_micros, latency_micros)) => {
                    let is_healthy = matches!(outcome, ProbeCheckResult::Healthy);
                    {
                        let mut state = self
                            .inner
                            .state
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        state.record_result(&name, outcome, checked_at_micros, latency_micros);
                    }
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
                        let now = self.inner.clock.now_micros();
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
                                0,
                            );
                        }
                        tracing::error!(
                            probe = %name,
                            event_code = "SERVICE_READINESS_PROBE_PANICKED",
                            "readiness probe task panicked"
                        );
                    }
                }
                Err(_) => {
                    // Task was cancelled (for example due to shutdown abort); do not record panic.
                }
            }
        }

        self.report()
    }

    /// Runs [`Self::refresh_all`] and returns `Ok(())` when ready or `Err(code)` with the
    /// sanitized [`ReadinessCode`] when unready.
    ///
    /// Useful for host startup readiness gates without leaking internal probe error details.
    pub async fn refresh_and_check(&self) -> Result<(), ReadinessCode> {
        let report = self.refresh_all().await;
        if report.public.ready {
            Ok(())
        } else {
            Err(report.public.code)
        }
    }

    /// Spawns a periodic refresh loop onto `supervisor` using [`PeriodicTask`].
    ///
    /// The first tick fires after one full `refresh_interval` rather than immediately, avoiding
    /// a duplicate probe pass when the host performs an initial [`Self::refresh_all`] at startup.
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

    use tokio::sync::{Barrier, oneshot};

    use crate::lifecycle::Lifecycle;
    use crate::readiness::ProbeOutcome;
    use crate::supervisor::TaskSupervisionError;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn registry_runs_probes_concurrently_with_independent_timeouts_and_clock_staleness() {
        let lifecycle = Arc::new(Lifecycle::default());
        let clock = EpochClock::fixed_secs(1_700_000_000);
        let registry = ReadinessRegistry::with_clock(
            lifecycle.signal(),
            clock.clone(),
            Duration::from_secs(5),
            Duration::from_secs(15),
        );
        assert!(registry.is_empty());
        assert_eq!(registry.probe_count(), 0);

        // Duplicate registration rejected.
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
        assert!(!registry.is_empty());
        assert_eq!(registry.probe_count(), 1);

        assert_eq!(
            registry.register_critical("db", Duration::from_secs(1), || async {
                Ok::<(), &'static str>(())
            }),
            Err(ReadinessRegistrationError::DuplicateProbe {
                name: "db".to_owned()
            })
        );

        // Second probe meets the same barrier -> proves both run concurrently!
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
        assert_eq!(registry.probe_count(), 2);

        let report = registry.refresh_all().await;
        // Critical `db` succeeded, non-critical `search` timed out after 2s -> ready & degraded.
        assert!(report.public.ready);
        assert!(report.public.degraded);
        assert_eq!(report.public.code, ReadinessCode::Degraded);
        assert_eq!(report.public.reason, None);
        let search = report
            .probes
            .iter()
            .find(|p| p.name == "search")
            .expect("search diag");
        assert_eq!(search.code, ReadinessCode::ProbeTimedOut);
        assert!(matches!(
            search.outcome,
            ProbeOutcome::TimedOut { timeout } if timeout == Duration::from_secs(2)
        ));

        // Advance explicit clock past 15s max_age -> stale!
        clock.advance_duration(Duration::from_secs(16));
        let stale = registry.snapshot();
        assert!(!stale.ready);
        assert_eq!(stale.code, ReadinessCode::ProbeStale);
        assert_eq!(stale.reason, Some("readiness probe stale"));

        // Shutdown short-circuits immediately.
        lifecycle.begin_shutdown();
        let shutting = registry.snapshot();
        assert!(!shutting.ready);
        assert_eq!(shutting.code, ReadinessCode::ShuttingDown);
        assert_eq!(shutting.reason, Some("shutting down"));
    }

    #[tokio::test(start_paused = true)]
    async fn registry_critical_timeout_failure_panic_and_sanitized_diagnostics() {
        let lifecycle = Arc::new(Lifecycle::default());
        let clock = EpochClock::fixed_secs(1_700_000_000);
        let registry = ReadinessRegistry::with_clock(
            lifecycle.signal(),
            clock.clone(),
            Duration::from_secs(5),
            Duration::from_secs(15),
        );

        let should_fail = Arc::new(AtomicBool::new(false));
        let sf = Arc::clone(&should_fail);
        registry
            .register_critical("primary-db", Duration::from_secs(1), move || {
                let sf = Arc::clone(&sf);
                async move {
                    if sf.load(Ordering::Acquire) {
                        Err("postgres://user:secret@10.0.0.2/prod unreachable")
                    } else {
                        Ok(())
                    }
                }
            })
            .expect("register primary-db");

        registry
            .register_critical("slow-dep", Duration::from_secs(1), || async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok::<(), &'static str>(())
            })
            .expect("register slow-dep");

        // Critical timeout marks unready without leaking internal details.
        let res = registry.refresh_and_check().await;
        assert_eq!(res, Err(ReadinessCode::ProbeTimedOut));
        assert!(!registry.is_ready());
        assert_eq!(
            registry.snapshot(),
            ReadinessSnapshot {
                ready: false,
                degraded: false,
                code: ReadinessCode::ProbeTimedOut,
                reason: Some("dependency check timed out"),
            }
        );

        // Critical failure overrides timeout severity; public snapshot stays sanitized while
        // private report preserves the raw diagnostic message.
        should_fail.store(true, Ordering::Release);
        let res = registry.refresh_and_check().await;
        assert_eq!(res, Err(ReadinessCode::ProbeFailed));
        let snap = registry.snapshot();
        assert!(!snap.ready);
        assert_eq!(snap.code, ReadinessCode::ProbeFailed);
        assert_eq!(snap.reason, Some("dependency check failed"));
        assert!(!snap.reason.unwrap_or_default().contains("secret"));

        let report = registry.report();
        let primary_diag = report
            .probes
            .iter()
            .find(|p| p.name == "primary-db")
            .expect("primary-db diag");
        assert!(matches!(
            &primary_diag.outcome,
            ProbeOutcome::Failed { error } if error.contains("10.0.0.2/prod")
        ));

        // Panicking probe is isolated and recorded as ProbeFailed instead of crashing caller.
        let panic_reg = ReadinessRegistry::with_clock(
            lifecycle.signal(),
            clock,
            Duration::from_secs(5),
            Duration::from_secs(15),
        );
        panic_reg
            .register_critical("panicky", Duration::from_secs(1), || async {
                panic!("unexpected probe bug");
                #[expect(
                    unreachable_code,
                    reason = "test intentionally panics inside probe closure"
                )]
                Ok::<(), &'static str>(())
            })
            .expect("register panicky");
        let report = panic_reg.refresh_all().await;
        assert!(!report.public.ready);
        assert_eq!(report.public.code, ReadinessCode::ProbeFailed);
        assert_eq!(report.public.reason, Some("dependency check failed"));
        assert!(matches!(
            report.probes.first().map(|p| &p.outcome),
            Some(ProbeOutcome::Failed { error }) if error == "probe task panicked"
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn registry_transitions_across_pending_ready_failure_recovery_staleness_and_shutdown() {
        let lifecycle = Arc::new(Lifecycle::default());
        let clock = EpochClock::fixed_secs(1_700_000_000);
        let registry = ReadinessRegistry::with_clock(
            lifecycle.signal(),
            clock.clone(),
            Duration::from_secs(3),
            Duration::from_secs(8),
        );

        let fail_probe = Arc::new(AtomicBool::new(false));
        let fp = Arc::clone(&fail_probe);
        registry
            .register_critical("db", Duration::from_secs(1), move || {
                let fp = Arc::clone(&fp);
                async move {
                    if fp.load(Ordering::Acquire) {
                        Err("DB_DOWN: internal host 10.0.0.9")
                    } else {
                        Ok(())
                    }
                }
            })
            .expect("register db");

        // 1. Pending before first refresh.
        assert!(!registry.is_ready());
        assert_eq!(
            registry.snapshot(),
            ReadinessSnapshot {
                ready: false,
                degraded: false,
                code: ReadinessCode::ProbePending,
                reason: Some("readiness probe pending"),
            }
        );

        // 2. Healthy after first refresh.
        let report = registry.refresh_all().await;
        assert!(report.public.ready);
        assert!(registry.is_ready());
        assert_eq!(
            registry.snapshot(),
            ReadinessSnapshot {
                ready: true,
                degraded: false,
                code: ReadinessCode::Ready,
                reason: None,
            }
        );

        // 3. Failure -> sanitized public reason, full error in private report.
        fail_probe.store(true, Ordering::Release);
        let report = registry.refresh_all().await;
        assert!(!report.public.ready);
        assert_eq!(report.public.code, ReadinessCode::ProbeFailed);
        assert_eq!(report.public.reason, Some("dependency check failed"));
        assert!(matches!(
            report.probes.first().map(|p| &p.outcome),
            Some(ProbeOutcome::Failed { error }) if error.contains("DB_DOWN")
        ));

        // 4. Recovery -> ready again.
        fail_probe.store(false, Ordering::Release);
        let report = registry.refresh_all().await;
        assert!(report.public.ready);
        assert_eq!(registry.snapshot().code, ReadinessCode::Ready);

        // 5. Custom max_age (8s) boundary -> fresh at 8s, stale at 8s + 1us.
        clock.advance_duration(Duration::from_secs(8));
        assert!(registry.is_ready());
        clock.advance_micros(1);
        assert!(!registry.is_ready());
        assert_eq!(registry.snapshot().code, ReadinessCode::ProbeStale);
        assert_eq!(registry.snapshot().reason, Some("readiness probe stale"));

        // 6. Fresh again, then shutdown overrides to ShuttingDown.
        let _ = registry.refresh_all().await;
        assert!(registry.is_ready());
        lifecycle.begin_shutdown();
        assert!(!registry.is_ready());
        assert_eq!(
            registry.snapshot(),
            ReadinessSnapshot {
                ready: false,
                degraded: false,
                code: ReadinessCode::ShuttingDown,
                reason: Some("shutting down"),
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn spawn_refresh_skips_duplicate_initial_tick_and_respects_custom_interval_and_shutdown()
    {
        let lifecycle = Arc::new(Lifecycle::default());
        let clock = EpochClock::fixed_secs(1_700_000_000);
        let interval = Duration::from_secs(7);
        let registry = ReadinessRegistry::with_clock(
            lifecycle.signal(),
            clock.clone(),
            interval,
            Duration::from_secs(20),
        );

        let runs = Arc::new(AtomicUsize::new(0));
        let runs_c = Arc::clone(&runs);
        registry
            .register_critical("dep", Duration::from_secs(1), move || {
                let runs = Arc::clone(&runs_c);
                async move {
                    runs.fetch_add(1, Ordering::AcqRel);
                    Ok::<(), &'static str>(())
                }
            })
            .expect("register dep");

        // Host startup performs initial refresh.
        let initial = registry.refresh_all().await;
        assert!(initial.public.ready);
        assert_eq!(runs.load(Ordering::Acquire), 1);

        // Spawning supervised periodic refresh must NOT immediately re-run probes on tick 0.
        let mut supervisor = TaskSupervisor::<String>::with_lifecycle(Arc::clone(&lifecycle));
        registry.spawn_refresh(&mut supervisor);
        tokio::task::yield_now().await;
        assert_eq!(
            runs.load(Ordering::Acquire),
            1,
            "spawn_refresh must not duplicate the initial startup refresh"
        );

        // Advance just shy of custom interval (7s) -> still no second refresh.
        tokio::time::advance(Duration::from_secs(6) + Duration::from_millis(900)).await;
        tokio::task::yield_now().await;
        assert_eq!(runs.load(Ordering::Acquire), 1);

        // Cross the 7s mark -> first periodic tick fires (total = 2).
        clock.advance_duration(interval);
        tokio::time::advance(Duration::from_millis(150)).await;
        while runs.load(Ordering::Acquire) < 2 {
            tokio::task::yield_now().await;
        }
        assert_eq!(runs.load(Ordering::Acquire), 2);
        assert!(registry.is_ready());

        // Cross another 7s -> second periodic tick fires (total = 3).
        clock.advance_duration(interval);
        tokio::time::advance(interval).await;
        while runs.load(Ordering::Acquire) < 3 {
            tokio::task::yield_now().await;
        }
        assert_eq!(runs.load(Ordering::Acquire), 3);

        // Shutdown stops the supervised refresh loop cleanly with no extra ticks.
        lifecycle.begin_shutdown();
        tokio::time::advance(Duration::from_secs(30)).await;
        supervisor
            .join_all()
            .await
            .expect("supervised refresh exits cleanly on shutdown");
        assert_eq!(runs.load(Ordering::Acquire), 3);
        assert!(!registry.is_ready());
    }

    #[tokio::test(start_paused = true)]
    async fn registry_handles_invalid_intervals_without_panicking() {
        // 1. Zero refresh_interval falls back to default and never panics on spawn_refresh.
        let lifecycle = Arc::new(Lifecycle::default());
        let clock = EpochClock::fixed_secs(1_700_000_000);
        let zero_reg = ReadinessRegistry::with_clock(
            lifecycle.signal(),
            clock.clone(),
            Duration::ZERO,
            Duration::ZERO,
        );
        assert_eq!(
            zero_reg.refresh_interval(),
            DEFAULT_READINESS_REFRESH_INTERVAL
        );

        let runs = Arc::new(AtomicUsize::new(0));
        let runs_c = Arc::clone(&runs);
        zero_reg
            .register_critical("zero-check", Duration::MAX, move || {
                let runs = Arc::clone(&runs_c);
                async move {
                    runs.fetch_add(1, Ordering::AcqRel);
                    Ok::<(), &'static str>(())
                }
            })
            .expect("register zero-check");

        let report = zero_reg.refresh_all().await;
        assert!(report.public.ready);
        // Zero max_age: still fresh at exact check timestamp, stale 1us later.
        clock.advance_micros(1);
        assert_eq!(zero_reg.snapshot().code, ReadinessCode::ProbeStale);

        let mut supervisor = TaskSupervisor::<String>::with_lifecycle(Arc::clone(&lifecycle));
        zero_reg.spawn_refresh(&mut supervisor);
        tokio::task::yield_now().await;
        assert_eq!(runs.load(Ordering::Acquire), 1);

        tokio::time::advance(DEFAULT_READINESS_REFRESH_INTERVAL + Duration::from_millis(5)).await;
        while runs.load(Ordering::Acquire) < 2 {
            tokio::task::yield_now().await;
        }
        assert_eq!(runs.load(Ordering::Acquire), 2);

        lifecycle.begin_shutdown();
        supervisor
            .join_all()
            .await
            .expect("zero-interval fallback exits cleanly");

        // 2. Duration::MAX refresh_interval & max_age clamp safely without Instant overflow panic.
        let lifecycle2 = Arc::new(Lifecycle::default());
        let huge_reg =
            ReadinessRegistry::with_clock(lifecycle2.signal(), clock, Duration::MAX, Duration::MAX);
        huge_reg
            .register_critical("huge-check", Duration::ZERO, || async {
                Ok::<(), &'static str>(())
            })
            .expect("register huge-check");
        let mut supervisor2 = TaskSupervisor::<String>::with_lifecycle(Arc::clone(&lifecycle2));
        huge_reg.spawn_refresh(&mut supervisor2);
        tokio::task::yield_now().await;
        lifecycle2.begin_shutdown();
        supervisor2
            .join_all()
            .await
            .expect("huge-interval registry exits cleanly without panicking");
    }

    #[tokio::test(start_paused = true)]
    async fn registry_holds_no_locks_across_await_and_avoids_abnormal_task_shutdown_race() {
        let lifecycle = Arc::new(Lifecycle::default());
        let clock = EpochClock::fixed_secs(1_700_000_000);
        let registry = ReadinessRegistry::with_clock(
            lifecycle.signal(),
            clock.clone(),
            Duration::from_secs(5),
            Duration::from_secs(15),
        );

        let (entered_tx, entered_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let entered_tx = Arc::new(std::sync::Mutex::new(Some(entered_tx)));
        let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));

        registry
            .register_critical("blocking-probe", Duration::from_secs(5), move || {
                let entered_tx = Arc::clone(&entered_tx);
                let release_rx = Arc::clone(&release_rx);
                async move {
                    if let Some(tx) = entered_tx.lock().expect("lock").take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = release_rx.lock().await.take() {
                        let _ = rx.await;
                    }
                    Ok::<(), &'static str>(())
                }
            })
            .expect("register blocking-probe");

        let reg_refresh = registry.clone();
        let refresh_task = tokio::spawn(async move { reg_refresh.refresh_all().await });

        entered_rx.await.expect("probe is suspended at await");

        // While `refresh_all` is suspended in a probe, reads and new registrations must not block.
        assert_eq!(registry.snapshot().code, ReadinessCode::ProbePending);
        registry
            .register_non_critical("late-probe", Duration::from_secs(1), || async {
                Ok::<(), &'static str>(())
            })
            .expect("register while refresh in-flight");

        let _ = release_tx.send(());
        let report = refresh_task.await.expect("refresh join");
        assert!(report.public.ready);
        assert!(report.public.degraded);

        // Periodic refresh picks up `late-probe` after one interval (5s).
        let mut supervisor = TaskSupervisor::<String>::with_lifecycle(Arc::clone(&lifecycle));
        registry.spawn_refresh(&mut supervisor);
        tokio::time::advance(Duration::from_secs(5) + Duration::from_millis(5)).await;
        while registry.snapshot().degraded {
            tokio::task::yield_now().await;
        }
        assert_eq!(registry.snapshot().code, ReadinessCode::Ready);

        // Race scenario: a slow probe is in-flight during a periodic refresh when a sibling
        // critical task fails abnormally and escalates shutdown. The refresh task must abort
        // the in-flight probe promptly and NOT hang or mask the critical task's error.
        let (slow_started_tx, slow_started_rx) = oneshot::channel::<()>();
        let slow_started_tx = Arc::new(std::sync::Mutex::new(Some(slow_started_tx)));
        registry
            .register_non_critical("very-slow-probe", Duration::from_secs(60), move || {
                let tx = Arc::clone(&slow_started_tx);
                async move {
                    if let Some(sender) = tx.lock().expect("lock").take() {
                        let _ = sender.send(());
                    }
                    std::future::pending::<Result<(), &'static str>>().await
                }
            })
            .expect("register very-slow-probe");

        let (crash_tx, crash_rx) = oneshot::channel::<()>();
        supervisor.spawn_critical("sibling-worker", async move {
            let _ = crash_rx.await;
            Err("worker crashed".to_owned())
        });

        // Trigger the next periodic refresh so `very-slow-probe` is actively in-flight.
        tokio::time::advance(Duration::from_secs(5)).await;
        slow_started_rx
            .await
            .expect("very-slow-probe entered in-flight");

        // Crash the sibling task -> triggers lifecycle shutdown while probe is still pending.
        let _ = crash_tx.send(());
        let err = supervisor
            .join_all()
            .await
            .expect_err("sibling failure must propagate without hanging on slow probe");
        assert!(
            matches!(err, TaskSupervisionError::Task(ref msg) if msg == "worker crashed"),
            "expected sibling worker error, got {err:?}"
        );
        assert!(!registry.is_ready());
        assert_eq!(registry.snapshot().code, ReadinessCode::ShuttingDown);

        // Direct `refresh_all` call while shutting down returns immediately with ShuttingDown.
        let post_shutdown = registry.refresh_all().await;
        assert!(!post_shutdown.public.ready);
        assert_eq!(post_shutdown.public.code, ReadinessCode::ShuttingDown);

        // Direct `refresh_all` interrupted mid-flight by shutdown aborts pending probes promptly.
        let lifecycle3 = Arc::new(Lifecycle::default());
        let direct_reg = ReadinessRegistry::with_clock(
            lifecycle3.signal(),
            clock,
            Duration::from_secs(5),
            Duration::from_secs(15),
        );
        let (direct_started_tx, direct_started_rx) = oneshot::channel::<()>();
        let direct_started_tx = Arc::new(std::sync::Mutex::new(Some(direct_started_tx)));
        direct_reg
            .register_critical("hanging-probe", Duration::from_secs(60), move || {
                let tx = Arc::clone(&direct_started_tx);
                async move {
                    if let Some(sender) = tx.lock().expect("lock").take() {
                        let _ = sender.send(());
                    }
                    std::future::pending::<Result<(), &'static str>>().await
                }
            })
            .expect("register hanging-probe");

        let dr = direct_reg.clone();
        let direct_task = tokio::spawn(async move { dr.refresh_all().await });
        direct_started_rx
            .await
            .expect("hanging-probe entered in-flight");
        lifecycle3.begin_shutdown();
        let aborted_report = direct_task
            .await
            .expect("direct refresh_all returns promptly");
        assert!(!aborted_report.public.ready);
        assert_eq!(aborted_report.public.code, ReadinessCode::ShuttingDown);
        assert_eq!(
            aborted_report.probes.first().map(|p| p.code),
            Some(ReadinessCode::ProbePending)
        );
    }
}
