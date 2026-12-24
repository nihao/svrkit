//! Readiness state machine, multi-probe concurrent [`ReadinessRegistry`], and legacy
//! [`Readiness`] / [`ReadinessMonitor`] compatibility wrappers.
//!
//! [`ReadinessState`] is completely pure and deterministic: it uses explicit microsecond
//! timestamps (typically sourced from [`crate::clock::EpochClock`]) and produces both a
//! sanitized [`PublicReadinessSnapshot`] (safe for external HTTP `/health/ready` responses)
//! and detailed internal [`ReadinessReport`] diagnostics.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

#[cfg(feature = "tokio")]
use std::collections::HashMap;
#[cfg(feature = "tokio")]
use std::future::Future;
#[cfg(feature = "tokio")]
use std::pin::Pin;
#[cfg(feature = "tokio")]
use std::sync::{Arc, RwLock};
#[cfg(feature = "tokio")]
use std::time::Instant;

#[cfg(feature = "tokio")]
use tokio::task::{JoinHandle, JoinSet};
#[cfg(feature = "tokio")]
use tokio::time::{MissedTickBehavior, interval};

#[cfg(feature = "tokio")]
use crate::clock::EpochClock;
#[cfg(feature = "tokio")]
use crate::lifecycle::ShutdownSignal;
#[cfg(feature = "tokio")]
use crate::supervisor::{PeriodicTask, TaskSupervisor};

/// Default interval between periodic readiness probe refreshes.
pub const DEFAULT_READINESS_REFRESH_INTERVAL: Duration = Duration::from_secs(5);
/// Default maximum age before a successful readiness snapshot becomes stale.
pub const DEFAULT_READINESS_MAX_AGE: Duration = Duration::from_secs(15);

/// Point-in-time readiness status returned by [`Readiness::snapshot`],
/// [`ReadinessMonitor::snapshot`], and [`ReadinessRegistry::snapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadinessSnapshot {
    pub ready: bool,
    pub reason: Option<String>,
}

/// Whether a readiness probe failure makes the whole service unready.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProbeCriticality {
    /// Failure, timeout, pending, or staleness marks the service unready.
    #[default]
    Critical,
    /// Failure, timeout, pending, or staleness marks the service degraded while remaining ready.
    NonCritical,
}

/// Static specification of a named readiness probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeSpec {
    pub name: String,
    pub criticality: ProbeCriticality,
    pub timeout: Duration,
    pub max_age: Option<Duration>,
}

impl ProbeSpec {
    /// Creates a critical probe specification with an independent `timeout`.
    #[must_use]
    pub fn critical(name: impl Into<String>, timeout: Duration) -> Self {
        Self {
            name: name.into(),
            criticality: ProbeCriticality::Critical,
            timeout,
            max_age: None,
        }
    }

    /// Creates a non-critical probe specification with an independent `timeout`.
    #[must_use]
    pub fn non_critical(name: impl Into<String>, timeout: Duration) -> Self {
        Self {
            name: name.into(),
            criticality: ProbeCriticality::NonCritical,
            timeout,
            max_age: None,
        }
    }

    /// Overrides the staleness window (`max_age`) for this probe.
    #[must_use]
    pub const fn with_max_age(mut self, max_age: Duration) -> Self {
        self.max_age = Some(max_age);
        self
    }
}

/// Errors returned when registering a readiness probe.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReadinessRegistrationError {
    #[error("readiness probe name must not be empty")]
    EmptyName,
    #[error("readiness probe `{name}` is already registered")]
    DuplicateProbe { name: String },
}

/// Stable internal diagnostic code classifying readiness state without leaking secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadinessCode {
    Ready,
    Degraded,
    ShuttingDown,
    ProbePending,
    ProbeFailed,
    ProbeTimedOut,
    ProbeStale,
}

impl ReadinessCode {
    /// Stable uppercase code suitable for logs, metrics, and internal diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "READY",
            Self::Degraded => "DEGRADED",
            Self::ShuttingDown => "SHUTTING_DOWN",
            Self::ProbePending => "PROBE_PENDING",
            Self::ProbeFailed => "PROBE_FAILED",
            Self::ProbeTimedOut => "PROBE_TIMED_OUT",
            Self::ProbeStale => "PROBE_STALE",
        }
    }

    /// Sanitized static public reason suitable for external HTTP `/health/ready` responses.
    #[must_use]
    pub const fn public_reason(self) -> Option<&'static str> {
        match self {
            Self::Ready | Self::Degraded => None,
            Self::ShuttingDown => Some("shutting down"),
            Self::ProbePending => Some("readiness probe pending"),
            Self::ProbeFailed => Some("dependency check failed"),
            Self::ProbeTimedOut => Some("dependency check timed out"),
            Self::ProbeStale => Some("readiness probe stale"),
        }
    }
}

impl fmt::Display for ReadinessCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.public_reason().unwrap_or(self.as_str()))
    }
}

/// Sanitized public readiness view safe to return to untrusted callers.
///
/// Uses static reason strings so internal probe error messages (connection strings,
/// hostnames, SQL errors) can never leak externally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicReadinessSnapshot {
    pub ready: bool,
    pub degraded: bool,
    pub code: ReadinessCode,
    pub reason: Option<&'static str>,
}

impl PublicReadinessSnapshot {
    /// Converts this sanitized snapshot into the legacy [`ReadinessSnapshot`].
    #[must_use]
    pub fn to_legacy_snapshot(&self) -> ReadinessSnapshot {
        ReadinessSnapshot {
            ready: self.ready,
            reason: self.reason.map(str::to_owned),
        }
    }
}

/// Outcome recorded from a single probe execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeCheckResult {
    Healthy,
    Failed(String),
    TimedOut(Duration),
}

/// Evaluated status of a single probe at a specific timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    Pending,
    Healthy,
    Failed {
        error: String,
    },
    TimedOut {
        timeout: Duration,
    },
    Stale {
        age_micros: i64,
        max_age_micros: i64,
    },
}

/// Internal per-probe diagnostic entry included in [`ReadinessReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeDiagnostic {
    pub name: String,
    pub criticality: ProbeCriticality,
    pub code: ReadinessCode,
    pub outcome: ProbeOutcome,
    pub checked_at_micros: Option<i64>,
    pub latency_micros: Option<u64>,
}

/// Full readiness evaluation containing both the sanitized public view and internal per-probe codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadinessReport {
    pub public: PublicReadinessSnapshot,
    pub evaluated_at_micros: i64,
    pub probes: Vec<ProbeDiagnostic>,
}

impl ReadinessReport {
    /// Converts the sanitized public portion into the legacy [`ReadinessSnapshot`].
    #[must_use]
    pub fn to_legacy_snapshot(&self) -> ReadinessSnapshot {
        self.public.to_legacy_snapshot()
    }
}

#[derive(Debug, Clone)]
struct ProbeEntry {
    spec: ProbeSpec,
    last_result: Option<ProbeCheckResult>,
    checked_at_micros: Option<i64>,
    latency_micros: Option<u64>,
}

/// Pure, explicit-clock multi-probe readiness state machine.
#[derive(Debug, Clone)]
pub struct ReadinessState {
    default_max_age: Duration,
    probes: BTreeMap<String, ProbeEntry>,
}

impl ReadinessState {
    /// Creates an empty [`ReadinessState`] with `default_max_age` for staleness detection.
    #[must_use]
    pub fn new(default_max_age: Duration) -> Self {
        Self {
            default_max_age,
            probes: BTreeMap::new(),
        }
    }

    /// Registers a named probe specification.
    ///
    /// Rejects empty/whitespace-only names and duplicate probe registrations.
    pub fn register(&mut self, spec: ProbeSpec) -> Result<(), ReadinessRegistrationError> {
        let trimmed = spec.name.trim();
        if trimmed.is_empty() {
            return Err(ReadinessRegistrationError::EmptyName);
        }
        let name = trimmed.to_owned();
        if self.probes.contains_key(&name) {
            return Err(ReadinessRegistrationError::DuplicateProbe { name });
        }
        let normalized = ProbeSpec {
            name: name.clone(),
            ..spec
        };
        self.probes.insert(
            name,
            ProbeEntry {
                spec: normalized,
                last_result: None,
                checked_at_micros: None,
                latency_micros: None,
            },
        );
        Ok(())
    }

    /// Returns the number of registered probes.
    #[must_use]
    pub fn probe_count(&self) -> usize {
        self.probes.len()
    }

    /// Returns `true` if a probe named `name` is registered.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.probes.contains_key(name)
    }

    /// Records the result of executing probe `name` at explicit timestamp `checked_at_micros`.
    ///
    /// Returns `false` if `name` is not registered.
    pub fn record_result(
        &mut self,
        name: &str,
        result: ProbeCheckResult,
        checked_at_micros: i64,
        latency_micros: u64,
    ) -> bool {
        let Some(entry) = self.probes.get_mut(name) else {
            return false;
        };
        entry.last_result = Some(result);
        entry.checked_at_micros = Some(checked_at_micros);
        entry.latency_micros = Some(latency_micros);
        true
    }

    /// Evaluates all registered probes at `now_micros` and produces a [`ReadinessReport`].
    #[must_use]
    pub fn evaluate(&self, now_micros: i64, shutting_down: bool) -> ReadinessReport {
        let mut diagnostics = Vec::with_capacity(self.probes.len());
        let mut worst_critical: Option<ReadinessCode> = None;
        let mut any_non_critical_unhealthy = false;

        for entry in self.probes.values() {
            let max_age = entry.spec.max_age.unwrap_or(self.default_max_age);
            let max_age_micros = duration_to_micros(max_age);
            let (code, outcome) = evaluate_entry(entry, now_micros, max_age_micros);

            if code != ReadinessCode::Ready {
                match entry.spec.criticality {
                    ProbeCriticality::Critical => {
                        worst_critical = Some(match worst_critical {
                            Some(prev) => higher_severity(prev, code),
                            None => code,
                        });
                    }
                    ProbeCriticality::NonCritical => {
                        any_non_critical_unhealthy = true;
                    }
                }
            }

            diagnostics.push(ProbeDiagnostic {
                name: entry.spec.name.clone(),
                criticality: entry.spec.criticality,
                code,
                outcome,
                checked_at_micros: entry.checked_at_micros,
                latency_micros: entry.latency_micros,
            });
        }

        let public = if shutting_down {
            PublicReadinessSnapshot {
                ready: false,
                degraded: false,
                code: ReadinessCode::ShuttingDown,
                reason: ReadinessCode::ShuttingDown.public_reason(),
            }
        } else if let Some(code) = worst_critical {
            PublicReadinessSnapshot {
                ready: false,
                degraded: any_non_critical_unhealthy,
                code,
                reason: code.public_reason(),
            }
        } else if any_non_critical_unhealthy {
            PublicReadinessSnapshot {
                ready: true,
                degraded: true,
                code: ReadinessCode::Degraded,
                reason: None,
            }
        } else {
            PublicReadinessSnapshot {
                ready: true,
                degraded: false,
                code: ReadinessCode::Ready,
                reason: None,
            }
        };

        ReadinessReport {
            public,
            evaluated_at_micros: now_micros,
            probes: diagnostics,
        }
    }

    /// Evaluates only the sanitized [`PublicReadinessSnapshot`] at `now_micros`.
    #[must_use]
    pub fn public_snapshot(&self, now_micros: i64, shutting_down: bool) -> PublicReadinessSnapshot {
        self.evaluate(now_micros, shutting_down).public
    }

    /// Returns `true` iff the service is ready at `now_micros`.
    #[must_use]
    pub fn is_ready(&self, now_micros: i64, shutting_down: bool) -> bool {
        self.public_snapshot(now_micros, shutting_down).ready
    }
}

fn duration_to_micros(duration: Duration) -> i64 {
    i64::try_from(duration.as_micros()).unwrap_or(i64::MAX)
}

fn evaluate_entry(
    entry: &ProbeEntry,
    now_micros: i64,
    max_age_micros: i64,
) -> (ReadinessCode, ProbeOutcome) {
    match (&entry.last_result, entry.checked_at_micros) {
        (None, _) | (_, None) => (ReadinessCode::ProbePending, ProbeOutcome::Pending),
        (Some(ProbeCheckResult::Failed(error)), _) => (
            ReadinessCode::ProbeFailed,
            ProbeOutcome::Failed {
                error: error.clone(),
            },
        ),
        (Some(ProbeCheckResult::TimedOut(timeout)), _) => (
            ReadinessCode::ProbeTimedOut,
            ProbeOutcome::TimedOut { timeout: *timeout },
        ),
        (Some(ProbeCheckResult::Healthy), Some(checked_at)) => {
            let age_micros = now_micros.saturating_sub(checked_at).max(0);
            if age_micros > max_age_micros {
                (
                    ReadinessCode::ProbeStale,
                    ProbeOutcome::Stale {
                        age_micros,
                        max_age_micros,
                    },
                )
            } else {
                (ReadinessCode::Ready, ProbeOutcome::Healthy)
            }
        }
    }
}

const fn severity_rank(code: ReadinessCode) -> u8 {
    match code {
        ReadinessCode::ShuttingDown => 5,
        ReadinessCode::ProbeFailed => 4,
        ReadinessCode::ProbeTimedOut => 3,
        ReadinessCode::ProbeStale => 2,
        ReadinessCode::ProbePending => 1,
        ReadinessCode::Degraded | ReadinessCode::Ready => 0,
    }
}

const fn higher_severity(a: ReadinessCode, b: ReadinessCode) -> ReadinessCode {
    if severity_rank(a) >= severity_rank(b) {
        a
    } else {
        b
    }
}

// ---------- Async ReadinessRegistry (feature = "tokio") ----------

#[cfg(feature = "tokio")]
type BoxProbeFuture = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'static>>;
#[cfg(feature = "tokio")]
type ProbeRunner = Arc<dyn Fn() -> BoxProbeFuture + Send + Sync + 'static>;

#[cfg(feature = "tokio")]
struct RegisteredProbe {
    name: String,
    timeout: Duration,
    runner: ProbeRunner,
}

#[cfg(feature = "tokio")]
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
///
/// registry.register_critical("database", Duration::from_secs(2), || async {
///     Ok::<(), &'static str>(())
/// })?;
/// registry.register_non_critical("cache", Duration::from_secs(1), || async {
///     Err::<(), &'static str>("redis://internal:6379 timeout")
/// })?;
///
/// // Prime once at startup (or run inside `HostContext::readiness.spawn_supervised`
/// // via `registry.refresh_and_check()`), and keep refreshed via `TaskSupervisor`:
/// let report = registry.refresh_all().await;
/// assert!(report.public.ready);
/// assert!(report.public.degraded);
/// assert_eq!(report.public.reason, None);
///
/// let mut supervisor = TaskSupervisor::<String>::with_lifecycle(Arc::clone(&lifecycle));
/// registry.spawn_refresh(&mut supervisor);
/// lifecycle.begin_shutdown();
/// supervisor.join_all().await?;
/// assert!(!registry.is_ready());
/// # Ok(())
/// # }
/// ```
#[cfg(feature = "tokio")]
#[derive(Clone)]
pub struct ReadinessRegistry {
    inner: Arc<ReadinessRegistryInner>,
}

#[cfg(feature = "tokio")]
impl fmt::Debug for ReadinessRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let probe_count = self
            .inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .probe_count();
        f.debug_struct("ReadinessRegistry")
            .field("probe_count", &probe_count)
            .field("refresh_interval", &self.inner.refresh_interval)
            .field("shutting_down", &self.inner.shutdown.is_shutting_down())
            .finish()
    }
}

#[cfg(feature = "tokio")]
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

    /// Returns the sanitized [`PublicReadinessSnapshot`] safe for external health endpoints.
    #[must_use]
    pub fn public_snapshot(&self) -> PublicReadinessSnapshot {
        self.report().public
    }

    /// Returns the legacy [`ReadinessSnapshot`] derived from [`Self::public_snapshot`].
    #[must_use]
    pub fn snapshot(&self) -> ReadinessSnapshot {
        self.public_snapshot().to_legacy_snapshot()
    }

    /// Returns `true` iff the service is ready according to all critical probes and shutdown state.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.public_snapshot().ready
    }

    /// Concurrently executes every registered probe with its own independent timeout and updates
    /// the readiness state without holding any lock across `.await`.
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

        let mut join_set = JoinSet::new();
        let mut task_names = HashMap::with_capacity(snapshot_probes.len());

        for (name, timeout, runner) in snapshot_probes {
            let clock = self.inner.clock.clone();
            let probe_name = name.clone();
            let abort_handle = join_set.spawn(async move {
                let started = clock.now_micros();
                let outcome = match tokio::time::timeout(timeout, runner()).await {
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

        while let Some(joined) = join_set.join_next().await {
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
                Err(join_err) => {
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
            }
        }

        self.report()
    }

    /// Runs [`Self::refresh_all`] and returns `Ok(())` when ready or `Err(code)` with the
    /// sanitized [`ReadinessCode`] when unready.
    ///
    /// Designed to bridge directly into legacy [`ReadinessMonitor::spawn_supervised`] or host
    /// startup checks without leaking internal probe error details.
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

// ---------- Legacy 0.2 Compatibility: Readiness & ReadinessMonitor ----------

#[cfg(feature = "tokio")]
#[derive(Clone, Debug, Default)]
struct LegacyReadinessState {
    ready: bool,
    reason: Option<String>,
    refreshed_at: Option<Instant>,
}

/// Cloneable handle queried by readiness endpoints.
///
/// Automatically reports unready while shutting down or when the last probe snapshot
/// is older than `max_age`.
#[cfg(feature = "tokio")]
#[derive(Clone, Debug)]
pub struct Readiness {
    snapshot: Arc<RwLock<LegacyReadinessState>>,
    shutdown: ShutdownSignal,
    max_age: Duration,
}

#[cfg(feature = "tokio")]
impl Readiness {
    /// Captures the current [`ReadinessSnapshot`], accounting for shutdown and probe staleness.
    #[must_use]
    pub fn snapshot(&self) -> ReadinessSnapshot {
        if self.shutdown.is_shutting_down() {
            return ReadinessSnapshot {
                ready: false,
                reason: Some("shutting down".to_owned()),
            };
        }
        let cur = self
            .snapshot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if cur.ready {
            if cur
                .refreshed_at
                .is_some_and(|at| at.elapsed() <= self.max_age)
            {
                ReadinessSnapshot {
                    ready: true,
                    reason: None,
                }
            } else {
                ReadinessSnapshot {
                    ready: false,
                    reason: Some("readiness probe stale".to_owned()),
                }
            }
        } else {
            ReadinessSnapshot {
                ready: false,
                reason: cur
                    .reason
                    .or_else(|| Some("readiness probe pending".to_owned())),
            }
        }
    }

    /// Returns `true` iff the service is not shutting down and has a fresh passing probe.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.snapshot().ready
    }
}

/// Periodic readiness probe runner updating a shared [`Readiness`] snapshot.
#[cfg(feature = "tokio")]
#[derive(Clone, Debug)]
pub struct ReadinessMonitor {
    readiness: Readiness,
    refresh_interval: Duration,
}

#[cfg(feature = "tokio")]
impl ReadinessMonitor {
    /// Creates a [`ReadinessMonitor`] with default intervals (`5s` refresh, `15s` max age).
    #[must_use]
    pub fn new(shutdown: ShutdownSignal) -> Self {
        Self::with_intervals(
            shutdown,
            DEFAULT_READINESS_REFRESH_INTERVAL,
            DEFAULT_READINESS_MAX_AGE,
        )
    }

    /// Creates a [`ReadinessMonitor`] with custom refresh interval and staleness window.
    #[must_use]
    pub fn with_intervals(
        shutdown: ShutdownSignal,
        refresh_interval: Duration,
        max_age: Duration,
    ) -> Self {
        Self {
            readiness: Readiness {
                snapshot: Arc::new(RwLock::new(LegacyReadinessState::default())),
                shutdown,
                max_age,
            },
            refresh_interval,
        }
    }

    /// Returns a cloneable [`Readiness`] handle suitable for HTTP health endpoints.
    #[must_use]
    pub fn handle(&self) -> Readiness {
        self.readiness.clone()
    }

    /// Returns the current [`ReadinessSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> ReadinessSnapshot {
        self.readiness.snapshot()
    }

    /// Returns `true` iff the service is currently ready.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.readiness.is_ready()
    }

    /// Executes `probe` once and updates the readiness snapshot.
    pub async fn refresh_once<F, Fut, E>(&self, probe: F) -> Result<(), E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(), E>>,
        E: fmt::Display,
    {
        let result = probe().await;
        let next_state = match &result {
            Ok(()) => LegacyReadinessState {
                ready: true,
                reason: None,
                refreshed_at: Some(Instant::now()),
            },
            Err(err) => LegacyReadinessState {
                ready: false,
                reason: Some(err.to_string()),
                refreshed_at: Some(Instant::now()),
            },
        };
        *self
            .readiness
            .snapshot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next_state;
        match &result {
            Ok(()) => tracing::debug!(
                event_code = "SERVICE_READINESS_SUCCEEDED",
                "service is ready"
            ),
            Err(err) => tracing::warn!(
                event_code = "SERVICE_READINESS_FAILED",
                error_code = %err,
                "service is not ready"
            ),
        }
        result
    }

    async fn run_refresh_loop<P, Fut, ErrValue>(&self, probe: &mut P)
    where
        P: FnMut() -> Fut,
        Fut: Future<Output = Result<(), ErrValue>>,
        ErrValue: fmt::Display,
    {
        let mut ticker = interval(self.refresh_interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                () = self.readiness.shutdown.cancelled() => break,
                _ = ticker.tick() => {
                    if self.readiness.shutdown.is_shutting_down() {
                        break;
                    }
                    let _ = self.refresh_once(&mut *probe).await;
                }
            }
        }
    }

    /// Spawns a detached background task that refreshes readiness until shutdown is signalled.
    #[must_use]
    pub fn spawn<F, Fut, E>(self, mut probe: F) -> JoinHandle<()>
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), E>> + Send + 'static,
        E: fmt::Display + Send + 'static,
    {
        tokio::spawn(async move {
            self.run_refresh_loop(&mut probe).await;
        })
    }

    /// Spawns the readiness refresh loop onto `supervisor` instead of a detached task.
    ///
    /// If the refresh loop terminates unexpectedly while `!shutdown.is_shutting_down()` (or panics),
    /// returns `Err(on_unexpected_exit())` (or a join error) and immediately triggers
    /// [`TaskSupervisor::early_exit`].
    pub fn spawn_supervised<E, P, Fut, ErrValue, F>(
        &self,
        supervisor: &mut TaskSupervisor<E>,
        mut probe: P,
        on_unexpected_exit: F,
    ) where
        E: Send + 'static,
        P: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), ErrValue>> + Send + 'static,
        ErrValue: fmt::Display + Send + 'static,
        F: FnOnce() -> E + Send + 'static,
    {
        let monitor = self.clone();
        supervisor.spawn(async move {
            monitor.run_refresh_loop(&mut probe).await;
            if !monitor.readiness.shutdown.is_shutting_down() {
                return Err(on_unexpected_exit());
            }
            Ok(())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_readiness_state_handles_registration_criticality_staleness_and_shutdown() {
        let mut state = ReadinessState::new(Duration::from_secs(10));

        assert_eq!(
            state.register(ProbeSpec::critical("   ", Duration::from_secs(1))),
            Err(ReadinessRegistrationError::EmptyName)
        );
        state
            .register(ProbeSpec::critical("db", Duration::from_secs(2)))
            .expect("register db");
        assert_eq!(
            state.register(ProbeSpec::critical("db", Duration::from_secs(2))),
            Err(ReadinessRegistrationError::DuplicateProbe {
                name: "db".to_owned()
            })
        );
        state
            .register(ProbeSpec::non_critical("cache", Duration::from_secs(1)))
            .expect("register cache");
        assert_eq!(state.probe_count(), 2);
        assert!(state.contains("db"));

        // Pending before first check.
        let t0 = 1_700_000_000_000_000_i64;
        let report = state.evaluate(t0, false);
        assert!(!report.public.ready);
        assert_eq!(report.public.code, ReadinessCode::ProbePending);
        assert_eq!(report.public.reason, Some("readiness probe pending"));

        // Critical healthy + non-critical failing -> ready & degraded, secret error never leaks.
        assert!(state.record_result("db", ProbeCheckResult::Healthy, t0, 500));
        assert!(state.record_result(
            "cache",
            ProbeCheckResult::Failed("redis://secret:pass@10.0.0.8:6379 refused".to_owned()),
            t0,
            1_200,
        ));
        let report = state.evaluate(t0 + 5_000_000, false);
        assert!(report.public.ready);
        assert!(report.public.degraded);
        assert_eq!(report.public.code, ReadinessCode::Degraded);
        assert_eq!(report.public.reason, None);

        // Advance past max_age (10s) -> critical probe becomes stale.
        let report = state.evaluate(t0 + 10_000_001, false);
        assert!(!report.public.ready);
        assert_eq!(report.public.code, ReadinessCode::ProbeStale);
        assert_eq!(report.public.reason, Some("readiness probe stale"));

        // Critical failure -> sanitized public snapshot, internal detail preserved in report.probes.
        assert!(state.record_result(
            "db",
            ProbeCheckResult::Failed("postgres://admin:secret@db.internal/app down".to_owned()),
            t0 + 11_000_000,
            800,
        ));
        let report = state.evaluate(t0 + 11_000_000, false);
        assert!(!report.public.ready);
        assert_eq!(report.public.code, ReadinessCode::ProbeFailed);
        assert_eq!(report.public.reason, Some("dependency check failed"));
        assert!(!report.public.reason.unwrap_or("").contains("secret"));
        let db_diag = report
            .probes
            .iter()
            .find(|p| p.name == "db")
            .expect("db diag");
        assert!(matches!(
            &db_diag.outcome,
            ProbeOutcome::Failed { error } if error.contains("db.internal")
        ));

        // Shutdown short-circuits even when probes are healthy.
        assert!(state.record_result("db", ProbeCheckResult::Healthy, t0 + 12_000_000, 100));
        assert!(state.record_result("cache", ProbeCheckResult::Healthy, t0 + 12_000_000, 100));
        assert!(state.is_ready(t0 + 12_000_000, false));
        let shutdown_snap = state.public_snapshot(t0 + 12_000_000, true);
        assert!(!shutdown_snap.ready);
        assert_eq!(shutdown_snap.code, ReadinessCode::ShuttingDown);
        assert_eq!(shutdown_snap.reason, Some("shutting down"));

        // Per-probe `max_age` override takes precedence over `default_max_age`.
        state
            .register(
                ProbeSpec::critical("short-ttl", Duration::from_secs(1))
                    .with_max_age(Duration::from_secs(2)),
            )
            .expect("register short-ttl");
        assert!(state.record_result("short-ttl", ProbeCheckResult::Healthy, t0 + 12_000_000, 50));
        assert!(state.is_ready(t0 + 14_000_000, false));
        let override_stale = state.public_snapshot(t0 + 14_000_001, false);
        assert!(!override_stale.ready);
        assert_eq!(override_stale.code, ReadinessCode::ProbeStale);
    }

    #[cfg(feature = "tokio")]
    mod async_tests {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use tokio::sync::{Barrier, oneshot};

        use crate::lifecycle::Lifecycle;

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

            let report = registry.refresh_all().await;
            // Critical `db` succeeded, non-critical `search` timed out after 2s -> ready & degraded.
            assert!(report.public.ready);
            assert!(report.public.degraded);
            assert_eq!(report.public.code, ReadinessCode::Degraded);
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
            let stale = registry.public_snapshot();
            assert!(!stale.ready);
            assert_eq!(stale.code, ReadinessCode::ProbeStale);
            assert_eq!(stale.reason, Some("readiness probe stale"));

            // Shutdown short-circuits immediately.
            lifecycle.begin_shutdown();
            let shutting = registry.public_snapshot();
            assert!(!shutting.ready);
            assert_eq!(shutting.code, ReadinessCode::ShuttingDown);
        }

        #[tokio::test(start_paused = true)]
        async fn registry_critical_timeout_failure_panic_and_host_monitor_bridge() {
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
                registry.snapshot().reason.as_deref(),
                Some("dependency check timed out")
            );

            // Critical failure overrides timeout severity and stays sanitized.
            should_fail.store(true, Ordering::Release);
            let res = registry.refresh_and_check().await;
            assert_eq!(res, Err(ReadinessCode::ProbeFailed));
            let legacy = registry.snapshot();
            assert!(!legacy.ready);
            assert_eq!(legacy.reason.as_deref(), Some("dependency check failed"));
            assert!(!legacy.reason.unwrap_or_default().contains("secret"));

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
                    #[expect(unreachable_code)]
                    Ok::<(), &'static str>(())
                })
                .expect("register panicky");
            let report = panic_reg.refresh_all().await;
            assert!(!report.public.ready);
            assert_eq!(report.public.code, ReadinessCode::ProbeFailed);
        }

        #[tokio::test]
        async fn registry_holds_no_locks_across_await_and_integrates_with_supervisor() {
            let lifecycle = Arc::new(Lifecycle::default());
            let clock = EpochClock::fixed_secs(1_700_000_000);
            let registry = ReadinessRegistry::with_clock(
                lifecycle.signal(),
                clock,
                Duration::from_secs(60),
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
            assert_eq!(registry.public_snapshot().code, ReadinessCode::ProbePending);
            registry
                .register_non_critical("late-probe", Duration::from_secs(1), || async {
                    Ok::<(), &'static str>(())
                })
                .expect("register while refresh in-flight");

            let _ = release_tx.send(());
            let report = refresh_task.await.expect("refresh join");
            assert!(report.public.ready);
            assert!(report.public.degraded);

            // Periodic refresh loop via TaskSupervisor primes late-probe and exits on shutdown.
            let mut supervisor = TaskSupervisor::<String>::with_lifecycle(Arc::clone(&lifecycle));
            registry.spawn_refresh(&mut supervisor);
            while registry.public_snapshot().degraded {
                tokio::task::yield_now().await;
            }
            assert_eq!(registry.public_snapshot().code, ReadinessCode::Ready);

            lifecycle.begin_shutdown();
            supervisor
                .join_all()
                .await
                .expect("supervised refresh exits cleanly on shutdown");
            assert!(!registry.is_ready());
        }

        #[tokio::test]
        async fn legacy_readiness_transitions_across_probe_staleness_and_shutdown() {
            let lifecycle = Arc::new(Lifecycle::default());
            let monitor = ReadinessMonitor::with_intervals(
                lifecycle.signal(),
                Duration::from_millis(15),
                Duration::from_millis(40),
            );
            let handle = monitor.handle();
            assert!(!handle.is_ready());
            assert_eq!(
                handle.snapshot().reason.as_deref(),
                Some("readiness probe pending")
            );

            monitor
                .refresh_once(|| async { Ok::<(), &'static str>(()) })
                .await
                .expect("probe succeeds");
            assert!(handle.is_ready());
            assert_eq!(
                monitor.snapshot(),
                ReadinessSnapshot {
                    ready: true,
                    reason: None
                }
            );

            let err = monitor
                .refresh_once(|| async { Err::<(), &'static str>("DB_DOWN") })
                .await
                .expect_err("probe fails");
            assert_eq!(err, "DB_DOWN");
            assert!(!handle.is_ready());
            assert_eq!(handle.snapshot().reason.as_deref(), Some("DB_DOWN"));

            monitor
                .refresh_once(|| async { Ok::<(), &'static str>(()) })
                .await
                .expect("probe recovers");
            assert!(handle.is_ready());

            lifecycle.begin_shutdown();
            assert!(!handle.is_ready());
            assert_eq!(handle.snapshot().reason.as_deref(), Some("shutting down"));
        }

        #[tokio::test]
        async fn legacy_readiness_monitor_spawn_stops_on_shutdown() {
            let lifecycle = Arc::new(Lifecycle::default());
            let monitor = ReadinessMonitor::with_intervals(
                lifecycle.signal(),
                Duration::from_secs(60),
                Duration::from_secs(5),
            );
            let handle = monitor.handle();
            let probes = Arc::new(AtomicUsize::new(0));
            let probes_clone = Arc::clone(&probes);
            let (first_tx, first_rx) = oneshot::channel::<()>();
            let first_tx = Arc::new(std::sync::Mutex::new(Some(first_tx)));

            let task = monitor.spawn(move || {
                let counter = Arc::clone(&probes_clone);
                let tx = Arc::clone(&first_tx);
                async move {
                    counter.fetch_add(1, Ordering::AcqRel);
                    if let Some(sender) = tx.lock().expect("lock").take() {
                        let _ = sender.send(());
                    }
                    Ok::<(), &'static str>(())
                }
            });

            first_rx.await.expect("first probe ran");
            // Wait briefly for refresh_once to write snapshot after probe future completes.
            while !handle.is_ready() {
                tokio::task::yield_now().await;
            }
            assert!(probes.load(Ordering::Acquire) >= 1);

            lifecycle.begin_shutdown();
            task.await.expect("task joins cleanly");
            assert!(!handle.is_ready());
        }
    }
}
