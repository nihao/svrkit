//! Pure, zero-Tokio, explicit-clock multi-probe readiness state machine (`SK-AR-02`).

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

/// Default interval between periodic readiness probe refreshes.
pub const DEFAULT_READINESS_REFRESH_INTERVAL: Duration = Duration::from_secs(5);
/// Default maximum age before a successful readiness snapshot becomes stale.
pub const DEFAULT_READINESS_MAX_AGE: Duration = Duration::from_secs(15);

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

/// Stable diagnostic code classifying readiness state without leaking secrets.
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadinessSnapshot {
    pub ready: bool,
    pub degraded: bool,
    pub code: ReadinessCode,
    pub reason: Option<&'static str>,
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

/// Full readiness evaluation containing both the sanitized public view and internal per-probe diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadinessReport {
    pub public: ReadinessSnapshot,
    pub evaluated_at_micros: i64,
    pub probes: Vec<ProbeDiagnostic>,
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

    /// Returns `true` if no probes have been registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.probes.is_empty()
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

        let public = build_snapshot(shutting_down, worst_critical, any_non_critical_unhealthy);

        ReadinessReport {
            public,
            evaluated_at_micros: now_micros,
            probes: diagnostics,
        }
    }

    /// Evaluates only the sanitized [`ReadinessSnapshot`] at `now_micros` without allocating
    /// per-probe diagnostic records.
    #[must_use]
    pub fn snapshot(&self, now_micros: i64, shutting_down: bool) -> ReadinessSnapshot {
        if shutting_down {
            return build_snapshot(true, None, false);
        }
        let mut worst_critical: Option<ReadinessCode> = None;
        let mut any_non_critical_unhealthy = false;

        for entry in self.probes.values() {
            let max_age = entry.spec.max_age.unwrap_or(self.default_max_age);
            let code = evaluate_entry_code(entry, now_micros, duration_to_micros(max_age));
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
        }

        build_snapshot(false, worst_critical, any_non_critical_unhealthy)
    }

    /// Returns `true` iff the service is ready at `now_micros`.
    #[must_use]
    pub fn is_ready(&self, now_micros: i64, shutting_down: bool) -> bool {
        self.snapshot(now_micros, shutting_down).ready
    }
}

const fn build_snapshot(
    shutting_down: bool,
    worst_critical: Option<ReadinessCode>,
    any_non_critical_unhealthy: bool,
) -> ReadinessSnapshot {
    if shutting_down {
        ReadinessSnapshot {
            ready: false,
            degraded: false,
            code: ReadinessCode::ShuttingDown,
            reason: ReadinessCode::ShuttingDown.public_reason(),
        }
    } else if let Some(code) = worst_critical {
        ReadinessSnapshot {
            ready: false,
            degraded: any_non_critical_unhealthy,
            code,
            reason: code.public_reason(),
        }
    } else if any_non_critical_unhealthy {
        ReadinessSnapshot {
            ready: true,
            degraded: true,
            code: ReadinessCode::Degraded,
            reason: None,
        }
    } else {
        ReadinessSnapshot {
            ready: true,
            degraded: false,
            code: ReadinessCode::Ready,
            reason: None,
        }
    }
}

fn duration_to_micros(duration: Duration) -> i64 {
    i64::try_from(duration.as_micros()).unwrap_or(i64::MAX)
}

fn evaluate_entry_code(entry: &ProbeEntry, now_micros: i64, max_age_micros: i64) -> ReadinessCode {
    match (&entry.last_result, entry.checked_at_micros) {
        (None, _) | (_, None) => ReadinessCode::ProbePending,
        (Some(ProbeCheckResult::Failed(_)), _) => ReadinessCode::ProbeFailed,
        (Some(ProbeCheckResult::TimedOut(_)), _) => ReadinessCode::ProbeTimedOut,
        (Some(ProbeCheckResult::Healthy), Some(checked_at)) => {
            if now_micros.saturating_sub(checked_at).max(0) > max_age_micros {
                ReadinessCode::ProbeStale
            } else {
                ReadinessCode::Ready
            }
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_readiness_state_handles_registration_criticality_staleness_and_shutdown() {
        let mut state = ReadinessState::new(Duration::from_secs(10));
        assert!(state.is_empty());
        assert_eq!(state.probe_count(), 0);

        // Empty registry is ready unless shutting down.
        let t0 = 1_700_000_000_000_000_i64;
        assert_eq!(
            state.snapshot(t0, false),
            ReadinessSnapshot {
                ready: true,
                degraded: false,
                code: ReadinessCode::Ready,
                reason: None,
            }
        );
        assert_eq!(
            state.snapshot(t0, true),
            ReadinessSnapshot {
                ready: false,
                degraded: false,
                code: ReadinessCode::ShuttingDown,
                reason: Some("shutting down"),
            }
        );

        assert_eq!(
            state.register(ProbeSpec::critical("   ", Duration::from_secs(1))),
            Err(ReadinessRegistrationError::EmptyName)
        );
        state
            .register(ProbeSpec::critical("db", Duration::from_secs(2)))
            .expect("register db");
        assert!(!state.is_empty());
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
        let shutdown_snap = state.snapshot(t0 + 12_000_000, true);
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
        let override_stale = state.snapshot(t0 + 14_000_001, false);
        assert!(!override_stale.ready);
        assert_eq!(override_stale.code, ReadinessCode::ProbeStale);
    }
}
