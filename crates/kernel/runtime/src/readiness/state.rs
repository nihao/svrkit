//! Pure, zero-Tokio, explicit-clock multi-probe readiness state machine (`SK-AR-02`).

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use svrkit_core::EpochMs;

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
#[repr(u8)]
pub enum ReadinessCode {
    Ready = 0,
    Degraded = 1,
    ShuttingDown = 2,
    ProbePending = 3,
    ProbeFailed = 4,
    ProbeTimedOut = 5,
    ProbeStale = 6,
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

    #[cfg(feature = "tokio")]
    pub(super) const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Ready,
            1 => Self::Degraded,
            2 => Self::ShuttingDown,
            3 => Self::ProbePending,
            4 => Self::ProbeFailed,
            5 => Self::ProbeTimedOut,
            _ => Self::ProbeStale,
        }
    }
}

impl fmt::Display for ReadinessCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.public_reason().unwrap_or(self.as_str()))
    }
}

/// Sanitized public readiness view safe to return to untrusted callers.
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
    Failed { error: String },
    TimedOut { timeout: Duration },
    Stale { age: Duration, max_age: Duration },
}

/// Internal per-probe diagnostic entry included in [`ReadinessReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeDiagnostic {
    pub name: String,
    pub criticality: ProbeCriticality,
    pub code: ReadinessCode,
    pub outcome: ProbeOutcome,
    pub checked_at: Option<EpochMs>,
    pub latency: Option<Duration>,
}

/// Full readiness evaluation containing both the sanitized public view and internal per-probe
/// diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadinessReport {
    pub public: ReadinessSnapshot,
    pub evaluated_at: EpochMs,
    pub probes: Vec<ProbeDiagnostic>,
}

#[derive(Debug, Clone)]
struct ProbeEntry {
    spec: ProbeSpec,
    last_result: Option<ProbeCheckResult>,
    checked_at: Option<EpochMs>,
    latency: Option<Duration>,
}

/// Atomic-cacheable summary of probe states so [`super::ReadinessRegistry::snapshot`] executes
/// 100% lock-free on the hot path while remaining exact on staleness expiry.
#[cfg(feature = "tokio")]
#[derive(Debug, Clone, Copy)]
pub(super) struct AtomicSnapshotSummary {
    pub base_code: ReadinessCode,
    pub base_degraded: bool,
    pub earliest_critical_expiry_ms: i64,
    pub earliest_non_critical_expiry_ms: i64,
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
                checked_at: None,
                latency: None,
            },
        );
        Ok(())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.probes.is_empty()
    }

    #[must_use]
    pub fn probe_count(&self) -> usize {
        self.probes.len()
    }

    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.probes.contains_key(name)
    }

    /// Records the result of executing probe `name` at explicit timestamp `checked_at`.
    pub fn record_result(
        &mut self,
        name: &str,
        result: ProbeCheckResult,
        checked_at: EpochMs,
        latency: Duration,
    ) -> bool {
        let Some(entry) = self.probes.get_mut(name) else {
            return false;
        };
        entry.last_result = Some(result);
        entry.checked_at = Some(checked_at);
        entry.latency = Some(latency);
        true
    }

    /// Evaluates all registered probes at `now` and produces a [`ReadinessReport`].
    #[must_use]
    pub fn evaluate(&self, now: EpochMs, shutting_down: bool) -> ReadinessReport {
        let mut diagnostics = Vec::with_capacity(self.probes.len());
        let mut worst_critical: Option<ReadinessCode> = None;
        let mut any_non_critical_unhealthy = false;

        for entry in self.probes.values() {
            let max_age = entry.spec.max_age.unwrap_or(self.default_max_age);
            let (code, outcome) = evaluate_entry(entry, now, max_age);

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
                checked_at: entry.checked_at,
                latency: entry.latency,
            });
        }

        let public = build_snapshot(shutting_down, worst_critical, any_non_critical_unhealthy);

        ReadinessReport {
            public,
            evaluated_at: now,
            probes: diagnostics,
        }
    }

    /// Evaluates only the sanitized [`ReadinessSnapshot`] at `now`.
    #[must_use]
    pub fn snapshot(&self, now: EpochMs, shutting_down: bool) -> ReadinessSnapshot {
        if shutting_down {
            return build_snapshot(true, None, false);
        }
        let mut worst_critical: Option<ReadinessCode> = None;
        let mut any_non_critical_unhealthy = false;

        for entry in self.probes.values() {
            let max_age = entry.spec.max_age.unwrap_or(self.default_max_age);
            let code = evaluate_entry_code(entry, now, max_age);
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

    /// Returns `true` iff the service is ready at `now`.
    #[must_use]
    pub fn is_ready(&self, now: EpochMs, shutting_down: bool) -> bool {
        self.snapshot(now, shutting_down).ready
    }

    #[cfg(feature = "tokio")]
    pub(super) fn atomic_summary(&self) -> AtomicSnapshotSummary {
        let mut worst_critical: Option<ReadinessCode> = None;
        let mut any_non_critical_unhealthy = false;
        let mut earliest_critical_expiry_ms = i64::MAX;
        let mut earliest_non_critical_expiry_ms = i64::MAX;

        for entry in self.probes.values() {
            let max_age_ms = duration_to_ms(entry.spec.max_age.unwrap_or(self.default_max_age));
            match (&entry.last_result, entry.checked_at) {
                (None, _) | (_, None) => match entry.spec.criticality {
                    ProbeCriticality::Critical => {
                        worst_critical = Some(match worst_critical {
                            Some(prev) => higher_severity(prev, ReadinessCode::ProbePending),
                            None => ReadinessCode::ProbePending,
                        });
                    }
                    ProbeCriticality::NonCritical => any_non_critical_unhealthy = true,
                },
                (Some(ProbeCheckResult::Failed(_)), _) => match entry.spec.criticality {
                    ProbeCriticality::Critical => {
                        worst_critical = Some(match worst_critical {
                            Some(prev) => higher_severity(prev, ReadinessCode::ProbeFailed),
                            None => ReadinessCode::ProbeFailed,
                        });
                    }
                    ProbeCriticality::NonCritical => any_non_critical_unhealthy = true,
                },
                (Some(ProbeCheckResult::TimedOut(_)), _) => match entry.spec.criticality {
                    ProbeCriticality::Critical => {
                        worst_critical = Some(match worst_critical {
                            Some(prev) => higher_severity(prev, ReadinessCode::ProbeTimedOut),
                            None => ReadinessCode::ProbeTimedOut,
                        });
                    }
                    ProbeCriticality::NonCritical => any_non_critical_unhealthy = true,
                },
                (Some(ProbeCheckResult::Healthy), Some(checked_at)) => {
                    let expiry = checked_at.as_millis().saturating_add(max_age_ms);
                    match entry.spec.criticality {
                        ProbeCriticality::Critical => {
                            earliest_critical_expiry_ms = earliest_critical_expiry_ms.min(expiry);
                        }
                        ProbeCriticality::NonCritical => {
                            earliest_non_critical_expiry_ms =
                                earliest_non_critical_expiry_ms.min(expiry);
                        }
                    }
                }
            }
        }

        let base_code = worst_critical.unwrap_or(if any_non_critical_unhealthy {
            ReadinessCode::Degraded
        } else {
            ReadinessCode::Ready
        });

        AtomicSnapshotSummary {
            base_code,
            base_degraded: any_non_critical_unhealthy,
            earliest_critical_expiry_ms,
            earliest_non_critical_expiry_ms,
        }
    }
}

pub(super) const fn build_snapshot(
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

fn duration_to_ms(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

fn evaluate_entry_code(entry: &ProbeEntry, now: EpochMs, max_age: Duration) -> ReadinessCode {
    match (&entry.last_result, entry.checked_at) {
        (None, _) | (_, None) => ReadinessCode::ProbePending,
        (Some(ProbeCheckResult::Failed(_)), _) => ReadinessCode::ProbeFailed,
        (Some(ProbeCheckResult::TimedOut(_)), _) => ReadinessCode::ProbeTimedOut,
        (Some(ProbeCheckResult::Healthy), Some(checked_at)) => {
            let age_ms = now.saturating_diff_ms(checked_at).max(0);
            if age_ms > duration_to_ms(max_age) {
                ReadinessCode::ProbeStale
            } else {
                ReadinessCode::Ready
            }
        }
    }
}

fn evaluate_entry(
    entry: &ProbeEntry,
    now: EpochMs,
    max_age: Duration,
) -> (ReadinessCode, ProbeOutcome) {
    match (&entry.last_result, entry.checked_at) {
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
            let age_ms = now.saturating_diff_ms(checked_at).max(0);
            if age_ms > duration_to_ms(max_age) {
                let age = Duration::from_millis(u64::try_from(age_ms).unwrap_or(0));
                (
                    ReadinessCode::ProbeStale,
                    ProbeOutcome::Stale { age, max_age },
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

pub(super) const fn higher_severity(a: ReadinessCode, b: ReadinessCode) -> ReadinessCode {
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

        let t0 = EpochMs::from_secs(1_700_000_000);
        assert!(state.snapshot(t0, false).ready);
        assert_eq!(state.snapshot(t0, true).code, ReadinessCode::ShuttingDown);

        state
            .register(ProbeSpec::critical("db", Duration::from_secs(2)))
            .expect("register db");
        state
            .register(ProbeSpec::non_critical("cache", Duration::from_secs(1)))
            .expect("register cache");

        assert_eq!(
            state.evaluate(t0, false).public.code,
            ReadinessCode::ProbePending
        );

        assert!(state.record_result(
            "db",
            ProbeCheckResult::Healthy,
            t0,
            Duration::from_millis(1)
        ));
        assert!(state.record_result(
            "cache",
            ProbeCheckResult::Failed("redis://secret".to_owned()),
            t0,
            Duration::from_millis(2),
        ));
        let report = state.evaluate(t0.saturating_add_duration(Duration::from_secs(5)), false);
        assert!(report.public.ready);
        assert!(report.public.degraded);
        assert_eq!(report.public.code, ReadinessCode::Degraded);

        let stale = state.evaluate(
            t0.saturating_add_duration(Duration::from_secs(10))
                .saturating_add(1),
            false,
        );
        assert!(!stale.public.ready);
        assert_eq!(stale.public.code, ReadinessCode::ProbeStale);
    }
}
