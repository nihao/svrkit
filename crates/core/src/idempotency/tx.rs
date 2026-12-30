//! Pure transactional idempotency contracts shared across HTTP and DB adapters:
//! - [`RequestDigest`]: canonical-JSON SHA-256 request payload digest.
//! - [`IdempotencyPrincipal`]: authenticated-principal or explicit system-scope isolation key.
//! - [`IdempotentTxConfig`]: flat dual-class retry/TTL configuration.
//! - [`IdempotentAttemptTransition`]: Sans-IO phase-aware retry state machine.

use std::time::Duration;

use serde::Serialize;

use crate::canonical_json::canonical_serialize_sha256;
use crate::config::{ConfigIssues, ValidateConfig};
use crate::crypto::constant_time_eq;
use crate::id::is_valid_visible_token;
use crate::idempotency::{IdempotencyPrincipalError, MAX_SYSTEM_SCOPE_LEN};
use crate::principal::PrincipalId;
use crate::retry::{CommitPhase, RetryClass};
use crate::time::EpochMs;

/// Default maximum attempts for retryable transactional conflicts (`3`).
pub const DEFAULT_IDEMPOTENT_TX_MAX_ATTEMPTS: u32 = 3;

/// Hard upper bound on transactional retry attempts (`10`).
pub const MAX_IDEMPOTENT_TX_ATTEMPTS: u32 = 10;

/// Default idempotency receipt retention TTL (`24h`).
pub const DEFAULT_IDEMPOTENCY_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Validated 64-character lowercase SHA-256 hex digest of a canonical JSON request payload.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RequestDigest(String);

impl RequestDigest {
    /// Computes the true canonical-JSON SHA-256 [`RequestDigest`] of `command` (recursively
    /// lexicographically sorted object keys, immune to `HashMap` ordering and
    /// `serde_json/preserve_order`).
    pub fn from_canonical_json<T: Serialize>(command: &T) -> Result<Self, serde_json::Error> {
        canonical_serialize_sha256(command).map(Self)
    }

    /// Borrows the 64-character lowercase SHA-256 hex digest string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Constant-time equality comparison against another digest hex string.
    #[must_use]
    pub fn matches_hex(&self, other: &str) -> bool {
        constant_time_eq(self.0.as_bytes(), other.as_bytes())
    }
}

/// Principal scope binding for transactional idempotency.
///
/// Requires [`Self::Authenticated`] by default so idempotency keys are strictly isolated per
/// authenticated [`PrincipalId`]; background non-user jobs must explicitly opt into
/// [`Self::SystemScope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdempotencyPrincipal<'a> {
    /// Authenticated caller principal (`principal:<id>`).
    Authenticated(&'a PrincipalId),
    /// Explicit non-user system scope (`system:<scope>`).
    SystemScope(&'a str),
}

impl IdempotencyPrincipal<'_> {
    /// Formats and validates the persisted `principal_scope` string.
    pub fn format_scope(self) -> Result<String, IdempotencyPrincipalError> {
        match self {
            Self::Authenticated(pid) => Ok(format!("principal:{}", pid.as_str())),
            Self::SystemScope(scope) => {
                if scope.is_empty()
                    || scope.len() > MAX_SYSTEM_SCOPE_LEN
                    || !is_valid_visible_token(scope)
                {
                    return Err(IdempotencyPrincipalError::InvalidSystemScope);
                }
                Ok(format!("system:{scope}"))
            }
        }
    }

    /// Returns the authenticated [`PrincipalId`], if this scope is principal-bound.
    #[must_use]
    pub fn principal_id(self) -> Option<PrincipalId> {
        match self {
            Self::Authenticated(pid) => Some(pid.clone()),
            Self::SystemScope(_) => None,
        }
    }
}

/// Flat dual-class configuration for transactional idempotency retries and receipt TTL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct IdempotentTxConfig {
    /// Maximum attempts on transient pre-commit conflicts (clamped to `1..=10`).
    pub max_attempts: u32,
    /// Retention TTL for persisted idempotency receipts (must be non-zero).
    pub ttl: Duration,
}

impl Default for IdempotentTxConfig {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_IDEMPOTENT_TX_MAX_ATTEMPTS,
            ttl: DEFAULT_IDEMPOTENCY_TTL,
        }
    }
}

impl ValidateConfig for IdempotentTxConfig {
    fn validate(&self, issues: &mut ConfigIssues) {
        if self.max_attempts == 0 || self.max_attempts > MAX_IDEMPOTENT_TX_ATTEMPTS {
            issues.push(
                "idempotency.max_attempts",
                format!("must be in 1..={MAX_IDEMPOTENT_TX_ATTEMPTS}"),
            );
        }
        if self.ttl.is_zero() {
            issues.push("idempotency.ttl", "must be greater than zero");
        }
    }
}

impl IdempotentTxConfig {
    /// Returns `max_attempts` clamped to `1..=MAX_IDEMPOTENT_TX_ATTEMPTS`.
    #[must_use]
    pub const fn clamped_max_attempts(&self) -> u32 {
        if self.max_attempts == 0 {
            1
        } else if self.max_attempts > MAX_IDEMPOTENT_TX_ATTEMPTS {
            MAX_IDEMPOTENT_TX_ATTEMPTS
        } else {
            self.max_attempts
        }
    }
}

/// Decision returned by [`IdempotentAttemptTransition::on_failure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdempotentAttemptDecision {
    /// Safe to roll back and retry on pre-commit transient conflict.
    Retry { next_attempt: u32 },
    /// Permanent failure or retry budget exhausted; surface error to caller.
    FailPermanent,
    /// Commit outcome is uncertain; MUST NOT blind-retry (surface/reconcile via receipt).
    FailUnknownOutcome,
}

/// Sans-IO deterministic state machine governing transactional idempotency retry attempts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdempotentAttemptTransition {
    attempt: u32,
    max_attempts: u32,
    started_at: EpochMs,
    last_observed_at: EpochMs,
}

impl IdempotentAttemptTransition {
    /// Initializes a new attempt transition starting at attempt `1`.
    #[must_use]
    pub const fn new(max_attempts: u32, started_at: EpochMs) -> Self {
        let clamped = if max_attempts == 0 {
            1
        } else if max_attempts > MAX_IDEMPOTENT_TX_ATTEMPTS {
            MAX_IDEMPOTENT_TX_ATTEMPTS
        } else {
            max_attempts
        };
        Self {
            attempt: 1,
            max_attempts: clamped,
            started_at,
            last_observed_at: started_at,
        }
    }

    /// Returns the 1-based current attempt number.
    #[must_use]
    pub const fn attempt(&self) -> u32 {
        self.attempt
    }

    /// Returns the clamped maximum attempts (`1..=10`).
    #[must_use]
    pub const fn max_attempts(&self) -> u32 {
        self.max_attempts
    }

    /// Returns the monotonic elapsed milliseconds since start (clamped to `0` on clock rollback).
    #[must_use]
    pub const fn elapsed_ms(&self) -> i64 {
        let delta = self
            .last_observed_at
            .as_millis()
            .saturating_sub(self.started_at.as_millis());
        if delta < 0 { 0 } else { delta }
    }

    /// Advances the state machine after a failed attempt in `phase` with `retry_class`.
    ///
    /// - Never retries [`RetryClass::UnknownOutcome`] or [`RetryClass::Permanent`].
    /// - Retries [`RetryClass::Transient`] in [`CommitPhase::BeforeCommit`] or in
    ///   [`CommitPhase::DuringCommit`] (when the backend explicitly guaranteed rollback, such as
    ///   PostgreSQL `40001` on `COMMIT`) while `attempt < max_attempts`; returns
    ///   [`IdempotentAttemptDecision::FailPermanent`] once the retry budget is exhausted.
    /// - Tolerates wall-clock rollback (`now < last_observed_at`) by clamping monotonic progress.
    /// - Uses saturating arithmetic so attempt counters never overflow.
    #[must_use]
    pub fn on_failure(
        &mut self,
        retry_class: RetryClass,
        phase: CommitPhase,
        now: EpochMs,
    ) -> IdempotentAttemptDecision {
        if now.as_millis() > self.last_observed_at.as_millis() {
            self.last_observed_at = now;
        }
        match (retry_class, phase) {
            (RetryClass::UnknownOutcome, _) => IdempotentAttemptDecision::FailUnknownOutcome,
            (RetryClass::Permanent, _) => IdempotentAttemptDecision::FailPermanent,
            (RetryClass::Transient, CommitPhase::BeforeCommit | CommitPhase::DuringCommit) => {
                if self.attempt < self.max_attempts {
                    self.attempt = self.attempt.saturating_add(1);
                    IdempotentAttemptDecision::Retry {
                        next_attempt: self.attempt,
                    }
                } else {
                    IdempotentAttemptDecision::FailPermanent
                }
            }
        }
    }
}

/// Computes receipt expiration timestamp using saturating arithmetic (immune to `i64::MAX` overflow).
#[must_use]
pub fn compute_receipt_expires_at(now: EpochMs, ttl: Duration) -> EpochMs {
    let ttl_ms = i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX);
    EpochMs::from_millis(now.as_millis().saturating_add(ttl_ms))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use serde_json::json;

    use super::*;

    #[derive(Serialize)]
    struct NonAlphaCmd {
        sku: String,
        qty: u32,
        attrs: HashMap<String, String>,
    }

    #[derive(Serialize)]
    struct AlphaCmd {
        attrs: HashMap<String, String>,
        qty: u32,
        sku: String,
    }

    #[test]
    fn request_digest_is_canonical_across_key_order_and_hashmap() {
        let a = RequestDigest::from_canonical_json(&json!({"b": 2, "a": 1})).unwrap();
        let b = RequestDigest::from_canonical_json(&json!({"a": 1, "b": 2})).unwrap();
        let c = RequestDigest::from_canonical_json(&json!({"a": 1, "b": 3})).unwrap();
        assert_eq!(a, b);
        assert!(a.matches_hex(b.as_str()));
        assert!(!a.matches_hex(c.as_str()));
        assert_eq!(a.as_str().len(), 64);

        let mut attrs1 = HashMap::new();
        attrs1.insert("color".into(), "blue".into());
        attrs1.insert("size".into(), "lg".into());
        attrs1.insert("batch".into(), "b7".into());

        let mut attrs2 = HashMap::new();
        attrs2.insert("batch".into(), "b7".into());
        attrs2.insert("size".into(), "lg".into());
        attrs2.insert("color".into(), "blue".into());

        let non_alpha = NonAlphaCmd {
            sku: "SKU-1".into(),
            qty: 3,
            attrs: attrs1,
        };
        let alpha = AlphaCmd {
            attrs: attrs2,
            qty: 3,
            sku: "SKU-1".into(),
        };

        let d_non_alpha = RequestDigest::from_canonical_json(&non_alpha).unwrap();
        let d_alpha = RequestDigest::from_canonical_json(&alpha).unwrap();
        assert_eq!(d_non_alpha, d_alpha);
    }

    #[test]
    fn principal_scope_formats_authenticated_and_rejects_bad_system_scope() {
        let pid = PrincipalId::parse("user-42").unwrap();
        assert_eq!(
            IdempotencyPrincipal::Authenticated(&pid)
                .format_scope()
                .unwrap(),
            "principal:user-42"
        );
        assert_eq!(
            IdempotencyPrincipal::SystemScope("billing-cron")
                .format_scope()
                .unwrap(),
            "system:billing-cron"
        );
        assert!(
            IdempotencyPrincipal::SystemScope("")
                .format_scope()
                .is_err()
        );
        assert!(
            IdempotencyPrincipal::SystemScope("bad scope")
                .format_scope()
                .is_err()
        );
        assert!(
            IdempotencyPrincipal::SystemScope(&"a".repeat(129))
                .format_scope()
                .is_err()
        );
    }

    #[test]
    fn attempt_transition_handles_clock_rollback_overflow_and_unknown_outcome() {
        // Zero max_attempts clamps to 1; u32::MAX clamps to MAX_IDEMPOTENT_TX_ATTEMPTS.
        let mut single = IdempotentAttemptTransition::new(0, EpochMs::from_millis(1_000));
        assert_eq!(single.max_attempts(), 1);
        assert_eq!(
            single.on_failure(
                RetryClass::Transient,
                CommitPhase::BeforeCommit,
                EpochMs::from_millis(500), // wall-clock rollback!
            ),
            IdempotentAttemptDecision::FailPermanent
        );
        assert_eq!(single.elapsed_ms(), 0);

        let capped = IdempotentAttemptTransition::new(u32::MAX, EpochMs::from_millis(100));
        assert_eq!(capped.max_attempts(), MAX_IDEMPOTENT_TX_ATTEMPTS);

        // Multi-attempt retry + UnknownOutcome immediate halt + rollback safety.
        let mut t = IdempotentAttemptTransition::new(3, EpochMs::from_millis(1_000));
        assert_eq!(
            t.on_failure(
                RetryClass::Transient,
                CommitPhase::BeforeCommit,
                EpochMs::from_millis(1_050),
            ),
            IdempotentAttemptDecision::Retry { next_attempt: 2 }
        );
        assert_eq!(t.elapsed_ms(), 50);

        // Clock moves backwards on next failure — elapsed_ms stays monotonic.
        assert_eq!(
            t.on_failure(
                RetryClass::UnknownOutcome,
                CommitPhase::DuringCommit,
                EpochMs::from_millis(900),
            ),
            IdempotentAttemptDecision::FailUnknownOutcome
        );
        assert_eq!(t.elapsed_ms(), 50);

        // Permanent errors never retry in either phase.
        let mut perm = IdempotentAttemptTransition::new(3, EpochMs::from_millis(100));
        assert_eq!(
            perm.on_failure(
                RetryClass::Permanent,
                CommitPhase::BeforeCommit,
                EpochMs::from_millis(110),
            ),
            IdempotentAttemptDecision::FailPermanent
        );
        assert_eq!(
            perm.on_failure(
                RetryClass::Permanent,
                CommitPhase::DuringCommit,
                EpochMs::from_millis(120),
            ),
            IdempotentAttemptDecision::FailPermanent
        );
        assert_eq!(perm.attempt(), 1);

        // Transient DuringCommit (backend-confirmed rollback, e.g. PG 40001) retries up to cap.
        let mut commit_transient = IdempotentAttemptTransition::new(2, EpochMs::from_millis(200));
        assert_eq!(
            commit_transient.on_failure(
                RetryClass::Transient,
                CommitPhase::DuringCommit,
                EpochMs::from_millis(225),
            ),
            IdempotentAttemptDecision::Retry { next_attempt: 2 }
        );
        assert_eq!(
            commit_transient.on_failure(
                RetryClass::Transient,
                CommitPhase::DuringCommit,
                EpochMs::from_millis(250),
            ),
            IdempotentAttemptDecision::FailPermanent
        );

        // UnknownOutcome before commit also fails closed without retry.
        let mut unk = IdempotentAttemptTransition::new(3, EpochMs::from_millis(300));
        assert_eq!(
            unk.on_failure(
                RetryClass::UnknownOutcome,
                CommitPhase::BeforeCommit,
                EpochMs::from_millis(310),
            ),
            IdempotentAttemptDecision::FailUnknownOutcome
        );
        assert_eq!(unk.attempt(), 1);

        // Saturating expiration never overflows on extreme timestamps/durations.
        let max_exp = compute_receipt_expires_at(EpochMs::from_millis(i64::MAX - 5), Duration::MAX);
        assert_eq!(max_exp.as_millis(), i64::MAX);
    }
}
