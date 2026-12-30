//! Protocol-agnostic transactional outbox & durable job primitives (zero-Tokio, zero-I/O).

use core::fmt;
use core::str::FromStr;
use core::time::Duration;

use serde::{Deserialize, Serialize};
use svrkit_core::crypto::sha256_slices;
use svrkit_core::{
    ApplicationError, CommitPhase, EpochMs, MAX_ID_LEN, RetryClass, SafeDiagnosticError,
    is_valid_visible_token,
};

/// Maximum UTF-8 byte length for an [`OutboxTopic`].
pub const MAX_OUTBOX_TOPIC_LEN: usize = 128;

/// Maximum UTF-8 byte length for an outbox deduplication key.
pub const MAX_OUTBOX_DEDUP_KEY_LEN: usize = 160;

/// Maximum UTF-8 byte length for a worker lease owner identifier.
pub const MAX_OUTBOX_OWNER_LEN: usize = MAX_ID_LEN;

/// Maximum UTF-8 byte length persisted in `last_error` diagnostics.
pub const MAX_OUTBOX_ERROR_LEN: usize = 1024;

/// Validation errors for outbox identifiers, topics, and parameters.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OutboxValidationError {
    #[error("{field} must not be empty")]
    Empty { field: &'static str },
    #[error("{field} length {len} exceeds maximum {max} bytes")]
    TooLong {
        field: &'static str,
        len: usize,
        max: usize,
    },
    #[error("{field} contains disallowed characters")]
    InvalidCharacters { field: &'static str },
}

impl SafeDiagnosticError for OutboxValidationError {
    fn retry_class(&self, _phase: CommitPhase) -> RetryClass {
        RetryClass::Permanent
    }
}

impl From<OutboxValidationError> for ApplicationError {
    fn from(err: OutboxValidationError) -> Self {
        Self::bad_request("INVALID_OUTBOX_INPUT", "Invalid outbox job input")
            .with_detail(err.to_string())
    }
}

/// Validated outbox topic name (`1..=128` ASCII characters in `[A-Za-z0-9._:-]`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct OutboxTopic(String);

impl OutboxTopic {
    fn validate_trimmed(trimmed: &str) -> Result<(), OutboxValidationError> {
        if trimmed.is_empty() {
            return Err(OutboxValidationError::Empty { field: "topic" });
        }
        if trimmed.len() > MAX_OUTBOX_TOPIC_LEN {
            return Err(OutboxValidationError::TooLong {
                field: "topic",
                len: trimmed.len(),
                max: MAX_OUTBOX_TOPIC_LEN,
            });
        }
        if !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        {
            return Err(OutboxValidationError::InvalidCharacters { field: "topic" });
        }
        Ok(())
    }

    /// Parses and validates an outbox topic name.
    pub fn parse(raw: &str) -> Result<Self, OutboxValidationError> {
        let trimmed = raw.trim();
        Self::validate_trimmed(trimmed)?;
        Ok(Self(trimmed.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for OutboxTopic {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for OutboxTopic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for OutboxTopic {
    type Err = OutboxValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for OutboxTopic {
    type Error = OutboxValidationError;

    fn try_from(value: String) -> Result<Self, OutboxValidationError> {
        let trimmed = value.trim();
        Self::validate_trimmed(trimmed)?;
        if trimmed.len() == value.len() {
            Ok(Self(value))
        } else {
            Ok(Self(trimmed.to_owned()))
        }
    }
}

impl From<OutboxTopic> for String {
    fn from(value: OutboxTopic) -> Self {
        value.0
    }
}

/// Validates an outbox job ID (`1..=128` visible non-whitespace ASCII token).
pub fn validate_outbox_job_id(raw: &str) -> Result<&str, OutboxValidationError> {
    validate_bounded_token("job_id", raw, MAX_ID_LEN)
}

/// Validates an outbox deduplication key (`1..=160` visible non-whitespace ASCII token).
pub fn validate_outbox_dedup_key(raw: &str) -> Result<&str, OutboxValidationError> {
    validate_bounded_token("dedup_key", raw, MAX_OUTBOX_DEDUP_KEY_LEN)
}

/// Validates a worker lease owner identifier (`1..=128` visible non-whitespace ASCII token).
pub fn validate_outbox_owner(raw: &str) -> Result<&str, OutboxValidationError> {
    validate_bounded_token("lease_owner", raw, MAX_OUTBOX_OWNER_LEN)
}

fn validate_bounded_token<'a>(
    field: &'static str,
    raw: &'a str,
    max: usize,
) -> Result<&'a str, OutboxValidationError> {
    if raw.is_empty() {
        return Err(OutboxValidationError::Empty { field });
    }
    if raw.len() > max {
        return Err(OutboxValidationError::TooLong {
            field,
            len: raw.len(),
            max,
        });
    }
    if !is_valid_visible_token(raw) {
        return Err(OutboxValidationError::InvalidCharacters { field });
    }
    Ok(raw)
}

/// Truncates a diagnostic error message to [`MAX_OUTBOX_ERROR_LEN`] bytes on a valid UTF-8
/// boundary and strips control characters (replacing newlines/tabs with spaces).
#[must_use]
pub fn sanitize_outbox_error(reason: &str) -> String {
    let mut out = String::with_capacity(reason.len().min(MAX_OUTBOX_ERROR_LEN));
    for ch in reason.chars() {
        let normalized = if ch.is_control() { ' ' } else { ch };
        let ch_len = normalized.len_utf8();
        if out.len() + ch_len > MAX_OUTBOX_ERROR_LEN {
            break;
        }
        out.push(normalized);
    }
    out.truncate(out.trim_end().len());
    let leading = out.len() - out.trim_start().len();
    if leading > 0 {
        out.drain(..leading);
    }
    out
}

/// Persisted lifecycle state of an outbox job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OutboxStatus {
    #[serde(rename = "pending")]
    Pending,
    #[serde(rename = "leased")]
    Leased,
    #[serde(rename = "succeeded")]
    Completed,
    #[serde(rename = "dead_letter")]
    DeadLettered,
}

impl OutboxStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Leased => "leased",
            Self::Completed => "succeeded",
            Self::DeadLettered => "dead_letter",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(Self::Pending),
            "leased" => Some(Self::Leased),
            "succeeded" => Some(Self::Completed),
            "dead_letter" => Some(Self::DeadLettered),
            _ => None,
        }
    }
}

impl fmt::Display for OutboxStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Retry, backoff, and lease parameters for outbox job delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboxRetryPolicy {
    max_attempts: u32,
    initial_backoff: Duration,
    max_backoff: Duration,
    lease_duration: Duration,
    jitter_ratio_pct: u8,
}

impl Default for OutboxRetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 8,
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(300),
            lease_duration: Duration::from_secs(30),
            jitter_ratio_pct: 20,
        }
    }
}

impl OutboxRetryPolicy {
    #[must_use]
    pub const fn with_max_attempts(mut self, max_attempts: u32) -> Self {
        self.max_attempts = if max_attempts == 0 { 1 } else { max_attempts };
        self
    }

    #[must_use]
    pub const fn with_initial_backoff(mut self, initial_backoff: Duration) -> Self {
        self.initial_backoff = initial_backoff;
        self
    }

    #[must_use]
    pub const fn with_max_backoff(mut self, max_backoff: Duration) -> Self {
        self.max_backoff = max_backoff;
        self
    }

    #[must_use]
    pub const fn with_lease_duration(mut self, lease_duration: Duration) -> Self {
        self.lease_duration = lease_duration;
        self
    }

    #[must_use]
    pub const fn with_jitter_ratio_pct(mut self, pct: u8) -> Self {
        self.jitter_ratio_pct = if pct > 50 { 50 } else { pct };
        self
    }

    /// Returns the maximum delivery attempts before dead-lettering (`>= 1`).
    #[must_use]
    pub const fn max_attempts(&self) -> u32 {
        self.max_attempts
    }

    /// Returns the base backoff duration after the first failed attempt.
    #[must_use]
    pub const fn initial_backoff(&self) -> Duration {
        self.initial_backoff
    }

    /// Returns the upper bound for exponential retry backoff.
    #[must_use]
    pub const fn max_backoff(&self) -> Duration {
        self.max_backoff
    }

    /// Returns the worker lease duration granted when claiming a job.
    #[must_use]
    pub const fn lease_duration(&self) -> Duration {
        self.lease_duration
    }

    /// Returns the deterministic jitter ratio percentage (`0..=50`).
    #[must_use]
    pub const fn jitter_ratio_pct(&self) -> u8 {
        self.jitter_ratio_pct
    }
}

/// Caller-supplied specification for enqueuing a new outbox job inside a transaction.
///
/// Fields are private so `dedup_key` and `max_attempts` invariants cannot be bypassed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxJobSpec {
    topic: OutboxTopic,
    dedup_key: Option<String>,
    payload: serde_json::Value,
    available_at: EpochMs,
    max_attempts: u32,
}

impl OutboxJobSpec {
    /// Creates an outbox job specification due immediately at `available_at`.
    #[must_use]
    pub fn new(topic: OutboxTopic, payload: serde_json::Value, available_at: EpochMs) -> Self {
        Self {
            topic,
            dedup_key: None,
            payload,
            available_at,
            max_attempts: OutboxRetryPolicy::default().max_attempts,
        }
    }

    /// Attaches a per-topic deduplication key validated via [`validate_outbox_dedup_key`].
    pub fn with_dedup_key(
        mut self,
        dedup_key: impl Into<String>,
    ) -> Result<Self, OutboxValidationError> {
        let key = dedup_key.into();
        validate_outbox_dedup_key(&key)?;
        self.dedup_key = Some(key);
        Ok(self)
    }

    /// Sets the per-job maximum attempts (clamped to `>= 1`).
    #[must_use]
    pub const fn with_max_attempts(mut self, max_attempts: u32) -> Self {
        self.max_attempts = if max_attempts == 0 { 1 } else { max_attempts };
        self
    }

    #[must_use]
    pub const fn topic(&self) -> &OutboxTopic {
        &self.topic
    }

    #[must_use]
    pub fn dedup_key(&self) -> Option<&str> {
        self.dedup_key.as_deref()
    }

    #[must_use]
    pub const fn payload(&self) -> &serde_json::Value {
        &self.payload
    }

    #[must_use]
    pub const fn available_at(&self) -> EpochMs {
        self.available_at
    }

    #[must_use]
    pub const fn max_attempts(&self) -> u32 {
        self.max_attempts
    }
}

/// Persisted outbox job loaded from storage or claimed by a worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxJob {
    pub id: String,
    pub topic: OutboxTopic,
    pub dedup_key: Option<String>,
    pub payload: serde_json::Value,
    pub status: OutboxStatus,
    pub attempts: u32,
    pub max_attempts: u32,
    pub available_at: EpochMs,
    pub lease_until: Option<EpochMs>,
    pub lease_owner: Option<String>,
    pub last_error: Option<String>,
    pub created_at: EpochMs,
    pub updated_at: EpochMs,
}

/// Result of inserting a job into an outbox store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboxEnqueueOutcome {
    /// New outbox job was inserted.
    Enqueued,
    /// Existing job with the same `(topic, dedup_key)` was already recorded.
    Deduplicated { existing_job_id: String },
}

/// Pure failure transition computed by [`decide_outbox_failure`] or returned by storage when
/// recording a failed delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxFailureAction {
    /// Return the job to `pending` scheduled for `next_available_at`.
    RetryAt(EpochMs),
    /// Transition the job to `dead_lettered` (no further automatic retries).
    DeadLetter,
    /// The worker no longer owns the lease for this job (expired or reclaimed by another worker).
    LeaseLost,
}

/// Handler outcome returned to an outbox worker after processing a claimed [`OutboxJob`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboxDispatchOutcome {
    /// Mark the job completed.
    Ack,
    /// Record a failure and delegate retry vs dead-letter to [`decide_outbox_failure`].
    Fail {
        reason: String,
        retry_class: RetryClass,
    },
    /// Force immediate dead-lettering regardless of remaining attempts.
    DeadLetter { reason: String },
}

/// Summary counters for one worker poll/dispatch cycle.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutboxBatchSummary {
    pub claimed: usize,
    pub acked: usize,
    pub retried: usize,
    pub dead_lettered: usize,
    pub lease_lost: usize,
}

/// Pure deterministic failure transition for a claimed outbox job.
#[must_use]
pub fn decide_outbox_failure(
    job_id: &str,
    attempts: u32,
    max_attempts: u32,
    now: EpochMs,
    retry_class: RetryClass,
    policy: OutboxRetryPolicy,
) -> OutboxFailureAction {
    if retry_class == RetryClass::Permanent {
        return OutboxFailureAction::DeadLetter;
    }
    let effective_max = max_attempts.max(1);
    if attempts >= effective_max {
        return OutboxFailureAction::DeadLetter;
    }

    let shift = attempts.saturating_sub(1).min(30);
    let factor = 1_u128 << shift;
    let base_ms = policy
        .initial_backoff
        .as_millis()
        .saturating_mul(factor)
        .min(
            policy
                .max_backoff
                .as_millis()
                .max(policy.initial_backoff.as_millis()),
        );

    let jitter_pct = u128::from(policy.jitter_ratio_pct.min(50));
    let delay_ms = if jitter_pct == 0 || base_ms == 0 {
        base_ms
    } else {
        let span = base_ms.saturating_mul(jitter_pct) / 100;
        if span == 0 {
            base_ms
        } else {
            let digest = sha256_slices(&[job_id.as_bytes(), b":", &attempts.to_be_bytes()]);
            let sample = u64::from_be_bytes([
                digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6],
                digest[7],
            ]);
            let range = span.saturating_mul(2).saturating_add(1);
            let offset = u128::from(sample) % range;
            base_ms.saturating_sub(span).saturating_add(offset)
        }
    };

    let clamped_ms = u64::try_from(delay_ms).unwrap_or(u64::MAX);
    OutboxFailureAction::RetryAt(now.saturating_add_duration(Duration::from_millis(clamped_ms)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topic_token_backoff_and_sanitize_enforce_bounds() {
        let topic = OutboxTopic::parse("notify.webhook:v1-prod_01").expect("valid topic");
        assert_eq!(topic.as_str(), "notify.webhook:v1-prod_01");
        assert!(OutboxTopic::parse("").is_err());
        assert!(validate_outbox_job_id("job-1").is_ok());
        assert!(validate_outbox_dedup_key("order:42:paid").is_ok());
        assert!(validate_outbox_owner("worker-1").is_ok());

        let policy = OutboxRetryPolicy::default()
            .with_initial_backoff(Duration::from_secs(2))
            .with_max_backoff(Duration::from_secs(60))
            .with_jitter_ratio_pct(0);
        let now = EpochMs::from_millis(1_700_000_000_000);
        assert_eq!(
            decide_outbox_failure("job-1", 1, 5, now, RetryClass::Permanent, policy),
            OutboxFailureAction::DeadLetter
        );
        assert_eq!(
            decide_outbox_failure("job-1", 1, 5, now, RetryClass::Transient, policy),
            OutboxFailureAction::RetryAt(EpochMs::from_millis(1_700_000_002_000))
        );
        assert_eq!(
            sanitize_outbox_error("line1\nline2\tbad"),
            "line1 line2 bad"
        );
        for (status, wire) in [
            (OutboxStatus::Pending, "pending"),
            (OutboxStatus::Leased, "leased"),
            (OutboxStatus::Completed, "succeeded"),
            (OutboxStatus::DeadLettered, "dead_letter"),
        ] {
            assert_eq!(status.as_str(), wire);
            assert_eq!(OutboxStatus::parse(wire), Some(status));
            let json = serde_json::to_string(&status).expect("serialize status");
            assert_eq!(json, format!("\"{wire}\""));
            let back: OutboxStatus = serde_json::from_str(&json).expect("deserialize status");
            assert_eq!(back, status);
        }
        assert_eq!(OutboxStatus::parse("unknown"), None);

        let err = OutboxTopic::parse("").expect_err("empty topic");
        let app = ApplicationError::from(err);
        assert_eq!(app.kind(), svrkit_core::ErrorKind::BadRequest);
        assert_eq!(app.code(), "INVALID_OUTBOX_INPUT");
        assert!(!app.is_internal());
        assert_eq!(
            app.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
    }
}
