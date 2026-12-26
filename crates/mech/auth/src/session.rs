//! Pure opaque session evaluation and RFC 9700 refresh-token rotation decisions.
//!
//! All functions in this module are pure, synchronous, and zero-I/O: callers pass persisted
//! session snapshots and explicit Unix epoch millisecond timestamps (`i64`).
//!
//! # Transaction Atomicity Requirement (RFC 9700)
//!
//! When calling [`decide_refresh_rotation`], the imperative storage shell **MUST** execute the
//! session lookup, decision evaluation, and resulting database write within the **same database
//! transaction**:
//! - On [`RefreshDecision::Rotated`]: atomically update stored access/refresh token hashes (moving
//!   the previous current hash into `previous_refresh_hash` or marking the consumed token row) and
//!   expiration timestamps before returning newly issued tokens.
//! - On [`RefreshDecision::RevokeFamilyAndReject`]: atomically mark the entire session/token
//!   family revoked (idempotently preserving any earlier `revoked_at_ms`) and **commit** that
//!   revocation transaction before returning an unauthorized (`401`) response to the caller.
//!   Rolling back the transaction on error would discard the RFC 9700 replay revocation!

use std::fmt;

use svrkit_core::EpochMs;
use svrkit_core::crypto::{constant_time_eq, sha256_hex};
use thiserror::Error;

/// Configuration error returned when constructing a [`RefreshRotationPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum SessionPolicyError {
    /// Access token TTL must be strictly positive.
    #[error("access token TTL in milliseconds must be greater than zero")]
    NonPositiveAccessTtl,
    /// Refresh token TTL must be strictly positive.
    #[error("refresh token TTL in milliseconds must be greater than zero")]
    NonPositiveRefreshTtl,
}

/// Validated lifetime policy (in milliseconds) applied when rotating a refresh session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshRotationPolicy {
    access_ttl_ms: i64,
    refresh_ttl_ms: i64,
}

impl RefreshRotationPolicy {
    /// Constructs a validated rotation policy with strictly positive millisecond TTLs.
    pub const fn new(access_ttl_ms: i64, refresh_ttl_ms: i64) -> Result<Self, SessionPolicyError> {
        if access_ttl_ms <= 0 {
            return Err(SessionPolicyError::NonPositiveAccessTtl);
        }
        if refresh_ttl_ms <= 0 {
            return Err(SessionPolicyError::NonPositiveRefreshTtl);
        }
        Ok(Self {
            access_ttl_ms,
            refresh_ttl_ms,
        })
    }

    /// Returns the new access token TTL in milliseconds.
    #[must_use]
    pub const fn access_ttl_ms(self) -> i64 {
        self.access_ttl_ms
    }

    /// Returns the new sliding refresh token TTL in milliseconds.
    #[must_use]
    pub const fn refresh_ttl_ms(self) -> i64 {
        self.refresh_ttl_ms
    }
}

/// Pure rejection reason for opaque access-session and refresh-rotation checks.
///
/// Error messages never contain raw tokens or token hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum SessionRejectReason {
    /// No matching session record was found or the presented token hash did not match.
    #[error("session or token is unrecognized")]
    Unrecognized,
    /// The session was explicitly revoked or invalidated by a subject-wide `min_issued_at_ms` cutoff.
    #[error("session has been revoked")]
    Revoked,
    /// The owning subject account is inactive or disabled.
    #[error("subject account is disabled")]
    SubjectDisabled,
    /// The token or session family has reached or passed its expiration timestamp.
    #[error("session has expired")]
    Expired,
    /// Replay of a previously rotated or already-consumed refresh token was detected (RFC 9700).
    #[error("refresh token replay detected; session family must be revoked")]
    ReplayDetected,
    /// Persisted session metadata violates required invariants (fail-closed).
    #[error("session metadata is invalid")]
    InvalidSessionState,
}

/// Snapshot of a persisted opaque access session evaluated by [`evaluate_access_session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessSessionRecord {
    /// Unique identifier of this session or token family.
    pub session_id: String,
    /// Identifier of the authenticated subject / account.
    pub subject_id: String,
    /// Whether the owning subject account is currently active (`false` if disabled/suspended).
    pub subject_active: bool,
    /// Explicit revocation flag (e.g. `revoked_at_ms.is_some()`).
    pub revoked: bool,
    /// Session issuance timestamp in Unix epoch milliseconds.
    pub issued_at_ms: i64,
    /// Optional subject-wide minimum valid issuance timestamp in epoch milliseconds.
    /// Sessions issued strictly before this cutoff (`issued_at_ms < min_issued_at_ms`) are revoked.
    pub min_issued_at_ms: Option<i64>,
    /// Access token expiration timestamp in epoch milliseconds (expired when `now_ms >= access_expires_at_ms`).
    pub access_expires_at_ms: i64,
    /// Optional hard family-level absolute expiration timestamp in epoch milliseconds.
    pub absolute_expires_at_ms: Option<i64>,
}

/// Verified active access session returned by [`evaluate_access_session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveAccessSession {
    /// Unique identifier of the verified session.
    pub session_id: String,
    /// Identifier of the authenticated subject / account.
    pub subject_id: String,
    /// Effective expiration timestamp in epoch milliseconds (`min(access_expires_at_ms, absolute_expires_at_ms)`).
    pub effective_expires_at_ms: i64,
}

/// Snapshot of a persisted refresh session/family evaluated by [`decide_refresh_rotation`].
///
/// Stored refresh token hashes are redacted from [`fmt::Debug`] output.
#[derive(Clone, PartialEq, Eq)]
pub struct RefreshSessionRecord {
    /// Unique identifier of this session or token family.
    pub session_id: String,
    /// Identifier of the authenticated subject / account.
    pub subject_id: String,
    /// Whether the owning subject account is currently active (`false` if disabled/suspended).
    pub subject_active: bool,
    /// Explicit revocation flag (e.g. `revoked_at_ms.is_some()`).
    pub revoked: bool,
    /// Digest (e.g. SHA-256 hex via [`hash_opaque_token`]) of the currently active refresh token.
    pub current_refresh_hash: String,
    /// Digest of the previously active refresh token, when using single-row dual-hash tracking.
    pub previous_refresh_hash: Option<String>,
    /// Set to `true` when the storage layer already matched the presented token to a previously
    /// consumed historical token row in a multi-row token family.
    pub presented_token_consumed: bool,
    /// Session/family issuance timestamp in Unix epoch milliseconds.
    pub issued_at_ms: i64,
    /// Optional subject-wide minimum valid issuance timestamp in epoch milliseconds.
    pub min_issued_at_ms: Option<i64>,
    /// Current sliding refresh token expiration timestamp in epoch milliseconds.
    pub refresh_expires_at_ms: i64,
    /// Optional hard family-level absolute expiration timestamp in epoch milliseconds.
    pub absolute_expires_at_ms: Option<i64>,
}

impl fmt::Debug for RefreshSessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshSessionRecord")
            .field("session_id", &self.session_id)
            .field("subject_id", &self.subject_id)
            .field("subject_active", &self.subject_active)
            .field("revoked", &self.revoked)
            .field("current_refresh_hash", &"<redacted>")
            .field(
                "previous_refresh_hash",
                &self.previous_refresh_hash.as_ref().map(|_| "<redacted>"),
            )
            .field("presented_token_consumed", &self.presented_token_consumed)
            .field("issued_at_ms", &self.issued_at_ms)
            .field("min_issued_at_ms", &self.min_issued_at_ms)
            .field("refresh_expires_at_ms", &self.refresh_expires_at_ms)
            .field("absolute_expires_at_ms", &self.absolute_expires_at_ms)
            .finish()
    }
}

/// Pure RFC 9700 refresh rotation decision returned by [`decide_refresh_rotation`].
///
/// Callers **MUST** apply [`RefreshDecision::Rotated`] or
/// [`RefreshDecision::RevokeFamilyAndReject`] within the same database transaction that loaded
/// the [`RefreshSessionRecord`], committing family revocation before returning `401 Unauthorized`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshDecision {
    /// Presented refresh token matches the active token; rotate tokens and persist the new
    /// hashes and expiration timestamps within the enclosing transaction.
    Rotated {
        session_id: String,
        subject_id: String,
        next_access_expires_at_ms: i64,
        next_refresh_expires_at_ms: i64,
    },
    /// Reject the refresh request without mutating persisted session state.
    RejectUnauthorized { reason: SessionRejectReason },
    /// Replay of a rotated or already-consumed refresh token was detected (RFC 9700).
    ///
    /// Revoke the entire session/token family in the same transaction (setting `revoked_at_ms`
    /// idempotently) and commit before returning `401 Unauthorized`.
    RevokeFamilyAndReject {
        session_id: String,
        subject_id: String,
        revoked_at_ms: i64,
        reason: SessionRejectReason,
    },
}

/// Computes the lowercase SHA-256 hex digest of a raw opaque token for safe persistence/lookup.
///
/// Raw opaque access/refresh tokens should never be persisted in plaintext.
#[must_use]
pub fn hash_opaque_token(raw_token: &str) -> String {
    sha256_hex(raw_token.as_bytes())
}

/// Pure lifecycle evaluation of a persisted opaque access session at explicit `now_ms`.
///
/// Evaluation order (fail-closed):
/// 1. Missing record -> [`SessionRejectReason::Unrecognized`]
/// 2. Empty identifiers or inverted stored expiration timestamps -> [`SessionRejectReason::InvalidSessionState`]
/// 3. Explicit revocation flag or `issued_at_ms < min_issued_at_ms` -> [`SessionRejectReason::Revoked`]
/// 4. Disabled subject (`!subject_active`) -> [`SessionRejectReason::SubjectDisabled`]
/// 5. Expiration (`now_ms >= effective_expires_at_ms`) -> [`SessionRejectReason::Expired`]
pub fn evaluate_access_session(
    record: Option<&AccessSessionRecord>,
    now_ms: i64,
) -> Result<ActiveAccessSession, SessionRejectReason> {
    let Some(rec) = record else {
        return Err(SessionRejectReason::Unrecognized);
    };

    if rec.session_id.trim().is_empty()
        || rec.subject_id.trim().is_empty()
        || rec.access_expires_at_ms < rec.issued_at_ms
        || rec
            .absolute_expires_at_ms
            .is_some_and(|abs| abs < rec.issued_at_ms)
    {
        return Err(SessionRejectReason::InvalidSessionState);
    }

    if rec.revoked
        || rec
            .min_issued_at_ms
            .is_some_and(|min_iat| rec.issued_at_ms < min_iat)
    {
        return Err(SessionRejectReason::Revoked);
    }

    if !rec.subject_active {
        return Err(SessionRejectReason::SubjectDisabled);
    }

    let effective_expires_at_ms = rec
        .absolute_expires_at_ms
        .map_or(rec.access_expires_at_ms, |abs| {
            rec.access_expires_at_ms.min(abs)
        });
    if now_ms >= effective_expires_at_ms {
        return Err(SessionRejectReason::Expired);
    }

    Ok(ActiveAccessSession {
        session_id: rec.session_id.clone(),
        subject_id: rec.subject_id.clone(),
        effective_expires_at_ms,
    })
}

/// Typed-[`EpochMs`] entrypoint delegating to [`evaluate_access_session`].
pub fn evaluate_access_session_at(
    record: Option<&AccessSessionRecord>,
    now: EpochMs,
) -> Result<ActiveAccessSession, SessionRejectReason> {
    evaluate_access_session(record, now.as_millis())
}

/// Pure RFC 9700 refresh token rotation and replay-detection decision at explicit `now_ms`.
///
/// # Transactional Semantics
///
/// The caller **MUST** run the session lookup, this decision, and the resulting persistence update
/// inside a single atomic database transaction:
/// - On [`RefreshDecision::Rotated`]: atomically advance `previous_refresh_hash = current_refresh_hash`,
///   store the newly generated access/refresh hashes, and write `next_access_expires_at_ms` /
///   `next_refresh_expires_at_ms`.
/// - On [`RefreshDecision::RevokeFamilyAndReject`]: atomically revoke the entire session/token
///   family (`revoked_at_ms = COALESCE(revoked_at_ms, revoked_at_ms_param)`) and **commit** the
///   transaction before sending `401 Unauthorized`.
/// - On [`RefreshDecision::RejectUnauthorized`]: do not mutate session state.
#[must_use]
pub fn decide_refresh_rotation(
    record: Option<&RefreshSessionRecord>,
    presented_refresh_hash: &str,
    now_ms: i64,
    policy: &RefreshRotationPolicy,
) -> RefreshDecision {
    if presented_refresh_hash.is_empty() {
        return RefreshDecision::RejectUnauthorized {
            reason: SessionRejectReason::Unrecognized,
        };
    }

    let Some(rec) = record else {
        return RefreshDecision::RejectUnauthorized {
            reason: SessionRejectReason::Unrecognized,
        };
    };

    if rec.session_id.trim().is_empty()
        || rec.subject_id.trim().is_empty()
        || rec.current_refresh_hash.is_empty()
        || rec.refresh_expires_at_ms < rec.issued_at_ms
        || rec
            .absolute_expires_at_ms
            .is_some_and(|abs| abs < rec.issued_at_ms)
    {
        return RefreshDecision::RejectUnauthorized {
            reason: SessionRejectReason::InvalidSessionState,
        };
    }

    // RFC 9700 §4.14.2: Replay detection runs before revocation/expiry checks so any reuse of a
    // rotated or previously consumed refresh token triggers idempotent family-wide revocation.
    let matched_previous = rec.previous_refresh_hash.as_deref().is_some_and(|prev| {
        !prev.is_empty() && constant_time_eq(prev.as_bytes(), presented_refresh_hash.as_bytes())
    });
    if rec.presented_token_consumed || matched_previous {
        return RefreshDecision::RevokeFamilyAndReject {
            session_id: rec.session_id.clone(),
            subject_id: rec.subject_id.clone(),
            revoked_at_ms: now_ms,
            reason: SessionRejectReason::ReplayDetected,
        };
    }

    if rec.revoked
        || rec
            .min_issued_at_ms
            .is_some_and(|min_iat| rec.issued_at_ms < min_iat)
    {
        return RefreshDecision::RejectUnauthorized {
            reason: SessionRejectReason::Revoked,
        };
    }

    if !rec.subject_active {
        return RefreshDecision::RejectUnauthorized {
            reason: SessionRejectReason::SubjectDisabled,
        };
    }

    let effective_expires_at_ms = rec
        .absolute_expires_at_ms
        .map_or(rec.refresh_expires_at_ms, |abs| {
            rec.refresh_expires_at_ms.min(abs)
        });
    if now_ms >= effective_expires_at_ms {
        return RefreshDecision::RejectUnauthorized {
            reason: SessionRejectReason::Expired,
        };
    }

    if !constant_time_eq(
        rec.current_refresh_hash.as_bytes(),
        presented_refresh_hash.as_bytes(),
    ) {
        return RefreshDecision::RejectUnauthorized {
            reason: SessionRejectReason::Unrecognized,
        };
    }

    let raw_next_access = now_ms.saturating_add(policy.access_ttl_ms());
    let raw_next_refresh = now_ms.saturating_add(policy.refresh_ttl_ms());
    let (next_access_expires_at_ms, next_refresh_expires_at_ms) = match rec.absolute_expires_at_ms {
        Some(abs) => (raw_next_access.min(abs), raw_next_refresh.min(abs)),
        None => (raw_next_access, raw_next_refresh),
    };

    RefreshDecision::Rotated {
        session_id: rec.session_id.clone(),
        subject_id: rec.subject_id.clone(),
        next_access_expires_at_ms,
        next_refresh_expires_at_ms,
    }
}

/// Typed-[`EpochMs`] entrypoint delegating to [`decide_refresh_rotation`].
#[must_use]
pub fn decide_refresh_rotation_at(
    record: Option<&RefreshSessionRecord>,
    presented_refresh_hash: &str,
    now: EpochMs,
    policy: &RefreshRotationPolicy,
) -> RefreshDecision {
    decide_refresh_rotation(record, presented_refresh_hash, now.as_millis(), policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn active_access_record() -> AccessSessionRecord {
        AccessSessionRecord {
            session_id: "sess-001".to_owned(),
            subject_id: "user-001".to_owned(),
            subject_active: true,
            revoked: false,
            issued_at_ms: 1_000,
            min_issued_at_ms: Some(0),
            access_expires_at_ms: 5_000,
            absolute_expires_at_ms: None,
        }
    }

    fn active_refresh_record(
        current_hash: &str,
        previous_hash: Option<&str>,
    ) -> RefreshSessionRecord {
        RefreshSessionRecord {
            session_id: "sess-001".to_owned(),
            subject_id: "user-001".to_owned(),
            subject_active: true,
            revoked: false,
            current_refresh_hash: current_hash.to_owned(),
            previous_refresh_hash: previous_hash.map(str::to_owned),
            presented_token_consumed: false,
            issued_at_ms: 1_000,
            min_issued_at_ms: Some(0),
            refresh_expires_at_ms: 10_000,
            absolute_expires_at_ms: None,
        }
    }

    #[test]
    fn evaluate_access_session_table_covers_all_lifecycle_boundaries() {
        let base = active_access_record();

        // Active right up to `expires_at - 1`.
        assert_eq!(
            evaluate_access_session(Some(&base), 4_999),
            Ok(ActiveAccessSession {
                session_id: "sess-001".to_owned(),
                subject_id: "user-001".to_owned(),
                effective_expires_at_ms: 5_000,
            })
        );
        assert_eq!(
            evaluate_access_session_at(Some(&base), EpochMs::from_millis(4_999)),
            evaluate_access_session(Some(&base), 4_999)
        );
        assert_eq!(
            evaluate_access_session_at(Some(&base), EpochMs::from_millis(5_000)),
            Err(SessionRejectReason::Expired)
        );

        // Absolute cap lowers effective expiry.
        let mut capped = base.clone();
        capped.absolute_expires_at_ms = Some(4_000);
        assert_eq!(
            evaluate_access_session(Some(&capped), 3_999),
            Ok(ActiveAccessSession {
                session_id: "sess-001".to_owned(),
                subject_id: "user-001".to_owned(),
                effective_expires_at_ms: 4_000,
            })
        );
        assert_eq!(
            evaluate_access_session(Some(&capped), 4_000),
            Err(SessionRejectReason::Expired)
        );

        let mut revoked_flag = base.clone();
        revoked_flag.revoked = true;

        let mut revoked_cutoff = base.clone();
        revoked_cutoff.min_issued_at_ms = Some(1_001);

        let mut disabled = base.clone();
        disabled.subject_active = false;

        let mut inverted_exp = base.clone();
        inverted_exp.access_expires_at_ms = 999;

        let mut empty_sid = base.clone();
        empty_sid.session_id = "   ".to_owned();

        let cases: &[(Option<&AccessSessionRecord>, i64, SessionRejectReason)] = &[
            (None, 2_000, SessionRejectReason::Unrecognized),
            (Some(&base), 5_000, SessionRejectReason::Expired),
            (Some(&base), 5_001, SessionRejectReason::Expired),
            (Some(&revoked_flag), 2_000, SessionRejectReason::Revoked),
            (Some(&revoked_cutoff), 2_000, SessionRejectReason::Revoked),
            (Some(&disabled), 2_000, SessionRejectReason::SubjectDisabled),
            (
                Some(&inverted_exp),
                500,
                SessionRejectReason::InvalidSessionState,
            ),
            (
                Some(&empty_sid),
                2_000,
                SessionRejectReason::InvalidSessionState,
            ),
        ];

        for &(record, now_ms, expected) in cases {
            assert_eq!(evaluate_access_session(record, now_ms), Err(expected));
        }
    }

    #[test]
    fn decide_refresh_rotation_enforces_rfc9700_rotation_replay_and_caps() {
        let policy = RefreshRotationPolicy::new(2_000, 10_000).unwrap();
        let h1 = hash_opaque_token("opaque_refresh_v1");
        let h2 = hash_opaque_token("opaque_refresh_v2");
        let h_unknown = hash_opaque_token("opaque_refresh_other");

        let mut rec = active_refresh_record(&h2, Some(&h1));

        // Active current token rotates and advances expiries.
        assert_eq!(
            decide_refresh_rotation(Some(&rec), &h2, 5_000, &policy),
            RefreshDecision::Rotated {
                session_id: "sess-001".to_owned(),
                subject_id: "user-001".to_owned(),
                next_access_expires_at_ms: 7_000,
                next_refresh_expires_at_ms: 15_000,
            }
        );
        assert_eq!(
            decide_refresh_rotation_at(Some(&rec), &h2, EpochMs::from_millis(5_000), &policy),
            decide_refresh_rotation(Some(&rec), &h2, 5_000, &policy)
        );

        // Absolute family expiry caps rotated expiries.
        rec.absolute_expires_at_ms = Some(12_000);
        assert_eq!(
            decide_refresh_rotation(Some(&rec), &h2, 5_000, &policy),
            RefreshDecision::Rotated {
                session_id: "sess-001".to_owned(),
                subject_id: "user-001".to_owned(),
                next_access_expires_at_ms: 7_000,
                next_refresh_expires_at_ms: 12_000,
            }
        );

        // Replaying previous refresh token triggers RFC 9700 family revocation.
        assert_eq!(
            decide_refresh_rotation(Some(&rec), &h1, 5_000, &policy),
            RefreshDecision::RevokeFamilyAndReject {
                session_id: "sess-001".to_owned(),
                subject_id: "user-001".to_owned(),
                revoked_at_ms: 5_000,
                reason: SessionRejectReason::ReplayDetected,
            }
        );

        // Multi-row token-family schema: `presented_token_consumed = true` also revokes family.
        let mut multi_row = active_refresh_record(&h2, None);
        multi_row.presented_token_consumed = true;
        assert_eq!(
            decide_refresh_rotation(Some(&multi_row), &h1, 6_000, &policy),
            RefreshDecision::RevokeFamilyAndReject {
                session_id: "sess-001".to_owned(),
                subject_id: "user-001".to_owned(),
                revoked_at_ms: 6_000,
                reason: SessionRejectReason::ReplayDetected,
            }
        );

        // After the caller commits revocation in the same transaction, the current token is rejected.
        rec.revoked = true;
        assert_eq!(
            decide_refresh_rotation(Some(&rec), &h2, 5_001, &policy),
            RefreshDecision::RejectUnauthorized {
                reason: SessionRejectReason::Revoked,
            }
        );

        // Unknown / empty / expired / disabled / mismatched cases reject without mutating state.
        let active = active_refresh_record(&h2, Some(&h1));
        let mut disabled = active.clone();
        disabled.subject_active = false;
        let mut min_iat_revoked = active.clone();
        min_iat_revoked.min_issued_at_ms = Some(1_001);
        let mut empty_hash = active.clone();
        empty_hash.current_refresh_hash = String::new();

        let reject_cases: &[(
            Option<&RefreshSessionRecord>,
            &str,
            i64,
            SessionRejectReason,
        )] = &[
            (None, &h2, 5_000, SessionRejectReason::Unrecognized),
            (Some(&active), "", 5_000, SessionRejectReason::Unrecognized),
            (
                Some(&active),
                &h_unknown,
                5_000,
                SessionRejectReason::Unrecognized,
            ),
            (Some(&active), &h2, 10_000, SessionRejectReason::Expired),
            (
                Some(&disabled),
                &h2,
                5_000,
                SessionRejectReason::SubjectDisabled,
            ),
            (
                Some(&min_iat_revoked),
                &h2,
                5_000,
                SessionRejectReason::Revoked,
            ),
            (
                Some(&empty_hash),
                &h2,
                5_000,
                SessionRejectReason::InvalidSessionState,
            ),
        ];

        for &(record, hash, now_ms, expected_reason) in reject_cases {
            assert_eq!(
                decide_refresh_rotation(record, hash, now_ms, &policy),
                RefreshDecision::RejectUnauthorized {
                    reason: expected_reason,
                }
            );
        }

        // Corrupted state where `previous_refresh_hash == current_refresh_hash` fails closed via replay revocation.
        let corrupted_same_hash = active_refresh_record(&h2, Some(&h2));
        assert_eq!(
            decide_refresh_rotation(Some(&corrupted_same_hash), &h2, 5_000, &policy),
            RefreshDecision::RevokeFamilyAndReject {
                session_id: "sess-001".to_owned(),
                subject_id: "user-001".to_owned(),
                revoked_at_ms: 5_000,
                reason: SessionRejectReason::ReplayDetected,
            }
        );
    }

    #[test]
    fn policy_validation_and_refresh_record_debug_redaction() {
        assert_eq!(
            RefreshRotationPolicy::new(0, 1_000),
            Err(SessionPolicyError::NonPositiveAccessTtl)
        );
        assert_eq!(
            RefreshRotationPolicy::new(-5, 1_000),
            Err(SessionPolicyError::NonPositiveAccessTtl)
        );
        assert_eq!(
            RefreshRotationPolicy::new(1_000, 0),
            Err(SessionPolicyError::NonPositiveRefreshTtl)
        );

        let cur = hash_opaque_token("raw-current-secret-token");
        let prev = hash_opaque_token("raw-previous-secret-token");
        let rec = active_refresh_record(&cur, Some(&prev));
        let debug = format!("{rec:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains(&cur));
        assert!(!debug.contains(&prev));
    }

    #[test]
    fn rfc9700_end_to_end_transactional_rotation_and_replay_revocation_lifecycle() {
        let policy = RefreshRotationPolicy::new(60_000, 600_000).unwrap();
        let r1 = hash_opaque_token("opaque-refresh-1");
        let r2 = hash_opaque_token("opaque-refresh-2");

        // Initial session state stored in DB.
        let mut refresh_row = RefreshSessionRecord {
            session_id: "sess-family-42".to_owned(),
            subject_id: "acct-7".to_owned(),
            subject_active: true,
            revoked: false,
            current_refresh_hash: r1.clone(),
            previous_refresh_hash: None,
            presented_token_consumed: false,
            issued_at_ms: 10_000,
            min_issued_at_ms: Some(10_000), // exact equality remains valid
            refresh_expires_at_ms: 610_000,
            absolute_expires_at_ms: Some(1_000_000),
        };
        let mut access_row = AccessSessionRecord {
            session_id: "sess-family-42".to_owned(),
            subject_id: "acct-7".to_owned(),
            subject_active: true,
            revoked: false,
            issued_at_ms: 10_000,
            min_issued_at_ms: Some(10_000),
            access_expires_at_ms: 70_000,
            absolute_expires_at_ms: Some(1_000_000),
        };

        assert!(evaluate_access_session(Some(&access_row), 50_000).is_ok());

        // Step 1: Legitimate rotation with r1 -> commit r2 in the same transaction.
        match decide_refresh_rotation(Some(&refresh_row), &r1, 50_000, &policy) {
            RefreshDecision::Rotated {
                next_access_expires_at_ms,
                next_refresh_expires_at_ms,
                ..
            } => {
                assert_eq!(next_access_expires_at_ms, 110_000);
                assert_eq!(next_refresh_expires_at_ms, 650_000);
                refresh_row.previous_refresh_hash = Some(refresh_row.current_refresh_hash.clone());
                refresh_row.current_refresh_hash = r2.clone();
                refresh_row.refresh_expires_at_ms = next_refresh_expires_at_ms;
                access_row.access_expires_at_ms = next_access_expires_at_ms;
            }
            other => panic!("expected Rotated, got {other:?}"),
        }

        // Step 2: Attacker replays r1 -> commit family revocation in the same transaction.
        match decide_refresh_rotation(Some(&refresh_row), &r1, 60_000, &policy) {
            RefreshDecision::RevokeFamilyAndReject {
                session_id,
                revoked_at_ms,
                reason,
                ..
            } => {
                assert_eq!(session_id, "sess-family-42");
                assert_eq!(revoked_at_ms, 60_000);
                assert_eq!(reason, SessionRejectReason::ReplayDetected);
                refresh_row.revoked = true;
                access_row.revoked = true;
            }
            other => panic!("expected RevokeFamilyAndReject, got {other:?}"),
        }

        // Step 3: Both the legitimate r2 refresh token and access session are now permanently revoked.
        assert_eq!(
            decide_refresh_rotation(Some(&refresh_row), &r2, 60_001, &policy),
            RefreshDecision::RejectUnauthorized {
                reason: SessionRejectReason::Revoked,
            }
        );
        assert_eq!(
            evaluate_access_session(Some(&access_row), 60_001),
            Err(SessionRejectReason::Revoked)
        );
    }

    #[test]
    fn saturating_expiry_and_absolute_ceiling_boundaries() {
        let policy = RefreshRotationPolicy::new(1_000, 5_000).unwrap();
        let h = hash_opaque_token("refresh-cap");

        // `now_ms + ttl` saturates at `i64::MAX` instead of overflowing.
        let mut near_max = active_refresh_record(&h, None);
        near_max.refresh_expires_at_ms = i64::MAX;
        assert_eq!(
            decide_refresh_rotation(Some(&near_max), &h, i64::MAX - 10, &policy),
            RefreshDecision::Rotated {
                session_id: "sess-001".to_owned(),
                subject_id: "user-001".to_owned(),
                next_access_expires_at_ms: i64::MAX,
                next_refresh_expires_at_ms: i64::MAX,
            }
        );

        // Reaching `absolute_expires_at_ms` expires the session even when sliding expiry is later.
        let mut abs_expired = active_refresh_record(&h, None);
        abs_expired.refresh_expires_at_ms = 20_000;
        abs_expired.absolute_expires_at_ms = Some(8_000);
        assert_eq!(
            decide_refresh_rotation(Some(&abs_expired), &h, 8_000, &policy),
            RefreshDecision::RejectUnauthorized {
                reason: SessionRejectReason::Expired,
            }
        );
    }
}
