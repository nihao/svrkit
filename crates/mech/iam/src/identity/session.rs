//! Pure opaque session evaluation and RFC 9700 refresh-token rotation decisions.
//!
//! All functions in this module are pure, synchronous, and zero-I/O: callers pass validated
//! session snapshots carrying [`EpochMs`] timestamps and an explicit `now: EpochMs`.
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
//!   family revoked (idempotently preserving any earlier `revoked_at`) and **commit** that
//!   revocation transaction before returning an unauthorized (`401`) response to the caller.
//!   Rolling back the transaction on error would discard the RFC 9700 replay revocation!

use std::fmt;

use svrkit_core::EpochMs;
use svrkit_core::crypto::constant_time_eq;
use thiserror::Error;

pub use crate::credential::hash_opaque_token;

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

impl From<SessionPolicyError> for svrkit_core::ApplicationError {
    fn from(err: SessionPolicyError) -> Self {
        Self::internal_with_source(err)
    }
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
    /// The session was explicitly revoked or invalidated by a subject-wide `min_issued_at` cutoff.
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

/// Validated snapshot of a persisted opaque access session evaluated by
/// [`evaluate_access_session`].
///
/// Construction via [`AccessSessionRecord::try_new`] enforces non-blank identifiers and monotonic
/// timestamps (`access_expires_at >= issued_at`, `absolute_expires_at >= issued_at`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessSessionRecord {
    session_id: String,
    subject_id: String,
    subject_active: bool,
    revoked: bool,
    issued_at: EpochMs,
    min_issued_at: Option<EpochMs>,
    access_expires_at: EpochMs,
    absolute_expires_at: Option<EpochMs>,
}

impl AccessSessionRecord {
    /// Validates and constructs an active, non-revoked [`AccessSessionRecord`].
    pub fn try_new(
        session_id: impl Into<String>,
        subject_id: impl Into<String>,
        issued_at: EpochMs,
        access_expires_at: EpochMs,
    ) -> Result<Self, SessionRejectReason> {
        let session_id = session_id.into();
        let subject_id = subject_id.into();
        if session_id.trim().is_empty()
            || subject_id.trim().is_empty()
            || access_expires_at < issued_at
        {
            return Err(SessionRejectReason::InvalidSessionState);
        }
        Ok(Self {
            session_id,
            subject_id,
            subject_active: true,
            revoked: false,
            issued_at,
            min_issued_at: None,
            access_expires_at,
            absolute_expires_at: None,
        })
    }

    /// Sets whether the owning subject account is active.
    #[must_use]
    pub const fn with_subject_active(mut self, subject_active: bool) -> Self {
        self.subject_active = subject_active;
        self
    }

    /// Sets the explicit revocation flag.
    #[must_use]
    pub const fn with_revoked(mut self, revoked: bool) -> Self {
        self.revoked = revoked;
        self
    }

    /// Sets the optional subject-wide minimum valid issuance timestamp.
    #[must_use]
    pub const fn with_min_issued_at(mut self, min_issued_at: Option<EpochMs>) -> Self {
        self.min_issued_at = min_issued_at;
        self
    }

    /// Validates and sets the optional hard family-level absolute expiration timestamp.
    pub fn with_absolute_expires_at(
        mut self,
        absolute_expires_at: Option<EpochMs>,
    ) -> Result<Self, SessionRejectReason> {
        if absolute_expires_at.is_some_and(|abs| abs < self.issued_at) {
            return Err(SessionRejectReason::InvalidSessionState);
        }
        self.absolute_expires_at = absolute_expires_at;
        Ok(self)
    }

    /// Returns the session identifier.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Returns the owning subject identifier.
    #[must_use]
    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }

    /// Returns whether the owning subject account is active.
    #[must_use]
    pub const fn subject_active(&self) -> bool {
        self.subject_active
    }

    /// Returns whether this session is explicitly marked revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Returns the session issuance timestamp.
    #[must_use]
    pub const fn issued_at(&self) -> EpochMs {
        self.issued_at
    }

    /// Returns the optional subject-wide minimum valid issuance timestamp.
    #[must_use]
    pub const fn min_issued_at(&self) -> Option<EpochMs> {
        self.min_issued_at
    }

    /// Returns the access token expiration timestamp.
    #[must_use]
    pub const fn access_expires_at(&self) -> EpochMs {
        self.access_expires_at
    }

    /// Returns the optional hard family-level absolute expiration timestamp.
    #[must_use]
    pub const fn absolute_expires_at(&self) -> Option<EpochMs> {
        self.absolute_expires_at
    }
}

/// Verified active access session returned by [`evaluate_access_session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveAccessSession {
    session_id: String,
    subject_id: String,
    effective_expires_at: EpochMs,
}

impl ActiveAccessSession {
    /// Returns the unique identifier of the verified session.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Returns the identifier of the authenticated subject / account.
    #[must_use]
    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }

    /// Returns the effective expiration timestamp (`min(access_expires_at, absolute_expires_at)`).
    #[must_use]
    pub const fn effective_expires_at(&self) -> EpochMs {
        self.effective_expires_at
    }
}

/// Validated snapshot of a persisted refresh session/family evaluated by
/// [`decide_refresh_rotation`].
///
/// Stored refresh token hashes are redacted from [`fmt::Debug`] output.
#[derive(Clone, PartialEq, Eq)]
pub struct RefreshSessionRecord {
    session_id: String,
    subject_id: String,
    subject_active: bool,
    revoked: bool,
    current_refresh_hash: String,
    previous_refresh_hash: Option<String>,
    presented_token_consumed: bool,
    issued_at: EpochMs,
    min_issued_at: Option<EpochMs>,
    refresh_expires_at: EpochMs,
    absolute_expires_at: Option<EpochMs>,
}

impl RefreshSessionRecord {
    /// Validates and constructs an active, non-revoked [`RefreshSessionRecord`].
    pub fn try_new(
        session_id: impl Into<String>,
        subject_id: impl Into<String>,
        current_refresh_hash: impl Into<String>,
        issued_at: EpochMs,
        refresh_expires_at: EpochMs,
    ) -> Result<Self, SessionRejectReason> {
        let session_id = session_id.into();
        let subject_id = subject_id.into();
        let current_refresh_hash = current_refresh_hash.into();
        if session_id.trim().is_empty()
            || subject_id.trim().is_empty()
            || current_refresh_hash.is_empty()
            || refresh_expires_at < issued_at
        {
            return Err(SessionRejectReason::InvalidSessionState);
        }
        Ok(Self {
            session_id,
            subject_id,
            subject_active: true,
            revoked: false,
            current_refresh_hash,
            previous_refresh_hash: None,
            presented_token_consumed: false,
            issued_at,
            min_issued_at: None,
            refresh_expires_at,
            absolute_expires_at: None,
        })
    }

    /// Sets whether the owning subject account is active.
    #[must_use]
    pub const fn with_subject_active(mut self, subject_active: bool) -> Self {
        self.subject_active = subject_active;
        self
    }

    /// Sets the explicit revocation flag.
    #[must_use]
    pub const fn with_revoked(mut self, revoked: bool) -> Self {
        self.revoked = revoked;
        self
    }

    /// Sets the previously active refresh token digest for dual-hash replay detection.
    #[must_use]
    pub fn with_previous_refresh_hash(mut self, previous_refresh_hash: Option<String>) -> Self {
        self.previous_refresh_hash = previous_refresh_hash;
        self
    }

    /// Marks whether the storage layer matched the presented token to a previously consumed
    /// historical token row in a multi-row token family.
    #[must_use]
    pub const fn with_presented_token_consumed(mut self, presented_token_consumed: bool) -> Self {
        self.presented_token_consumed = presented_token_consumed;
        self
    }

    /// Sets the optional subject-wide minimum valid issuance timestamp.
    #[must_use]
    pub const fn with_min_issued_at(mut self, min_issued_at: Option<EpochMs>) -> Self {
        self.min_issued_at = min_issued_at;
        self
    }

    /// Validates and sets the optional hard family-level absolute expiration timestamp.
    pub fn with_absolute_expires_at(
        mut self,
        absolute_expires_at: Option<EpochMs>,
    ) -> Result<Self, SessionRejectReason> {
        if absolute_expires_at.is_some_and(|abs| abs < self.issued_at) {
            return Err(SessionRejectReason::InvalidSessionState);
        }
        self.absolute_expires_at = absolute_expires_at;
        Ok(self)
    }

    /// Returns the session/family identifier.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Returns the owning subject identifier.
    #[must_use]
    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }

    /// Returns whether the owning subject account is active.
    #[must_use]
    pub const fn subject_active(&self) -> bool {
        self.subject_active
    }

    /// Returns whether this session family is explicitly marked revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Returns whether the presented token was matched to a previously consumed token row.
    #[must_use]
    pub const fn presented_token_consumed(&self) -> bool {
        self.presented_token_consumed
    }

    /// Returns the session issuance timestamp.
    #[must_use]
    pub const fn issued_at(&self) -> EpochMs {
        self.issued_at
    }

    /// Returns the optional subject-wide minimum valid issuance timestamp.
    #[must_use]
    pub const fn min_issued_at(&self) -> Option<EpochMs> {
        self.min_issued_at
    }

    /// Returns the current sliding refresh expiration timestamp.
    #[must_use]
    pub const fn refresh_expires_at(&self) -> EpochMs {
        self.refresh_expires_at
    }

    /// Returns the optional hard family-level absolute expiration timestamp.
    #[must_use]
    pub const fn absolute_expires_at(&self) -> Option<EpochMs> {
        self.absolute_expires_at
    }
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
            .field("issued_at", &self.issued_at)
            .field("min_issued_at", &self.min_issued_at)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .field("absolute_expires_at", &self.absolute_expires_at)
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
        next_access_expires_at: EpochMs,
        next_refresh_expires_at: EpochMs,
    },
    /// Reject the refresh request without mutating persisted session state.
    RejectUnauthorized { reason: SessionRejectReason },
    /// Replay of a rotated or already-consumed refresh token was detected (RFC 9700).
    ///
    /// Revoke the entire session/token family in the same transaction (setting `revoked_at`
    /// idempotently) and commit before returning `401 Unauthorized`.
    RevokeFamilyAndReject {
        session_id: String,
        subject_id: String,
        revoked_at: EpochMs,
        reason: SessionRejectReason,
    },
}

/// Pure lifecycle evaluation of a persisted opaque access session at explicit `now`.
///
/// Evaluation order (fail-closed):
/// 1. Missing record -> [`SessionRejectReason::Unrecognized`]
/// 2. Explicit revocation flag or `issued_at < min_issued_at` -> [`SessionRejectReason::Revoked`]
/// 3. Disabled subject (`!subject_active`) -> [`SessionRejectReason::SubjectDisabled`]
/// 4. Expiration (`now >= effective_expires_at`) -> [`SessionRejectReason::Expired`]
pub fn evaluate_access_session(
    record: Option<&AccessSessionRecord>,
    now: EpochMs,
) -> Result<ActiveAccessSession, SessionRejectReason> {
    let Some(rec) = record else {
        return Err(SessionRejectReason::Unrecognized);
    };

    if rec.revoked
        || rec
            .min_issued_at
            .is_some_and(|min_iat| rec.issued_at < min_iat)
    {
        return Err(SessionRejectReason::Revoked);
    }

    if !rec.subject_active {
        return Err(SessionRejectReason::SubjectDisabled);
    }

    let effective_expires_at = rec
        .absolute_expires_at
        .map_or(rec.access_expires_at, |abs| rec.access_expires_at.min(abs));
    if now >= effective_expires_at {
        return Err(SessionRejectReason::Expired);
    }

    Ok(ActiveAccessSession {
        session_id: rec.session_id.clone(),
        subject_id: rec.subject_id.clone(),
        effective_expires_at,
    })
}

/// Pure RFC 9700 refresh token rotation and replay-detection decision at explicit `now`.
///
/// # Transactional Semantics
///
/// The caller **MUST** run the session lookup, this decision, and the resulting persistence update
/// inside a single atomic database transaction:
/// - On [`RefreshDecision::Rotated`]: atomically advance `previous_refresh_hash = current_refresh_hash`,
///   store the newly generated access/refresh hashes, and write `next_access_expires_at` /
///   `next_refresh_expires_at`.
/// - On [`RefreshDecision::RevokeFamilyAndReject`]: atomically revoke the entire session/token
///   family (`revoked_at = COALESCE(revoked_at, revoked_at_param)`) and **commit** the
///   transaction before sending `401 Unauthorized`.
/// - On [`RefreshDecision::RejectUnauthorized`]: do not mutate session state.
#[must_use]
pub fn decide_refresh_rotation(
    record: Option<&RefreshSessionRecord>,
    presented_refresh_hash: &str,
    now: EpochMs,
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

    // RFC 9700 §4.14.2: Replay detection runs before revocation/expiry checks so any reuse of a
    // rotated or previously consumed refresh token triggers idempotent family-wide revocation.
    let matched_previous = rec.previous_refresh_hash.as_deref().is_some_and(|prev| {
        !prev.is_empty() && constant_time_eq(prev.as_bytes(), presented_refresh_hash.as_bytes())
    });
    if rec.presented_token_consumed || matched_previous {
        return RefreshDecision::RevokeFamilyAndReject {
            session_id: rec.session_id.clone(),
            subject_id: rec.subject_id.clone(),
            revoked_at: now,
            reason: SessionRejectReason::ReplayDetected,
        };
    }

    if rec.revoked
        || rec
            .min_issued_at
            .is_some_and(|min_iat| rec.issued_at < min_iat)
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

    let effective_expires_at = rec
        .absolute_expires_at
        .map_or(rec.refresh_expires_at, |abs| {
            rec.refresh_expires_at.min(abs)
        });
    if now >= effective_expires_at {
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

    let raw_next_access = now.saturating_add(policy.access_ttl_ms());
    let raw_next_refresh = now.saturating_add(policy.refresh_ttl_ms());
    let (next_access_expires_at, next_refresh_expires_at) = match rec.absolute_expires_at {
        Some(abs) => (raw_next_access.min(abs), raw_next_refresh.min(abs)),
        None => (raw_next_access, raw_next_refresh),
    };

    RefreshDecision::Rotated {
        session_id: rec.session_id.clone(),
        subject_id: rec.subject_id.clone(),
        next_access_expires_at,
        next_refresh_expires_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(v: i64) -> EpochMs {
        EpochMs::from_millis(v)
    }

    fn active_access_record() -> AccessSessionRecord {
        AccessSessionRecord::try_new("sess-001", "user-001", ms(1_000), ms(5_000))
            .expect("valid access record")
            .with_min_issued_at(Some(ms(0)))
    }

    fn active_refresh_record(
        current_hash: &str,
        previous_hash: Option<&str>,
    ) -> RefreshSessionRecord {
        RefreshSessionRecord::try_new("sess-001", "user-001", current_hash, ms(1_000), ms(10_000))
            .expect("valid refresh record")
            .with_previous_refresh_hash(previous_hash.map(str::to_owned))
            .with_min_issued_at(Some(ms(0)))
    }

    #[test]
    fn constructors_enforce_session_invariants_at_parse_time() {
        assert_eq!(
            AccessSessionRecord::try_new("   ", "user-1", ms(1_000), ms(5_000)),
            Err(SessionRejectReason::InvalidSessionState)
        );
        assert_eq!(
            AccessSessionRecord::try_new("sess-1", "", ms(1_000), ms(5_000)),
            Err(SessionRejectReason::InvalidSessionState)
        );
        assert_eq!(
            AccessSessionRecord::try_new("sess-1", "user-1", ms(1_000), ms(999)),
            Err(SessionRejectReason::InvalidSessionState)
        );
        assert_eq!(
            AccessSessionRecord::try_new("sess-1", "user-1", ms(1_000), ms(5_000))
                .expect("valid")
                .with_absolute_expires_at(Some(ms(999))),
            Err(SessionRejectReason::InvalidSessionState)
        );

        assert_eq!(
            RefreshSessionRecord::try_new("sess-1", "user-1", "", ms(1_000), ms(5_000)),
            Err(SessionRejectReason::InvalidSessionState)
        );
        assert_eq!(
            RefreshSessionRecord::try_new("sess-1", "user-1", "hash", ms(1_000), ms(999)),
            Err(SessionRejectReason::InvalidSessionState)
        );
        assert_eq!(
            RefreshSessionRecord::try_new("sess-1", "user-1", "hash", ms(1_000), ms(5_000))
                .expect("valid")
                .with_absolute_expires_at(Some(ms(999))),
            Err(SessionRejectReason::InvalidSessionState)
        );
    }

    #[test]
    fn evaluate_access_session_table_covers_all_lifecycle_boundaries() {
        let base = active_access_record();

        let active = evaluate_access_session(Some(&base), ms(4_999)).expect("active");
        assert_eq!(active.session_id(), "sess-001");
        assert_eq!(active.subject_id(), "user-001");
        assert_eq!(active.effective_expires_at(), ms(5_000));
        assert_eq!(
            evaluate_access_session(Some(&base), ms(5_000)),
            Err(SessionRejectReason::Expired)
        );

        let capped = base
            .clone()
            .with_absolute_expires_at(Some(ms(4_000)))
            .expect("valid cap");
        let capped_active = evaluate_access_session(Some(&capped), ms(3_999)).expect("active");
        assert_eq!(capped_active.effective_expires_at(), ms(4_000));
        assert_eq!(
            evaluate_access_session(Some(&capped), ms(4_000)),
            Err(SessionRejectReason::Expired)
        );

        let revoked_flag = base.clone().with_revoked(true);
        let revoked_cutoff = base.clone().with_min_issued_at(Some(ms(1_001)));
        let disabled = base.clone().with_subject_active(false);

        let cases: &[(Option<&AccessSessionRecord>, EpochMs, SessionRejectReason)] = &[
            (None, ms(2_000), SessionRejectReason::Unrecognized),
            (Some(&base), ms(5_000), SessionRejectReason::Expired),
            (Some(&base), ms(5_001), SessionRejectReason::Expired),
            (Some(&revoked_flag), ms(2_000), SessionRejectReason::Revoked),
            (
                Some(&revoked_cutoff),
                ms(2_000),
                SessionRejectReason::Revoked,
            ),
            (
                Some(&disabled),
                ms(2_000),
                SessionRejectReason::SubjectDisabled,
            ),
        ];

        for &(record, now, expected) in cases {
            assert_eq!(evaluate_access_session(record, now), Err(expected));
        }
    }

    #[test]
    fn decide_refresh_rotation_enforces_rfc9700_rotation_replay_and_caps() {
        let policy = RefreshRotationPolicy::new(2_000, 10_000).expect("policy");
        let h1 = hash_opaque_token("opaque_refresh_v1");
        let h2 = hash_opaque_token("opaque_refresh_v2");
        let h_unknown = hash_opaque_token("opaque_refresh_other");

        let mut rec = active_refresh_record(&h2, Some(&h1));

        assert_eq!(
            decide_refresh_rotation(Some(&rec), &h2, ms(5_000), &policy),
            RefreshDecision::Rotated {
                session_id: "sess-001".to_owned(),
                subject_id: "user-001".to_owned(),
                next_access_expires_at: ms(7_000),
                next_refresh_expires_at: ms(15_000),
            }
        );

        rec = rec
            .with_absolute_expires_at(Some(ms(12_000)))
            .expect("valid cap");
        assert_eq!(
            decide_refresh_rotation(Some(&rec), &h2, ms(5_000), &policy),
            RefreshDecision::Rotated {
                session_id: "sess-001".to_owned(),
                subject_id: "user-001".to_owned(),
                next_access_expires_at: ms(7_000),
                next_refresh_expires_at: ms(12_000),
            }
        );

        assert_eq!(
            decide_refresh_rotation(Some(&rec), &h1, ms(5_000), &policy),
            RefreshDecision::RevokeFamilyAndReject {
                session_id: "sess-001".to_owned(),
                subject_id: "user-001".to_owned(),
                revoked_at: ms(5_000),
                reason: SessionRejectReason::ReplayDetected,
            }
        );

        let multi_row = active_refresh_record(&h2, None).with_presented_token_consumed(true);
        assert_eq!(
            decide_refresh_rotation(Some(&multi_row), &h1, ms(6_000), &policy),
            RefreshDecision::RevokeFamilyAndReject {
                session_id: "sess-001".to_owned(),
                subject_id: "user-001".to_owned(),
                revoked_at: ms(6_000),
                reason: SessionRejectReason::ReplayDetected,
            }
        );

        rec = rec.with_revoked(true);
        assert_eq!(
            decide_refresh_rotation(Some(&rec), &h2, ms(5_001), &policy),
            RefreshDecision::RejectUnauthorized {
                reason: SessionRejectReason::Revoked,
            }
        );

        let active = active_refresh_record(&h2, Some(&h1));
        let disabled = active.clone().with_subject_active(false);
        let min_iat_revoked = active.clone().with_min_issued_at(Some(ms(1_001)));

        let reject_cases: &[(
            Option<&RefreshSessionRecord>,
            &str,
            EpochMs,
            SessionRejectReason,
        )] = &[
            (None, &h2, ms(5_000), SessionRejectReason::Unrecognized),
            (
                Some(&active),
                "",
                ms(5_000),
                SessionRejectReason::Unrecognized,
            ),
            (
                Some(&active),
                &h_unknown,
                ms(5_000),
                SessionRejectReason::Unrecognized,
            ),
            (Some(&active), &h2, ms(10_000), SessionRejectReason::Expired),
            (
                Some(&disabled),
                &h2,
                ms(5_000),
                SessionRejectReason::SubjectDisabled,
            ),
            (
                Some(&min_iat_revoked),
                &h2,
                ms(5_000),
                SessionRejectReason::Revoked,
            ),
        ];

        for &(record, hash, now, expected_reason) in reject_cases {
            assert_eq!(
                decide_refresh_rotation(record, hash, now, &policy),
                RefreshDecision::RejectUnauthorized {
                    reason: expected_reason,
                }
            );
        }

        let corrupted_same_hash = active_refresh_record(&h2, Some(&h2));
        assert_eq!(
            decide_refresh_rotation(Some(&corrupted_same_hash), &h2, ms(5_000), &policy),
            RefreshDecision::RevokeFamilyAndReject {
                session_id: "sess-001".to_owned(),
                subject_id: "user-001".to_owned(),
                revoked_at: ms(5_000),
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
        let policy = RefreshRotationPolicy::new(60_000, 600_000).expect("policy");
        let r1 = hash_opaque_token("opaque-refresh-1");
        let r2 = hash_opaque_token("opaque-refresh-2");

        let mut refresh_row = RefreshSessionRecord::try_new(
            "sess-family-42",
            "acct-7",
            r1.clone(),
            ms(10_000),
            ms(610_000),
        )
        .expect("refresh row")
        .with_min_issued_at(Some(ms(10_000)))
        .with_absolute_expires_at(Some(ms(1_000_000)))
        .expect("abs");
        let mut access_row =
            AccessSessionRecord::try_new("sess-family-42", "acct-7", ms(10_000), ms(70_000))
                .expect("access row")
                .with_min_issued_at(Some(ms(10_000)))
                .with_absolute_expires_at(Some(ms(1_000_000)))
                .expect("abs");

        assert!(evaluate_access_session(Some(&access_row), ms(50_000)).is_ok());

        match decide_refresh_rotation(Some(&refresh_row), &r1, ms(50_000), &policy) {
            RefreshDecision::Rotated {
                next_access_expires_at,
                next_refresh_expires_at,
                ..
            } => {
                assert_eq!(next_access_expires_at, ms(110_000));
                assert_eq!(next_refresh_expires_at, ms(650_000));
                refresh_row = RefreshSessionRecord::try_new(
                    "sess-family-42",
                    "acct-7",
                    r2.clone(),
                    ms(10_000),
                    next_refresh_expires_at,
                )
                .expect("rotated refresh")
                .with_previous_refresh_hash(Some(r1.clone()))
                .with_min_issued_at(Some(ms(10_000)))
                .with_absolute_expires_at(Some(ms(1_000_000)))
                .expect("abs");
                access_row = AccessSessionRecord::try_new(
                    "sess-family-42",
                    "acct-7",
                    ms(10_000),
                    next_access_expires_at,
                )
                .expect("rotated access")
                .with_min_issued_at(Some(ms(10_000)))
                .with_absolute_expires_at(Some(ms(1_000_000)))
                .expect("abs");
            }
            other => panic!("expected Rotated, got {other:?}"),
        }

        match decide_refresh_rotation(Some(&refresh_row), &r1, ms(60_000), &policy) {
            RefreshDecision::RevokeFamilyAndReject {
                session_id,
                revoked_at,
                reason,
                ..
            } => {
                assert_eq!(session_id, "sess-family-42");
                assert_eq!(revoked_at, ms(60_000));
                assert_eq!(reason, SessionRejectReason::ReplayDetected);
                refresh_row = refresh_row.with_revoked(true);
                access_row = access_row.with_revoked(true);
            }
            other => panic!("expected RevokeFamilyAndReject, got {other:?}"),
        }

        assert_eq!(
            decide_refresh_rotation(Some(&refresh_row), &r2, ms(60_001), &policy),
            RefreshDecision::RejectUnauthorized {
                reason: SessionRejectReason::Revoked,
            }
        );
        assert_eq!(
            evaluate_access_session(Some(&access_row), ms(60_001)),
            Err(SessionRejectReason::Revoked)
        );
    }

    #[test]
    fn saturating_expiry_and_absolute_ceiling_boundaries() {
        let policy = RefreshRotationPolicy::new(1_000, 5_000).expect("policy");
        let h = hash_opaque_token("refresh-cap");

        let near_max = RefreshSessionRecord::try_new(
            "sess-001",
            "user-001",
            h.clone(),
            ms(1_000),
            ms(i64::MAX),
        )
        .expect("near max");
        assert_eq!(
            decide_refresh_rotation(Some(&near_max), &h, ms(i64::MAX - 10), &policy),
            RefreshDecision::Rotated {
                session_id: "sess-001".to_owned(),
                subject_id: "user-001".to_owned(),
                next_access_expires_at: ms(i64::MAX),
                next_refresh_expires_at: ms(i64::MAX),
            }
        );

        let abs_expired =
            RefreshSessionRecord::try_new("sess-001", "user-001", h.clone(), ms(1_000), ms(20_000))
                .expect("valid")
                .with_absolute_expires_at(Some(ms(8_000)))
                .expect("abs");
        assert_eq!(
            decide_refresh_rotation(Some(&abs_expired), &h, ms(8_000), &policy),
            RefreshDecision::RejectUnauthorized {
                reason: SessionRejectReason::Expired,
            }
        );
    }
}
