//! Pure opaque session evaluation and RFC 9700 generation-counter refresh-token rotation.
//!
//! All functions in this module are pure, synchronous, and zero-I/O: callers pass validated
//! session snapshots carrying [`EpochMs`] timestamps and an explicit `now: EpochMs`.
//!
//! # Generation-Counter Replay Detection (RFC 9700 §4.14.2)
//!
//! Instead of a 1-slot `previous_refresh_hash` (which misses replay after 2+ rotations), every
//! refresh session family tracks `(family_id: Uuid, generation: u64)` alongside the active
//! `current_refresh_hash`. Every issued refresh token encodes `(family_id, generation, secret)`
//! (see [`encode_refresh_token`] / [`parse_refresh_token`]).
//!
//! When a client presents a refresh credential for an existing `family_id`:
//! - Any historical generation `presented_generation < current_generation` (even after 2, 5, 20,
//!   or 10,000 rotations!),
//! - Any tampered future generation `presented_generation > current_generation`, or
//! - Any mismatched hash at `presented_generation == current_generation`
//!
//! immediately produces [`RefreshDecision::RevokeFamilyAndReject`] with
//! [`SessionRejectReason::ReplayDetected`].
//!
//! # Transaction Atomicity Requirement
//!
//! The imperative storage shell **MUST** execute lookup, [`decide_refresh_rotation`], and the
//! resulting write in the **same database transaction**, committing family revocation before
//! returning `401 Unauthorized`.

use std::fmt;

use svrkit_core::EpochMs;
use svrkit_core::crypto::constant_time_eq;
use thiserror::Error;
use uuid::Uuid;

use crate::credential::hash_opaque_token;

/// Configuration error returned when constructing a [`RefreshRotationPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum RefreshRotationPolicyError {
    /// Access token TTL must be strictly positive.
    #[error("access token TTL in milliseconds must be greater than zero")]
    NonPositiveAccessTtl,
    /// Refresh token TTL must be strictly positive.
    #[error("refresh token TTL in milliseconds must be greater than zero")]
    NonPositiveRefreshTtl,
}

impl From<RefreshRotationPolicyError> for svrkit_core::ApplicationError {
    fn from(err: RefreshRotationPolicyError) -> Self {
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
    pub const fn try_new(
        access_ttl_ms: i64,
        refresh_ttl_ms: i64,
    ) -> Result<Self, RefreshRotationPolicyError> {
        if access_ttl_ms <= 0 {
            return Err(RefreshRotationPolicyError::NonPositiveAccessTtl);
        }
        if refresh_ttl_ms <= 0 {
            return Err(RefreshRotationPolicyError::NonPositiveRefreshTtl);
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
    /// No matching session record was found or the presented credential is malformed.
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
    /// Replay or tampering of a refresh token in an existing family was detected (RFC 9700).
    #[error("refresh token replay detected; session family must be revoked")]
    ReplayDetected,
    /// Persisted session metadata violates required invariants (fail-closed).
    #[error("session metadata is invalid")]
    InvalidSessionState,
}

/// Validated snapshot of a persisted opaque access session evaluated by
/// [`evaluate_access_session`].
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

/// Parsed refresh credential presented by a client, carrying its family identifier,
/// monotonic generation counter, and hashed token digest.
#[derive(Clone, PartialEq, Eq)]
pub struct PresentedRefreshCredential {
    family_id: Uuid,
    generation: u64,
    refresh_hash: String,
}

impl PresentedRefreshCredential {
    /// Constructs a [`PresentedRefreshCredential`] from explicit validated parts.
    pub fn try_new(
        family_id: Uuid,
        generation: u64,
        refresh_hash: impl Into<String>,
    ) -> Result<Self, SessionRejectReason> {
        let refresh_hash = refresh_hash.into();
        if refresh_hash.is_empty() {
            return Err(SessionRejectReason::Unrecognized);
        }
        Ok(Self {
            family_id,
            generation,
            refresh_hash,
        })
    }

    /// Returns the refresh token family UUID.
    #[must_use]
    pub const fn family_id(&self) -> Uuid {
        self.family_id
    }

    /// Returns the presented generation counter.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the SHA-256 hex digest of the presented refresh token.
    #[must_use]
    pub fn refresh_hash(&self) -> &str {
        &self.refresh_hash
    }
}

impl fmt::Debug for PresentedRefreshCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresentedRefreshCredential")
            .field("family_id", &self.family_id)
            .field("generation", &self.generation)
            .field("refresh_hash", &"<redacted>")
            .finish()
    }
}

/// Encodes a generation-tagged opaque refresh token as `<family_id>.<generation>.<raw_secret>`.
///
/// The caller must supply high-entropy CSPRNG `raw_secret` (visible ASCII without `.`) and
/// persist `hash_opaque_token(&encoded)` as `current_refresh_hash`.
pub fn encode_refresh_token(
    family_id: Uuid,
    generation: u64,
    raw_secret: &str,
) -> Result<String, SessionRejectReason> {
    if raw_secret.is_empty()
        || raw_secret
            .bytes()
            .any(|b| b == b'.' || !(0x21..=0x7e).contains(&b))
    {
        return Err(SessionRejectReason::InvalidSessionState);
    }
    Ok(format!("{family_id}.{generation}.{raw_secret}"))
}

/// Parses a generation-tagged opaque refresh token `<family_id>.<generation>.<raw_secret>` into a
/// [`PresentedRefreshCredential`] whose `refresh_hash` is `hash_opaque_token(raw_token)`.
pub fn parse_refresh_token(
    raw_token: &str,
) -> Result<PresentedRefreshCredential, SessionRejectReason> {
    let mut parts = raw_token.split('.');
    let (Some(family_str), Some(gen_str), Some(secret), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(SessionRejectReason::Unrecognized);
    };
    if secret.is_empty() || !secret.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(SessionRejectReason::Unrecognized);
    }
    let family_id = Uuid::parse_str(family_str).map_err(|_| SessionRejectReason::Unrecognized)?;
    let generation = gen_str
        .parse::<u64>()
        .map_err(|_| SessionRejectReason::Unrecognized)?;
    let refresh_hash = hash_opaque_token(raw_token);
    Ok(PresentedRefreshCredential {
        family_id,
        generation,
        refresh_hash,
    })
}

/// Validated snapshot of a persisted refresh session family tracked by `(family_id, generation)`.
///
/// Stored refresh token hashes are redacted from [`fmt::Debug`] output.
#[derive(Clone, PartialEq, Eq)]
pub struct RefreshSessionRecord {
    session_id: String,
    family_id: Uuid,
    generation: u64,
    subject_id: String,
    subject_active: bool,
    revoked: bool,
    current_refresh_hash: String,
    issued_at: EpochMs,
    min_issued_at: Option<EpochMs>,
    refresh_expires_at: EpochMs,
    absolute_expires_at: Option<EpochMs>,
}

impl RefreshSessionRecord {
    /// Validates and constructs an active, non-revoked [`RefreshSessionRecord`] at `generation`.
    pub fn try_new(
        session_id: impl Into<String>,
        family_id: Uuid,
        generation: u64,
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
            family_id,
            generation,
            subject_id,
            subject_active: true,
            revoked: false,
            current_refresh_hash,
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

    /// Returns the refresh token family UUID.
    #[must_use]
    pub const fn family_id(&self) -> Uuid {
        self.family_id
    }

    /// Returns the current active generation counter of this family.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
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
            .field("family_id", &self.family_id)
            .field("generation", &self.generation)
            .field("subject_id", &self.subject_id)
            .field("subject_active", &self.subject_active)
            .field("revoked", &self.revoked)
            .field("current_refresh_hash", &"<redacted>")
            .field("issued_at", &self.issued_at)
            .field("min_issued_at", &self.min_issued_at)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .field("absolute_expires_at", &self.absolute_expires_at)
            .finish()
    }
}

/// Pure RFC 9700 refresh rotation decision returned by [`decide_refresh_rotation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshDecision {
    /// Presented refresh credential matches `(family_id, current_generation, current_refresh_hash)`.
    /// Atomically increment `generation` to `next_generation` and persist new hashes & expiries.
    Rotated {
        session_id: String,
        family_id: Uuid,
        subject_id: String,
        next_generation: u64,
        next_access_expires_at: EpochMs,
        next_refresh_expires_at: EpochMs,
    },
    /// Reject the refresh request without mutating persisted session state.
    RejectUnauthorized { reason: SessionRejectReason },
    /// Replay of ANY historical generation (`presented_generation < current_generation`),
    /// tampered generation, or mismatched hash for `family_id` was detected (RFC 9700 §4.14.2).
    ///
    /// Atomically revoke the entire `family_id` session family and commit before returning `401`.
    RevokeFamilyAndReject {
        session_id: String,
        family_id: Uuid,
        subject_id: String,
        revoked_at: EpochMs,
        reason: SessionRejectReason,
    },
}

/// Pure lifecycle evaluation of a persisted opaque access session at explicit `now`.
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

/// Pure RFC 9700 generation-counter refresh token rotation and replay-detection decision at
/// explicit `now`.
///
/// Evaluation order (fail-closed):
/// 1. Missing record or `presented.family_id != record.family_id` -> `RejectUnauthorized(Unrecognized)`.
/// 2. `presented.generation != record.generation` OR `!constant_time_eq(presented.refresh_hash,
///    record.current_refresh_hash)` -> **`RevokeFamilyAndReject(ReplayDetected)`** (detects replay
///    at ANY historical generation `0..current_generation` as well as forged hashes for `family_id`).
/// 3. Explicit revocation flag or `issued_at < min_issued_at` -> `RejectUnauthorized(Revoked)`.
/// 4. Disabled subject -> `RejectUnauthorized(SubjectDisabled)`.
/// 5. Expired (`now >= min(refresh_expires_at, absolute_expires_at)`) -> `RejectUnauthorized(Expired)`.
/// 6. Generation increment (`checked_add(1)`) and TTL calculation capped at `absolute_expires_at`.
#[must_use]
pub fn decide_refresh_rotation(
    record: Option<&RefreshSessionRecord>,
    presented: &PresentedRefreshCredential,
    now: EpochMs,
    policy: &RefreshRotationPolicy,
) -> RefreshDecision {
    let Some(rec) = record else {
        return RefreshDecision::RejectUnauthorized {
            reason: SessionRejectReason::Unrecognized,
        };
    };

    if presented.family_id != rec.family_id {
        return RefreshDecision::RejectUnauthorized {
            reason: SessionRejectReason::Unrecognized,
        };
    }

    // RFC 9700 §4.14.2: Any historical/future generation or hash mismatch for an existing family
    // immediately triggers idempotent family-wide revocation.
    let hash_matches = constant_time_eq(
        rec.current_refresh_hash.as_bytes(),
        presented.refresh_hash.as_bytes(),
    );
    if presented.generation != rec.generation || !hash_matches {
        return RefreshDecision::RevokeFamilyAndReject {
            session_id: rec.session_id.clone(),
            family_id: rec.family_id,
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

    let Some(next_generation) = rec.generation.checked_add(1) else {
        return RefreshDecision::RejectUnauthorized {
            reason: SessionRejectReason::InvalidSessionState,
        };
    };

    let raw_next_access = now.saturating_add(policy.access_ttl_ms());
    let raw_next_refresh = now.saturating_add(policy.refresh_ttl_ms());
    let (next_access_expires_at, next_refresh_expires_at) = match rec.absolute_expires_at {
        Some(abs) => (raw_next_access.min(abs), raw_next_refresh.min(abs)),
        None => (raw_next_access, raw_next_refresh),
    };

    RefreshDecision::Rotated {
        session_id: rec.session_id.clone(),
        family_id: rec.family_id,
        subject_id: rec.subject_id.clone(),
        next_generation,
        next_access_expires_at,
        next_refresh_expires_at,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn ms(v: i64) -> EpochMs {
        EpochMs::from_millis(v)
    }

    #[test]
    fn refresh_token_codec_and_access_session_boundaries() -> Result<(), Box<dyn std::error::Error>>
    {
        let fam = Uuid::from_u128(0x0195_0000_0000_7000_8000_0000_0000_0001);
        let tok = encode_refresh_token(fam, 3, "secret-entropy-token")?;
        let parsed = parse_refresh_token(&tok)?;
        assert_eq!(parsed.family_id(), fam);
        assert_eq!(parsed.generation(), 3);
        assert_eq!(parsed.refresh_hash(), hash_opaque_token(&tok));
        assert!(format!("{parsed:?}").contains("<redacted>"));
        assert!(!format!("{parsed:?}").contains(parsed.refresh_hash()));

        assert_eq!(
            parse_refresh_token("not-a-valid-token"),
            Err(SessionRejectReason::Unrecognized)
        );
        assert_eq!(
            encode_refresh_token(fam, 0, "bad.dot"),
            Err(SessionRejectReason::InvalidSessionState)
        );

        let access = AccessSessionRecord::try_new("sess-1", "u-1", ms(1_000), ms(5_000))?
            .with_absolute_expires_at(Some(ms(4_000)))?;
        assert_eq!(
            evaluate_access_session(Some(&access), ms(3_999))?.effective_expires_at(),
            ms(4_000)
        );
        assert_eq!(
            evaluate_access_session(Some(&access), ms(4_000)),
            Err(SessionRejectReason::Expired)
        );
        Ok(())
    }

    #[test]
    fn generation_counter_detects_replay_after_2_5_and_20_rotations()
    -> Result<(), Box<dyn std::error::Error>> {
        let fam = Uuid::from_u128(0x0195_0000_0000_7000_8000_0000_0000_0002);
        let policy = RefreshRotationPolicy::try_new(5_000, 60_000)?;
        let mut history = Vec::new();

        let tok0 = encode_refresh_token(fam, 0, "secret-0")?;
        let cred0 = parse_refresh_token(&tok0)?;
        history.push(cred0.clone());

        let mut record = RefreshSessionRecord::try_new(
            "sess-fam",
            fam,
            0,
            "user-1",
            cred0.refresh_hash(),
            ms(1_000),
            ms(61_000),
        )?;

        for step in 1_u64..=20 {
            let current_cred = history.last().ok_or("history non-empty")?;
            let now = ms(1_000 + i64::try_from(step)? * 1_000);
            let decision = decide_refresh_rotation(Some(&record), current_cred, now, &policy);
            match decision {
                RefreshDecision::Rotated {
                    next_generation,
                    next_refresh_expires_at,
                    ..
                } => {
                    assert_eq!(next_generation, step);
                    let next_tok =
                        encode_refresh_token(fam, next_generation, &format!("secret-{step}"))?;
                    let next_cred = parse_refresh_token(&next_tok)?;
                    record = RefreshSessionRecord::try_new(
                        "sess-fam",
                        fam,
                        next_generation,
                        "user-1",
                        next_cred.refresh_hash(),
                        ms(1_000),
                        next_refresh_expires_at,
                    )?;
                    history.push(next_cred);
                }
                other => {
                    return Err(format!("expected Rotated at step {step}, got {other:?}").into());
                }
            }

            if matches!(step, 2 | 5 | 20) {
                for old in history.iter().take(usize::try_from(step)?) {
                    let replay = decide_refresh_rotation(Some(&record), old, now, &policy);
                    assert_eq!(
                        replay,
                        RefreshDecision::RevokeFamilyAndReject {
                            session_id: "sess-fam".to_owned(),
                            family_id: fam,
                            subject_id: "user-1".to_owned(),
                            revoked_at: now,
                            reason: SessionRejectReason::ReplayDetected,
                        }
                    );
                }
            }
        }

        // Mismatched hash at current generation also triggers family revocation.
        let forged = PresentedRefreshCredential::try_new(fam, 20, hash_opaque_token("forged"))?;
        assert_eq!(
            decide_refresh_rotation(Some(&record), &forged, ms(25_000), &policy),
            RefreshDecision::RevokeFamilyAndReject {
                session_id: "sess-fam".to_owned(),
                family_id: fam,
                subject_id: "user-1".to_owned(),
                revoked_at: ms(25_000),
                reason: SessionRejectReason::ReplayDetected,
            }
        );
        Ok(())
    }

    proptest! {
        #[test]
        fn proptest_any_historical_generation_replay_revokes_family(
            rotations in 1_u64..=30_u64,
            replay_gen_ratio in 0_u64..1000_u64,
        ) {
            let fam = Uuid::from_u128(0x0195_0000_0000_7000_8000_0000_0000_0099);
            let policy = RefreshRotationPolicy::try_new(10_000, 120_000).map_err(|e| TestCaseError::fail(e.to_string()))?;

            let mut history = Vec::new();
            let t0 = encode_refresh_token(fam, 0, "tok-0").map_err(|e| TestCaseError::fail(e.to_string()))?;
            let c0 = parse_refresh_token(&t0).map_err(|e| TestCaseError::fail(e.to_string()))?;
            history.push(c0.clone());

            let mut record = RefreshSessionRecord::try_new(
                "sess-prop",
                fam,
                0,
                "user-prop",
                c0.refresh_hash(),
                ms(1_000),
                ms(121_000),
            ).map_err(|e| TestCaseError::fail(e.to_string()))?;

            for g in 1..=rotations {
                let Some(curr) = history.last() else {
                    return Err(TestCaseError::fail("empty history"));
                };
                let now = ms(1_000 + i64::try_from(g).unwrap_or(0) * 500);
                match decide_refresh_rotation(Some(&record), curr, now, &policy) {
                    RefreshDecision::Rotated {
                        next_generation,
                        next_refresh_expires_at,
                        ..
                    } => {
                        prop_assert_eq!(next_generation, g);
                        let tn = encode_refresh_token(fam, g, &format!("tok-{g}"))
                            .map_err(|e| TestCaseError::fail(e.to_string()))?;
                        let cn = parse_refresh_token(&tn)
                            .map_err(|e| TestCaseError::fail(e.to_string()))?;
                        record = RefreshSessionRecord::try_new(
                            "sess-prop",
                            fam,
                            g,
                            "user-prop",
                            cn.refresh_hash(),
                            ms(1_000),
                            next_refresh_expires_at,
                        ).map_err(|e| TestCaseError::fail(e.to_string()))?;
                        history.push(cn);
                    }
                    other => return Err(TestCaseError::fail(format!("unexpected {other:?}"))),
                }
            }

            let replay_gen = replay_gen_ratio % rotations;
            let replay_idx = usize::try_from(replay_gen).unwrap_or(0);
            let Some(stale_cred) = history.get(replay_idx) else {
                return Err(TestCaseError::fail("missing historical credential"));
            };
            let decision = decide_refresh_rotation(Some(&record), stale_cred, ms(50_000), &policy);
            prop_assert_eq!(
                decision,
                RefreshDecision::RevokeFamilyAndReject {
                    session_id: "sess-prop".to_owned(),
                    family_id: fam,
                    subject_id: "user-prop".to_owned(),
                    revoked_at: ms(50_000),
                    reason: SessionRejectReason::ReplayDetected,
                }
            );
        }
    }
}
