//! Pure account lifecycle, optimistic concurrency, and external identity link primitives.
//!
//! # Contract and Trust Boundary
//!
//! - All state transitions on [`AccountRecord`] are pure and require explicit optimistic
//!   concurrency (`expected_version`) plus caller-supplied [`EpochMs`] timestamps.
//! - Disabling/suspending an account or invalidating credentials monotonically advances
//!   `auth_version` and `revocation_watermark` (`max(existing, now)`) and signals
//!   `invalidate_sessions = true`. Re-enabling an account preserves both monotonically so older
//!   sessions remain revoked.
//! - Callers own atomic persistence (persisting the updated [`AccountRecord`] with a
//!   `WHERE version = expected_version` guard and emitting [`AccountAuditEvent`] / invalidating
//!   persisted sessions in the same transaction).

use svrkit_core::EpochMs;
use thiserror::Error;

use crate::is_valid_token;
use crate::principal::{PrincipalId, PrincipalKind};

/// Maximum UTF-8 byte length permitted for each [`ExternalIdentityLink`] component.
pub const MAX_EXTERNAL_IDENTITY_FIELD_LEN: usize = 256;

/// Lifecycle standing of an account in the identity store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountStatus {
    /// Account is enabled and permitted to authenticate.
    Active,
    /// Account is administratively disabled.
    Disabled,
    /// Account is temporarily or policy-suspended.
    Suspended,
}

impl AccountStatus {
    /// Returns `true` only when the account is [`AccountStatus::Active`].
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Returns the stable canonical lowercase string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::Suspended => "suspended",
        }
    }

    /// Parses a canonical lowercase account status string.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "disabled" => Some(Self::Disabled),
            "suspended" => Some(Self::Suspended),
            _ => None,
        }
    }
}

/// Validated binding between a local account and an upstream external identity provider subject.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExternalIdentityLink {
    provider: String,
    tenant_or_app: String,
    external_subject: String,
}

impl ExternalIdentityLink {
    /// Validates and constructs an [`ExternalIdentityLink`].
    ///
    /// Every field must be a valid non-blank token (no surrounding whitespace or control
    /// characters) of at most [`MAX_EXTERNAL_IDENTITY_FIELD_LEN`] UTF-8 bytes.
    pub fn new(
        provider: impl Into<String>,
        tenant_or_app: impl Into<String>,
        external_subject: impl Into<String>,
    ) -> Result<Self, AccountError> {
        let provider = validate_link_field("provider", provider.into())?;
        let tenant_or_app = validate_link_field("tenant_or_app", tenant_or_app.into())?;
        let external_subject = validate_link_field("external_subject", external_subject.into())?;
        Ok(Self {
            provider,
            tenant_or_app,
            external_subject,
        })
    }

    /// Returns the external identity provider identifier (for example, OIDC issuer or provider key).
    #[must_use]
    pub fn provider(&self) -> &str {
        &self.provider
    }

    /// Returns the upstream tenant, realm, or application scope.
    #[must_use]
    pub fn tenant_or_app(&self) -> &str {
        &self.tenant_or_app
    }

    /// Returns the upstream provider subject identifier (`sub`).
    #[must_use]
    pub fn external_subject(&self) -> &str {
        &self.external_subject
    }
}

fn validate_link_field(field: &'static str, value: String) -> Result<String, AccountError> {
    if !is_valid_token(&value) || value.len() > MAX_EXTERNAL_IDENTITY_FIELD_LEN {
        return Err(AccountError::InvalidField { field });
    }
    Ok(value)
}

/// Authoritative account state snapshot supporting CAS versioning, `auth_version` rotation, and
/// monotonic revocation watermarks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRecord {
    pub principal_id: PrincipalId,
    pub kind: PrincipalKind,
    pub status: AccountStatus,
    pub version: u64,
    pub auth_version: u64,
    pub revocation_watermark: Option<EpochMs>,
    pub created_at: EpochMs,
    pub updated_at: EpochMs,
}

/// Kind of lifecycle transition recorded in an [`AccountAuditEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountAuditKind {
    Created,
    StatusChanged,
    CredentialsInvalidated,
    WatermarkAdvanced,
}

impl AccountAuditKind {
    /// Returns the stable canonical `snake_case` identifier for this audit kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::StatusChanged => "status_changed",
            Self::CredentialsInvalidated => "credentials_invalidated",
            Self::WatermarkAdvanced => "watermark_advanced",
        }
    }
}

/// Secret-free audit event produced by every pure [`AccountRecord`] transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountAuditEvent {
    pub kind: AccountAuditKind,
    pub principal_id: PrincipalId,
    pub previous_version: u64,
    pub new_version: u64,
    pub auth_version: u64,
    pub status: AccountStatus,
    pub revocation_watermark: Option<EpochMs>,
    pub invalidate_sessions: bool,
    pub occurred_at: EpochMs,
}

/// Pure outcome of an [`AccountRecord`] lifecycle mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountTransition {
    pub account: AccountRecord,
    pub invalidate_sessions: bool,
    pub audit_event: AccountAuditEvent,
}

/// Fail-closed error returned by account lifecycle, link validation, and session-standing checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum AccountError {
    #[error("account field `{field}` is empty, overlong, or contains disallowed characters")]
    InvalidField { field: &'static str },
    #[error("optimistic concurrency conflict: expected version {expected}, found {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("account version or auth_version counter overflowed")]
    VersionOverflow,
    #[error("revocation watermark {requested} must not move backward below {current}")]
    NonMonotonicWatermark {
        current: EpochMs,
        requested: EpochMs,
    },
    #[error("account is not active (status: {})", status.as_str())]
    AccountInactive { status: AccountStatus },
    #[error("presented auth_version {presented} does not match current {expected}")]
    AuthVersionMismatch { expected: u64, presented: u64 },
    #[error("session issued at {issued_at} precedes revocation watermark {watermark}")]
    RevokedByWatermark {
        watermark: EpochMs,
        issued_at: EpochMs,
    },
}

impl From<AccountError> for svrkit_core::ApplicationError {
    fn from(err: AccountError) -> Self {
        match err {
            AccountError::InvalidField { field } => {
                Self::bad_request(err.reason_code(), "Invalid account field")
                    .with_detail(format!("field `{field}` is invalid"))
            }
            AccountError::NonMonotonicWatermark { .. } => Self::bad_request(
                err.reason_code(),
                "Revocation watermark must not move backward",
            ),
            AccountError::VersionConflict { .. } => {
                Self::conflict(err.reason_code(), "Account version conflict")
            }
            AccountError::VersionOverflow => Self::internal_with_source(err),
            AccountError::AccountInactive { .. }
            | AccountError::AuthVersionMismatch { .. }
            | AccountError::RevokedByWatermark { .. } => {
                Self::unauthenticated("UNAUTHENTICATED", "Authentication required").with_source(err)
            }
        }
    }
}

impl AccountError {
    /// Returns a stable, machine-readable `UPPER_SNAKE_CASE` code for this account error.
    #[must_use]
    pub const fn reason_code(self) -> &'static str {
        match self {
            Self::InvalidField { .. } => "ACCOUNT_INVALID_FIELD",
            Self::VersionConflict { .. } => "ACCOUNT_VERSION_CONFLICT",
            Self::VersionOverflow => "ACCOUNT_VERSION_OVERFLOW",
            Self::NonMonotonicWatermark { .. } => "ACCOUNT_NON_MONOTONIC_WATERMARK",
            Self::AccountInactive { .. } => "ACCOUNT_INACTIVE",
            Self::AuthVersionMismatch { .. } => "ACCOUNT_AUTH_VERSION_MISMATCH",
            Self::RevokedByWatermark { .. } => "ACCOUNT_REVOKED_BY_WATERMARK",
        }
    }
}

impl AccountRecord {
    /// Creates a new active [`AccountRecord`] at `version = 1`, `auth_version = 1`, and
    /// `revocation_watermark = None`.
    #[must_use]
    pub fn create(
        principal_id: PrincipalId,
        kind: PrincipalKind,
        now: EpochMs,
    ) -> AccountTransition {
        let account = Self {
            principal_id: principal_id.clone(),
            kind,
            status: AccountStatus::Active,
            version: 1,
            auth_version: 1,
            revocation_watermark: None,
            created_at: now,
            updated_at: now,
        };
        let audit_event = AccountAuditEvent {
            kind: AccountAuditKind::Created,
            principal_id,
            previous_version: 0,
            new_version: 1,
            auth_version: 1,
            status: AccountStatus::Active,
            revocation_watermark: None,
            invalidate_sessions: false,
            occurred_at: now,
        };
        AccountTransition {
            account,
            invalidate_sessions: false,
            audit_event,
        }
    }

    /// Transitions account status with optimistic concurrency (`expected_version`).
    ///
    /// - Moving to a non-active status (`Disabled` or `Suspended`) increments `auth_version`,
    ///   monotonically advances `revocation_watermark = Some(max(existing, now))`, and sets
    ///   `invalidate_sessions = true`.
    /// - Moving to `Active` preserves `auth_version` and `revocation_watermark` monotonically and
    ///   sets `invalidate_sessions = false`.
    pub fn set_status(
        &self,
        expected_version: u64,
        next: AccountStatus,
        now: EpochMs,
    ) -> Result<AccountTransition, AccountError> {
        self.check_expected_version(expected_version)?;
        let new_version = self
            .version
            .checked_add(1)
            .ok_or(AccountError::VersionOverflow)?;

        let (auth_version, revocation_watermark, invalidate_sessions) = if next.is_active() {
            (self.auth_version, self.revocation_watermark, false)
        } else {
            let next_auth_version = self
                .auth_version
                .checked_add(1)
                .ok_or(AccountError::VersionOverflow)?;
            let next_watermark = Some(
                self.revocation_watermark
                    .map_or(now, |existing| existing.max(now)),
            );
            (next_auth_version, next_watermark, true)
        };

        let account = Self {
            principal_id: self.principal_id.clone(),
            kind: self.kind,
            status: next,
            version: new_version,
            auth_version,
            revocation_watermark,
            created_at: self.created_at,
            updated_at: now,
        };
        let audit_event = AccountAuditEvent {
            kind: AccountAuditKind::StatusChanged,
            principal_id: self.principal_id.clone(),
            previous_version: self.version,
            new_version,
            auth_version,
            status: next,
            revocation_watermark,
            invalidate_sessions,
            occurred_at: now,
        };
        Ok(AccountTransition {
            account,
            invalidate_sessions,
            audit_event,
        })
    }

    /// Invalidates all existing credentials and sessions for this account (for example after
    /// password change/reset or forced sign-out everywhere).
    ///
    /// Enforces `expected_version`, increments `version` and `auth_version`, monotonically sets
    /// `revocation_watermark = Some(max(existing, now))`, and sets `invalidate_sessions = true`.
    pub fn invalidate_credentials(
        &self,
        expected_version: u64,
        now: EpochMs,
    ) -> Result<AccountTransition, AccountError> {
        self.check_expected_version(expected_version)?;
        let new_version = self
            .version
            .checked_add(1)
            .ok_or(AccountError::VersionOverflow)?;
        let auth_version = self
            .auth_version
            .checked_add(1)
            .ok_or(AccountError::VersionOverflow)?;
        let revocation_watermark = Some(
            self.revocation_watermark
                .map_or(now, |existing| existing.max(now)),
        );

        let account = Self {
            principal_id: self.principal_id.clone(),
            kind: self.kind,
            status: self.status,
            version: new_version,
            auth_version,
            revocation_watermark,
            created_at: self.created_at,
            updated_at: now,
        };
        let audit_event = AccountAuditEvent {
            kind: AccountAuditKind::CredentialsInvalidated,
            principal_id: self.principal_id.clone(),
            previous_version: self.version,
            new_version,
            auth_version,
            status: self.status,
            revocation_watermark,
            invalidate_sessions: true,
            occurred_at: now,
        };
        Ok(AccountTransition {
            account,
            invalidate_sessions: true,
            audit_event,
        })
    }

    /// Advances the account-wide revocation watermark monotonically without altering status or
    /// `auth_version`.
    ///
    /// Rejects any `watermark` strictly earlier than the existing watermark with
    /// [`AccountError::NonMonotonicWatermark`].
    pub fn advance_revocation_watermark(
        &self,
        expected_version: u64,
        watermark: EpochMs,
        now: EpochMs,
    ) -> Result<AccountTransition, AccountError> {
        self.check_expected_version(expected_version)?;
        if let Some(current) = self.revocation_watermark
            && watermark < current
        {
            return Err(AccountError::NonMonotonicWatermark {
                current,
                requested: watermark,
            });
        }
        let new_version = self
            .version
            .checked_add(1)
            .ok_or(AccountError::VersionOverflow)?;
        let revocation_watermark = Some(watermark);

        let account = Self {
            principal_id: self.principal_id.clone(),
            kind: self.kind,
            status: self.status,
            version: new_version,
            auth_version: self.auth_version,
            revocation_watermark,
            created_at: self.created_at,
            updated_at: now,
        };
        let audit_event = AccountAuditEvent {
            kind: AccountAuditKind::WatermarkAdvanced,
            principal_id: self.principal_id.clone(),
            previous_version: self.version,
            new_version,
            auth_version: self.auth_version,
            status: self.status,
            revocation_watermark,
            invalidate_sessions: true,
            occurred_at: now,
        };
        Ok(AccountTransition {
            account,
            invalidate_sessions: true,
            audit_event,
        })
    }

    /// Verifies fail-closed that an existing session remains in good standing against this account.
    ///
    /// Evaluation order:
    /// 1. Account must be [`AccountStatus::Active`] (`AccountInactive`).
    /// 2. When `presented_auth_version` is `Some(v)`, `v` must equal `self.auth_version`
    ///    (`AuthVersionMismatch`).
    /// 3. When `self.revocation_watermark` is `Some(wm)`, `session_issued_at` must be `>= wm`
    ///    (`RevokedByWatermark`, matching `evaluate_access_session`).
    pub fn check_session_standing(
        &self,
        presented_auth_version: Option<u64>,
        session_issued_at: EpochMs,
    ) -> Result<(), AccountError> {
        if !self.status.is_active() {
            return Err(AccountError::AccountInactive {
                status: self.status,
            });
        }
        if let Some(presented) = presented_auth_version
            && presented != self.auth_version
        {
            return Err(AccountError::AuthVersionMismatch {
                expected: self.auth_version,
                presented,
            });
        }
        if let Some(watermark) = self.revocation_watermark
            && session_issued_at < watermark
        {
            return Err(AccountError::RevokedByWatermark {
                watermark,
                issued_at: session_issued_at,
            });
        }
        Ok(())
    }

    const fn check_expected_version(&self, expected_version: u64) -> Result<(), AccountError> {
        if self.version != expected_version {
            return Err(AccountError::VersionConflict {
                expected: expected_version,
                actual: self.version,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pid(raw: &str) -> PrincipalId {
        PrincipalId::parse(raw).expect("valid principal id")
    }

    #[test]
    fn account_status_and_audit_kind_roundtrip() {
        for status in [
            AccountStatus::Active,
            AccountStatus::Disabled,
            AccountStatus::Suspended,
        ] {
            assert_eq!(AccountStatus::parse(status.as_str()), Some(status));
        }
        assert!(AccountStatus::Active.is_active());
        assert!(!AccountStatus::Disabled.is_active());
        assert!(!AccountStatus::Suspended.is_active());
        assert_eq!(AccountStatus::parse("ACTIVE"), None);
        assert_eq!(AccountStatus::parse(" active "), None);
        assert_eq!(AccountStatus::parse(""), None);

        assert_eq!(AccountAuditKind::Created.as_str(), "created");
        assert_eq!(AccountAuditKind::StatusChanged.as_str(), "status_changed");
        assert_eq!(
            AccountAuditKind::CredentialsInvalidated.as_str(),
            "credentials_invalidated"
        );
        assert_eq!(
            AccountAuditKind::WatermarkAdvanced.as_str(),
            "watermark_advanced"
        );
    }

    #[test]
    fn external_identity_link_validates_all_fields() {
        let link = ExternalIdentityLink::new("https://idp.example", "app-prod", "sub-99")
            .expect("valid link");
        assert_eq!(link.provider(), "https://idp.example");
        assert_eq!(link.tenant_or_app(), "app-prod");
        assert_eq!(link.external_subject(), "sub-99");

        let exact_max = "a".repeat(MAX_EXTERNAL_IDENTITY_FIELD_LEN);
        assert!(ExternalIdentityLink::new(&exact_max, &exact_max, &exact_max).is_ok());

        let overlong = "a".repeat(MAX_EXTERNAL_IDENTITY_FIELD_LEN + 1);
        for (p, t, s, bad_field) in [
            ("", "app", "sub", "provider"),
            (" idp", "app", "sub", "provider"),
            ("idp\n", "app", "sub", "provider"),
            (overlong.as_str(), "app", "sub", "provider"),
            ("idp", "", "sub", "tenant_or_app"),
            ("idp", "app ", "sub", "tenant_or_app"),
            ("idp", "a\tb", "sub", "tenant_or_app"),
            ("idp", overlong.as_str(), "sub", "tenant_or_app"),
            ("idp", "app", "", "external_subject"),
            ("idp", "app", " sub ", "external_subject"),
            ("idp", "app", "sub\0x", "external_subject"),
            ("idp", "app", overlong.as_str(), "external_subject"),
        ] {
            assert_eq!(
                ExternalIdentityLink::new(p, t, s),
                Err(AccountError::InvalidField { field: bad_field })
            );
        }
    }

    #[test]
    fn lifecycle_transitions_cas_monotonicity_and_session_standing() {
        let created = AccountRecord::create(
            pid("acct-1"),
            PrincipalKind::User,
            EpochMs::from_millis(1_000),
        );
        assert!(!created.invalidate_sessions);
        assert_eq!(created.account.status, AccountStatus::Active);
        assert_eq!(created.account.version, 1);
        assert_eq!(created.account.auth_version, 1);
        assert_eq!(created.account.revocation_watermark, None);
        assert_eq!(created.account.created_at, EpochMs::from_millis(1_000));
        assert_eq!(created.account.updated_at, EpochMs::from_millis(1_000));
        assert_eq!(created.audit_event.kind, AccountAuditKind::Created);
        assert_eq!(created.audit_event.previous_version, 0);
        assert_eq!(created.audit_event.new_version, 1);
        assert!(!created.audit_event.invalidate_sessions);

        // Fresh session is in good standing.
        assert!(
            created
                .account
                .check_session_standing(Some(1), EpochMs::from_millis(1_000))
                .is_ok()
        );
        assert!(
            created
                .account
                .check_session_standing(None, EpochMs::from_millis(500))
                .is_ok()
        );

        // CAS mismatch rejected across all mutating transitions.
        assert_eq!(
            created
                .account
                .set_status(99, AccountStatus::Disabled, EpochMs::from_millis(2_000)),
            Err(AccountError::VersionConflict {
                expected: 99,
                actual: 1
            })
        );
        assert_eq!(
            created
                .account
                .invalidate_credentials(0, EpochMs::from_millis(2_000)),
            Err(AccountError::VersionConflict {
                expected: 0,
                actual: 1
            })
        );
        assert_eq!(
            created.account.advance_revocation_watermark(
                2,
                EpochMs::from_millis(2_000),
                EpochMs::from_millis(2_000)
            ),
            Err(AccountError::VersionConflict {
                expected: 2,
                actual: 1
            })
        );

        // Suspending invalidates sessions, advances auth_version and watermark.
        let suspended = created
            .account
            .set_status(1, AccountStatus::Suspended, EpochMs::from_millis(2_000))
            .expect("suspend");
        assert!(suspended.invalidate_sessions);
        assert_eq!(suspended.account.status, AccountStatus::Suspended);
        assert_eq!(suspended.account.version, 2);
        assert_eq!(suspended.account.auth_version, 2);
        assert_eq!(
            suspended.account.revocation_watermark,
            Some(EpochMs::from_millis(2_000))
        );
        assert_eq!(suspended.account.updated_at, EpochMs::from_millis(2_000));
        assert_eq!(suspended.audit_event.kind, AccountAuditKind::StatusChanged);
        assert_eq!(suspended.audit_event.previous_version, 1);
        assert_eq!(suspended.audit_event.new_version, 2);
        assert!(suspended.audit_event.invalidate_sessions);

        // Inactive status takes precedence over auth_version and watermark checks.
        assert_eq!(
            suspended
                .account
                .check_session_standing(Some(1), EpochMs::from_millis(1_000)),
            Err(AccountError::AccountInactive {
                status: AccountStatus::Suspended
            })
        );

        // Disabling with an earlier timestamp keeps the existing higher watermark monotonically.
        let disabled = suspended
            .account
            .set_status(2, AccountStatus::Disabled, EpochMs::from_millis(1_500))
            .expect("disable");
        assert!(disabled.invalidate_sessions);
        assert_eq!(disabled.account.version, 3);
        assert_eq!(disabled.account.auth_version, 3);
        assert_eq!(
            disabled.account.revocation_watermark,
            Some(EpochMs::from_millis(2_000))
        );
        assert_eq!(disabled.account.updated_at, EpochMs::from_millis(1_500));

        // Re-enabling preserves auth_version & revocation_watermark monotonically, no session invalidation.
        let reactivated = disabled
            .account
            .set_status(3, AccountStatus::Active, EpochMs::from_millis(3_000))
            .expect("reactivate");
        assert!(!reactivated.invalidate_sessions);
        assert_eq!(reactivated.account.status, AccountStatus::Active);
        assert_eq!(reactivated.account.version, 4);
        assert_eq!(reactivated.account.auth_version, 3);
        assert_eq!(
            reactivated.account.revocation_watermark,
            Some(EpochMs::from_millis(2_000))
        );
        assert!(!reactivated.audit_event.invalidate_sessions);

        // Standing checks after reactivation:
        // 1. Old auth_version rejected before watermark check.
        assert_eq!(
            reactivated
                .account
                .check_session_standing(Some(1), EpochMs::from_millis(1_000)),
            Err(AccountError::AuthVersionMismatch {
                expected: 3,
                presented: 1
            })
        );
        // 2. Matching auth_version (or None) but issued before watermark is revoked.
        assert_eq!(
            reactivated
                .account
                .check_session_standing(Some(3), EpochMs::from_millis(1_999)),
            Err(AccountError::RevokedByWatermark {
                watermark: EpochMs::from_millis(2_000),
                issued_at: EpochMs::from_millis(1_999)
            })
        );
        assert_eq!(
            reactivated
                .account
                .check_session_standing(None, EpochMs::from_millis(1_999)),
            Err(AccountError::RevokedByWatermark {
                watermark: EpochMs::from_millis(2_000),
                issued_at: EpochMs::from_millis(1_999)
            })
        );
        // 3. Exact boundary `issued_at == watermark` is permitted.
        assert!(
            reactivated
                .account
                .check_session_standing(Some(3), EpochMs::from_millis(2_000))
                .is_ok()
        );

        // Explicit credential invalidation bumps auth_version and watermark monotonically.
        let invalidated = reactivated
            .account
            .invalidate_credentials(4, EpochMs::from_millis(4_000))
            .expect("invalidate");
        assert!(invalidated.invalidate_sessions);
        assert_eq!(invalidated.account.version, 5);
        assert_eq!(invalidated.account.auth_version, 4);
        assert_eq!(
            invalidated.account.revocation_watermark,
            Some(EpochMs::from_millis(4_000))
        );
        assert_eq!(
            invalidated.audit_event.kind,
            AccountAuditKind::CredentialsInvalidated
        );

        // Watermark advancement rejects backward movement, allows equal and forward movement.
        assert_eq!(
            invalidated.account.advance_revocation_watermark(
                5,
                EpochMs::from_millis(3_999),
                EpochMs::from_millis(5_000)
            ),
            Err(AccountError::NonMonotonicWatermark {
                current: EpochMs::from_millis(4_000),
                requested: EpochMs::from_millis(3_999),
            })
        );
        let same_wm = invalidated
            .account
            .advance_revocation_watermark(
                5,
                EpochMs::from_millis(4_000),
                EpochMs::from_millis(5_000),
            )
            .expect("equal watermark");
        assert_eq!(same_wm.account.version, 6);
        assert_eq!(same_wm.account.auth_version, 4);
        assert_eq!(
            same_wm.account.revocation_watermark,
            Some(EpochMs::from_millis(4_000))
        );
        assert!(same_wm.invalidate_sessions);
        assert_eq!(
            same_wm.audit_event.kind,
            AccountAuditKind::WatermarkAdvanced
        );

        let advanced = same_wm
            .account
            .advance_revocation_watermark(
                6,
                EpochMs::from_millis(6_000),
                EpochMs::from_millis(6_000),
            )
            .expect("forward watermark");
        assert_eq!(advanced.account.version, 7);
        assert_eq!(
            advanced.account.revocation_watermark,
            Some(EpochMs::from_millis(6_000))
        );
    }

    #[test]
    fn version_and_auth_version_overflow_are_rejected_and_reason_codes_are_stable() {
        let mut acct = AccountRecord::create(
            pid("acct-max"),
            PrincipalKind::Service,
            EpochMs::from_millis(1),
        )
        .account;
        acct.version = u64::MAX;
        assert_eq!(
            acct.set_status(u64::MAX, AccountStatus::Active, EpochMs::from_millis(2)),
            Err(AccountError::VersionOverflow)
        );
        assert_eq!(
            acct.invalidate_credentials(u64::MAX, EpochMs::from_millis(2)),
            Err(AccountError::VersionOverflow)
        );
        assert_eq!(
            acct.advance_revocation_watermark(
                u64::MAX,
                EpochMs::from_millis(2),
                EpochMs::from_millis(2)
            ),
            Err(AccountError::VersionOverflow)
        );

        acct.version = 1;
        acct.auth_version = u64::MAX;
        assert_eq!(
            acct.set_status(1, AccountStatus::Disabled, EpochMs::from_millis(2)),
            Err(AccountError::VersionOverflow)
        );
        assert_eq!(
            acct.invalidate_credentials(1, EpochMs::from_millis(2)),
            Err(AccountError::VersionOverflow)
        );
        // Re-enabling / staying active does not touch auth_version so version 1 -> 2 succeeds.
        assert!(
            acct.set_status(1, AccountStatus::Active, EpochMs::from_millis(2))
                .is_ok()
        );

        let codes = [
            (
                AccountError::InvalidField { field: "provider" },
                "ACCOUNT_INVALID_FIELD",
            ),
            (
                AccountError::VersionConflict {
                    expected: 1,
                    actual: 2,
                },
                "ACCOUNT_VERSION_CONFLICT",
            ),
            (AccountError::VersionOverflow, "ACCOUNT_VERSION_OVERFLOW"),
            (
                AccountError::NonMonotonicWatermark {
                    current: EpochMs::from_millis(2),
                    requested: EpochMs::from_millis(1),
                },
                "ACCOUNT_NON_MONOTONIC_WATERMARK",
            ),
            (
                AccountError::AccountInactive {
                    status: AccountStatus::Disabled,
                },
                "ACCOUNT_INACTIVE",
            ),
            (
                AccountError::AuthVersionMismatch {
                    expected: 2,
                    presented: 1,
                },
                "ACCOUNT_AUTH_VERSION_MISMATCH",
            ),
            (
                AccountError::RevokedByWatermark {
                    watermark: EpochMs::from_millis(2),
                    issued_at: EpochMs::from_millis(1),
                },
                "ACCOUNT_REVOKED_BY_WATERMARK",
            ),
        ];
        for (err, expected) in codes {
            assert_eq!(err.reason_code(), expected);
        }
    }
}
