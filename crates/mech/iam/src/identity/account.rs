//! Pure account lifecycle, optimistic concurrency, and external identity link primitives.
//!
//! # Contract and Trust Boundary
//!
//! - All state transitions on [`AccountRecord`] are pure and require explicit optimistic
//!   concurrency (`expected_version`) plus caller-supplied [`EpochMs`] timestamps.
//! - Disabling/suspending an account or invalidating credentials monotonically advances
//!   `auth_version` and `revocation_watermark` (`max(existing, now)`) and signals
//!   `invalidate_sessions() == true`. Re-enabling an account preserves both monotonically so older
//!   sessions remain revoked.
//! - Callers own atomic persistence (updating [`AccountRecord`] with `WHERE version = expected_version`,
//!   revoking sessions, syncing grant snapshots, and emitting [`AccountAuditEvent`] in the same
//!   transaction).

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

    /// Returns the external identity provider identifier.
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
    principal_id: PrincipalId,
    kind: PrincipalKind,
    status: AccountStatus,
    version: u64,
    auth_version: u64,
    revocation_watermark: Option<EpochMs>,
    created_at: EpochMs,
    updated_at: EpochMs,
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

    /// Parses a canonical `snake_case` account audit kind.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "created" => Some(Self::Created),
            "status_changed" => Some(Self::StatusChanged),
            "credentials_invalidated" => Some(Self::CredentialsInvalidated),
            "watermark_advanced" => Some(Self::WatermarkAdvanced),
            _ => None,
        }
    }
}

/// Secret-free audit event produced by every pure [`AccountRecord`] transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountAuditEvent {
    kind: AccountAuditKind,
    principal_id: PrincipalId,
    previous_version: u64,
    new_version: u64,
    auth_version: u64,
    status: AccountStatus,
    revocation_watermark: Option<EpochMs>,
    invalidate_sessions: bool,
    occurred_at: EpochMs,
}

impl AccountAuditEvent {
    /// Reconstructs an [`AccountAuditEvent`] from authoritative persisted columns.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "authoritative audit event reconstruction from persisted columns"
    )]
    pub const fn from_persisted(
        kind: AccountAuditKind,
        principal_id: PrincipalId,
        previous_version: u64,
        new_version: u64,
        auth_version: u64,
        status: AccountStatus,
        revocation_watermark: Option<EpochMs>,
        invalidate_sessions: bool,
        occurred_at: EpochMs,
    ) -> Self {
        Self {
            kind,
            principal_id,
            previous_version,
            new_version,
            auth_version,
            status,
            revocation_watermark,
            invalidate_sessions,
            occurred_at,
        }
    }

    /// Returns the audit event kind.
    #[must_use]
    pub const fn kind(&self) -> AccountAuditKind {
        self.kind
    }

    /// Returns the subject principal identifier.
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }

    /// Returns the version prior to the transition.
    #[must_use]
    pub const fn previous_version(&self) -> u64 {
        self.previous_version
    }

    /// Returns the version after the transition.
    #[must_use]
    pub const fn new_version(&self) -> u64 {
        self.new_version
    }

    /// Returns the resulting `auth_version`.
    #[must_use]
    pub const fn auth_version(&self) -> u64 {
        self.auth_version
    }

    /// Returns the resulting [`AccountStatus`].
    #[must_use]
    pub const fn status(&self) -> AccountStatus {
        self.status
    }

    /// Returns the resulting optional revocation watermark.
    #[must_use]
    pub const fn revocation_watermark(&self) -> Option<EpochMs> {
        self.revocation_watermark
    }

    /// Returns whether existing sessions must be invalidated as part of this transition.
    #[must_use]
    pub const fn invalidate_sessions(&self) -> bool {
        self.invalidate_sessions
    }

    /// Returns when this transition occurred.
    #[must_use]
    pub const fn occurred_at(&self) -> EpochMs {
        self.occurred_at
    }
}

/// Pure outcome of an [`AccountRecord`] lifecycle mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountTransition {
    account: AccountRecord,
    invalidate_sessions: bool,
    audit_event: AccountAuditEvent,
}

impl AccountTransition {
    /// Borrows the updated [`AccountRecord`].
    #[must_use]
    pub const fn account(&self) -> &AccountRecord {
        &self.account
    }

    /// Returns whether existing sessions must be revoked atomically with this transition.
    #[must_use]
    pub const fn invalidate_sessions(&self) -> bool {
        self.invalidate_sessions
    }

    /// Borrows the corresponding [`AccountAuditEvent`].
    #[must_use]
    pub const fn audit_event(&self) -> &AccountAuditEvent {
        &self.audit_event
    }

    /// Consumes this transition into `(account, invalidate_sessions, audit_event)`.
    #[must_use]
    pub fn into_parts(self) -> (AccountRecord, bool, AccountAuditEvent) {
        (self.account, self.invalidate_sessions, self.audit_event)
    }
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

    /// Reconstructs an [`AccountRecord`] from validated persisted storage fields (`version >= 1`,
    /// `auth_version >= 1`).
    #[expect(
        clippy::too_many_arguments,
        reason = "authoritative account snapshot reconstruction from persisted columns"
    )]
    pub fn try_from_persisted(
        principal_id: PrincipalId,
        kind: PrincipalKind,
        status: AccountStatus,
        version: u64,
        auth_version: u64,
        revocation_watermark: Option<EpochMs>,
        created_at: EpochMs,
        updated_at: EpochMs,
    ) -> Result<Self, AccountError> {
        if version == 0 {
            return Err(AccountError::InvalidField { field: "version" });
        }
        if auth_version == 0 {
            return Err(AccountError::InvalidField {
                field: "auth_version",
            });
        }
        Ok(Self {
            principal_id,
            kind,
            status,
            version,
            auth_version,
            revocation_watermark,
            created_at,
            updated_at,
        })
    }

    /// Returns the owning [`PrincipalId`].
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }

    /// Returns the account's [`PrincipalKind`].
    #[must_use]
    pub const fn kind(&self) -> PrincipalKind {
        self.kind
    }

    /// Returns the account's [`AccountStatus`].
    #[must_use]
    pub const fn status(&self) -> AccountStatus {
        self.status
    }

    /// Returns the optimistic concurrency CAS version (`>= 1`).
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// Returns the monotonically increasing `auth_version` (`>= 1`).
    #[must_use]
    pub const fn auth_version(&self) -> u64 {
        self.auth_version
    }

    /// Returns the optional monotonic revocation watermark.
    #[must_use]
    pub const fn revocation_watermark(&self) -> Option<EpochMs> {
        self.revocation_watermark
    }

    /// Returns the account creation timestamp.
    #[must_use]
    pub const fn created_at(&self) -> EpochMs {
        self.created_at
    }

    /// Returns the account last-updated timestamp.
    #[must_use]
    pub const fn updated_at(&self) -> EpochMs {
        self.updated_at
    }

    /// Transitions account status with optimistic concurrency (`expected_version`).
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

    /// Invalidates all existing credentials and sessions for this account with CAS versioning.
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

    #[test]
    fn account_lifecycle_cas_monotonicity_and_standing() -> Result<(), Box<dyn std::error::Error>> {
        let pid = PrincipalId::parse("acct-1")?;
        let created = AccountRecord::create(pid, PrincipalKind::User, EpochMs::from_millis(1_000));
        assert!(!created.invalidate_sessions());
        assert_eq!(created.account().status(), AccountStatus::Active);
        assert_eq!(created.account().version(), 1);
        assert_eq!(created.account().auth_version(), 1);
        assert_eq!(created.audit_event().kind(), AccountAuditKind::Created);

        let suspended = created.account().set_status(
            1,
            AccountStatus::Suspended,
            EpochMs::from_millis(2_000),
        )?;
        assert!(suspended.invalidate_sessions());
        assert_eq!(suspended.account().version(), 2);
        assert_eq!(suspended.account().auth_version(), 2);
        assert_eq!(
            suspended.account().revocation_watermark(),
            Some(EpochMs::from_millis(2_000))
        );

        let reactivated = suspended.account().set_status(
            2,
            AccountStatus::Active,
            EpochMs::from_millis(3_000),
        )?;
        assert!(!reactivated.invalidate_sessions());
        assert_eq!(reactivated.account().auth_version(), 2);
        assert_eq!(
            reactivated.account().revocation_watermark(),
            Some(EpochMs::from_millis(2_000))
        );
        assert_eq!(
            reactivated
                .account()
                .check_session_standing(Some(2), EpochMs::from_millis(1_999)),
            Err(AccountError::RevokedByWatermark {
                watermark: EpochMs::from_millis(2_000),
                issued_at: EpochMs::from_millis(1_999),
            })
        );
        assert!(
            reactivated
                .account()
                .check_session_standing(Some(2), EpochMs::from_millis(2_000))
                .is_ok()
        );

        assert_eq!(
            AccountAuditKind::parse("status_changed"),
            Some(AccountAuditKind::StatusChanged)
        );
        assert_eq!(
            ExternalIdentityLink::new("https://idp.example", "tenant-1", "sub-9")?.provider(),
            "https://idp.example"
        );
        Ok(())
    }
}
