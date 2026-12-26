//! Fail-closed `FromRow` projections and `CorruptFact` row decoders for PostgreSQL IAM tables.

use sqlx::postgres::PgRow;
use sqlx::{FromRow, Row};
use svrkit_core::{DataIntegrityError, EpochMs};
use svrkit_iam::PrincipalSource;

#[cfg(feature = "iam-identity")]
use svrkit_core::crypto::constant_time_eq;
#[cfg(feature = "iam-identity")]
use svrkit_iam::account::{AccountError, AccountRecord, AccountStatus};
#[cfg(feature = "iam-access")]
use svrkit_iam::audit::{AuthzAuditRecord, AuthzOutcome};
#[cfg(feature = "iam-identity")]
use svrkit_iam::identity::{
    AccessSessionRecord, IdentityBinding, IdentityFact, IdentityRejectReason, RefreshSessionRecord,
    VerifiedIdentity, evaluate_identity,
};
#[cfg(feature = "iam-identity")]
use svrkit_iam::{PrincipalId, PrincipalKind};
#[cfg(feature = "iam-access")]
use uuid::Uuid;

#[cfg(feature = "iam-access")]
use super::AUTHZ_AUDIT_TABLE_NAME;
#[cfg(feature = "iam-identity")]
use super::{ACCOUNTS_TABLE_NAME, SESSIONS_TABLE_NAME};
use super::{PgIamError, is_valid_token};

#[cfg(feature = "iam-identity")]
pub(super) fn u64_to_pg_bigint(value: u64) -> Result<i64, PgIamError> {
    if value == 0 {
        return Err(PgIamError::Account(AccountError::VersionOverflow));
    }
    i64::try_from(value).map_err(|_| PgIamError::Account(AccountError::VersionOverflow))
}

#[cfg(feature = "iam-identity")]
pub(super) fn decode_positive_u64(
    entity: &'static str,
    field: &'static str,
    raw: i64,
) -> Result<u64, PgIamError> {
    if raw < 1 {
        return Err(PgIamError::Corrupt(DataIntegrityError::new(
            entity,
            field,
            format!("stored value {raw} must be >= 1"),
        )));
    }
    u64::try_from(raw).map_err(|_| {
        PgIamError::Corrupt(DataIntegrityError::new(
            entity,
            field,
            "stored bigint cannot be represented as u64",
        ))
    })
}

#[cfg(feature = "iam-identity")]
pub(super) fn decode_principal_id(
    entity: &'static str,
    raw: &str,
) -> Result<PrincipalId, PgIamError> {
    PrincipalId::parse(raw).map_err(|err| {
        PgIamError::Corrupt(DataIntegrityError::with_source(
            entity,
            "principal_id",
            "stored principal_id is invalid",
            err,
        ))
    })
}

#[cfg(feature = "iam-identity")]
#[derive(Debug, Clone)]
pub(super) struct AccountDbRow {
    pub(super) principal_id: String,
    pub(super) principal_kind: String,
    pub(super) status: String,
    pub(super) version: i64,
    pub(super) auth_version: i64,
    pub(super) revocation_watermark_ms: Option<i64>,
    pub(super) created_at_ms: i64,
    pub(super) updated_at_ms: i64,
}

#[cfg(feature = "iam-identity")]
impl<'r> FromRow<'r, PgRow> for AccountDbRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            principal_id: row.try_get("principal_id")?,
            principal_kind: row.try_get("principal_kind")?,
            status: row.try_get("status")?,
            version: row.try_get("version")?,
            auth_version: row.try_get("auth_version")?,
            revocation_watermark_ms: row.try_get("revocation_watermark_ms")?,
            created_at_ms: row.try_get("created_at_ms")?,
            updated_at_ms: row.try_get("updated_at_ms")?,
        })
    }
}

#[cfg(feature = "iam-identity")]
pub(super) fn decode_account_row(row: AccountDbRow) -> Result<AccountRecord, PgIamError> {
    let principal_id = decode_principal_id(ACCOUNTS_TABLE_NAME, &row.principal_id)?;
    let kind = PrincipalKind::parse(&row.principal_kind).ok_or_else(|| {
        PgIamError::Corrupt(DataIntegrityError::new(
            ACCOUNTS_TABLE_NAME,
            "principal_kind",
            format!("unrecognized principal_kind `{}`", row.principal_kind),
        ))
    })?;
    let status = AccountStatus::parse(&row.status).ok_or_else(|| {
        PgIamError::Corrupt(DataIntegrityError::new(
            ACCOUNTS_TABLE_NAME,
            "status",
            format!("unrecognized account status `{}`", row.status),
        ))
    })?;
    let version = decode_positive_u64(ACCOUNTS_TABLE_NAME, "version", row.version)?;
    let auth_version = decode_positive_u64(ACCOUNTS_TABLE_NAME, "auth_version", row.auth_version)?;

    Ok(AccountRecord {
        principal_id,
        kind,
        status,
        version,
        auth_version,
        revocation_watermark: row.revocation_watermark_ms.map(EpochMs::from_millis),
        created_at: EpochMs::from_millis(row.created_at_ms),
        updated_at: EpochMs::from_millis(row.updated_at_ms),
    })
}

#[cfg(feature = "iam-identity")]
#[derive(Debug, Clone)]
pub(super) struct AccessSessionDbRow {
    pub(super) session_id: String,
    pub(super) principal_id: String,
    pub(super) issuer: String,
    pub(super) application: String,
    pub(super) environment: String,
    pub(super) session_auth_version: i64,
    pub(super) issued_at_ms: i64,
    pub(super) access_expires_at_ms: i64,
    pub(super) absolute_expires_at_ms: Option<i64>,
    pub(super) revoked: bool,
    pub(super) revoked_at_ms: Option<i64>,
    pub(super) account_principal_id: Option<String>,
    pub(super) principal_kind: Option<String>,
    pub(super) status: Option<String>,
    pub(super) account_version: Option<i64>,
    pub(super) account_auth_version: Option<i64>,
    pub(super) revocation_watermark_ms: Option<i64>,
    pub(super) created_at_ms: Option<i64>,
    pub(super) updated_at_ms: Option<i64>,
}

#[cfg(feature = "iam-identity")]
impl<'r> FromRow<'r, PgRow> for AccessSessionDbRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            session_id: row.try_get("session_id")?,
            principal_id: row.try_get("principal_id")?,
            issuer: row.try_get("issuer")?,
            application: row.try_get("application")?,
            environment: row.try_get("environment")?,
            session_auth_version: row.try_get("session_auth_version")?,
            issued_at_ms: row.try_get("issued_at_ms")?,
            access_expires_at_ms: row.try_get("access_expires_at_ms")?,
            absolute_expires_at_ms: row.try_get("absolute_expires_at_ms")?,
            revoked: row.try_get("revoked")?,
            revoked_at_ms: row.try_get("revoked_at_ms")?,
            account_principal_id: row.try_get("account_principal_id")?,
            principal_kind: row.try_get("principal_kind")?,
            status: row.try_get("status")?,
            account_version: row.try_get("account_version")?,
            account_auth_version: row.try_get("account_auth_version")?,
            revocation_watermark_ms: row.try_get("revocation_watermark_ms")?,
            created_at_ms: row.try_get("created_at_ms")?,
            updated_at_ms: row.try_get("updated_at_ms")?,
        })
    }
}

#[cfg(feature = "iam-identity")]
pub(super) fn evaluate_decoded_access_row(
    row: AccessSessionDbRow,
    expected_binding: IdentityBinding<'_>,
    source: PrincipalSource,
    now: EpochMs,
) -> Result<VerifiedIdentity, PgIamError> {
    if !is_valid_token(&row.session_id) {
        return Err(PgIamError::Corrupt(DataIntegrityError::new(
            SESSIONS_TABLE_NAME,
            "session_id",
            "stored session_id is blank or contains disallowed characters",
        )));
    }
    let session_principal_id = decode_principal_id(SESSIONS_TABLE_NAME, &row.principal_id)?;

    let (
        Some(account_principal_id),
        Some(principal_kind),
        Some(status),
        Some(account_version),
        Some(account_auth_version),
        Some(created_at_ms),
        Some(updated_at_ms),
    ) = (
        row.account_principal_id,
        row.principal_kind,
        row.status,
        row.account_version,
        row.account_auth_version,
        row.created_at_ms,
        row.updated_at_ms,
    )
    else {
        return Err(PgIamError::Corrupt(DataIntegrityError::new(
            SESSIONS_TABLE_NAME,
            "principal_id",
            "orphaned session row references missing account",
        )));
    };

    let account = decode_account_row(AccountDbRow {
        principal_id: account_principal_id,
        principal_kind,
        status,
        version: account_version,
        auth_version: account_auth_version,
        revocation_watermark_ms: row.revocation_watermark_ms,
        created_at_ms,
        updated_at_ms,
    })?;
    if account.principal_id != session_principal_id {
        return Err(PgIamError::Corrupt(DataIntegrityError::new(
            SESSIONS_TABLE_NAME,
            "principal_id",
            "joined account principal_id does not match session principal_id",
        )));
    }
    let session_auth_version = decode_positive_u64(
        SESSIONS_TABLE_NAME,
        "auth_version",
        row.session_auth_version,
    )?;

    let session_record = AccessSessionRecord::try_new(
        row.session_id,
        account.principal_id.as_str(),
        EpochMs::from_millis(row.issued_at_ms),
        EpochMs::from_millis(row.access_expires_at_ms),
    )
    .map_err(|err| PgIamError::Identity(IdentityRejectReason::Session(err)))?
    .with_subject_active(account.status.is_active())
    .with_revoked(
        row.revoked || row.revoked_at_ms.is_some() || session_auth_version != account.auth_version,
    )
    .with_min_issued_at(account.revocation_watermark)
    .with_absolute_expires_at(row.absolute_expires_at_ms.map(EpochMs::from_millis))
    .map_err(|err| PgIamError::Identity(IdentityRejectReason::Session(err)))?;
    let fact = IdentityFact::new(
        Some(&session_record),
        IdentityBinding::new(&row.issuer, &row.application, &row.environment),
        account.kind,
        source,
    )
    .with_revocation_watermark(account.revocation_watermark);
    evaluate_identity(&fact, expected_binding, now).map_err(PgIamError::Identity)
}

#[cfg(feature = "iam-identity")]
#[derive(Debug, Clone)]
pub(super) struct RefreshSessionOnlyDbRow {
    pub(super) session_id: String,
    pub(super) principal_id: String,
    pub(super) issuer: String,
    pub(super) application: String,
    pub(super) environment: String,
    pub(super) session_auth_version: i64,
    pub(super) current_refresh_hash: Option<String>,
    pub(super) previous_refresh_hash: Option<String>,
    pub(super) issued_at_ms: i64,
    pub(super) refresh_expires_at_ms: Option<i64>,
    pub(super) absolute_expires_at_ms: Option<i64>,
    pub(super) revoked: bool,
    pub(super) revoked_at_ms: Option<i64>,
}

#[cfg(feature = "iam-identity")]
impl<'r> FromRow<'r, PgRow> for RefreshSessionOnlyDbRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            session_id: row.try_get("session_id")?,
            principal_id: row.try_get("principal_id")?,
            issuer: row.try_get("issuer")?,
            application: row.try_get("application")?,
            environment: row.try_get("environment")?,
            session_auth_version: row.try_get("session_auth_version")?,
            current_refresh_hash: row.try_get("current_refresh_hash")?,
            previous_refresh_hash: row.try_get("previous_refresh_hash")?,
            issued_at_ms: row.try_get("issued_at_ms")?,
            refresh_expires_at_ms: row.try_get("refresh_expires_at_ms")?,
            absolute_expires_at_ms: row.try_get("absolute_expires_at_ms")?,
            revoked: row.try_get("revoked")?,
            revoked_at_ms: row.try_get("revoked_at_ms")?,
        })
    }
}

#[cfg(feature = "iam-identity")]
#[derive(Debug, Clone)]
pub(super) struct OwnedIdentityBinding {
    issuer: String,
    application: String,
    environment: String,
}

#[cfg(feature = "iam-identity")]
impl OwnedIdentityBinding {
    pub(super) fn verify_against(
        &self,
        expected: IdentityBinding<'_>,
    ) -> Result<(), IdentityRejectReason> {
        IdentityBinding::new(&self.issuer, &self.application, &self.environment)
            .verify_against(expected)
    }
}

#[cfg(feature = "iam-identity")]
pub(super) fn decode_refresh_session_row(
    account: &AccountRecord,
    row: RefreshSessionOnlyDbRow,
    presented_refresh_hash: &str,
) -> Result<(RefreshSessionRecord, OwnedIdentityBinding), PgIamError> {
    if !is_valid_token(&row.session_id) {
        return Err(PgIamError::Corrupt(DataIntegrityError::new(
            SESSIONS_TABLE_NAME,
            "session_id",
            "stored session_id is blank or contains disallowed characters",
        )));
    }
    let session_auth_version = decode_positive_u64(
        SESSIONS_TABLE_NAME,
        "auth_version",
        row.session_auth_version,
    )?;

    let current_refresh_hash = row.current_refresh_hash.ok_or_else(|| {
        PgIamError::Corrupt(DataIntegrityError::new(
            SESSIONS_TABLE_NAME,
            "current_refresh_hash",
            "matched refresh session is missing current_refresh_hash",
        ))
    })?;
    let refresh_expires_at_ms = row.refresh_expires_at_ms.ok_or_else(|| {
        PgIamError::Corrupt(DataIntegrityError::new(
            SESSIONS_TABLE_NAME,
            "refresh_expires_at_ms",
            "matched refresh session is missing refresh_expires_at_ms",
        ))
    })?;

    // Because the candidate lookup already proved `presented_refresh_hash` belonged to this
    // session, if neither `current_refresh_hash` nor `previous_refresh_hash` matches after locking
    // the row, at least two concurrent rotations occurred and the presented token was consumed.
    let matches_current = constant_time_eq(
        current_refresh_hash.as_bytes(),
        presented_refresh_hash.as_bytes(),
    );
    let matches_previous = row.previous_refresh_hash.as_deref().is_some_and(|prev| {
        !prev.is_empty() && constant_time_eq(prev.as_bytes(), presented_refresh_hash.as_bytes())
    });
    let presented_token_consumed = !matches_current && !matches_previous;

    let refresh_record = RefreshSessionRecord::try_new(
        row.session_id,
        account.principal_id.as_str(),
        current_refresh_hash,
        EpochMs::from_millis(row.issued_at_ms),
        EpochMs::from_millis(refresh_expires_at_ms),
    )
    .map_err(PgIamError::Session)?
    .with_subject_active(account.status.is_active())
    .with_revoked(
        row.revoked || row.revoked_at_ms.is_some() || session_auth_version != account.auth_version,
    )
    .with_previous_refresh_hash(row.previous_refresh_hash)
    .with_presented_token_consumed(presented_token_consumed)
    .with_min_issued_at(account.revocation_watermark)
    .with_absolute_expires_at(row.absolute_expires_at_ms.map(EpochMs::from_millis))
    .map_err(PgIamError::Session)?;
    let binding = OwnedIdentityBinding {
        issuer: row.issuer,
        application: row.application,
        environment: row.environment,
    };
    Ok((refresh_record, binding))
}

#[cfg(feature = "iam-access")]
#[derive(Debug, Clone)]
pub(super) struct AuthzAuditDbRow {
    pub(super) event_id: Uuid,
    pub(super) actor_id: String,
    pub(super) actor_source: String,
    pub(super) target_scope_kind: String,
    pub(super) target_scope_id: Option<String>,
    pub(super) action: String,
    pub(super) allowed: bool,
    pub(super) deny_reason_code: Option<String>,
    pub(super) delegation_id: Option<String>,
    pub(super) delegator_id: Option<String>,
    pub(super) execution_id: Option<String>,
    pub(super) task_name: Option<String>,
    pub(super) correlation_id: Option<String>,
    pub(super) oauth_constrained: bool,
    pub(super) occurred_at_ms: i64,
}

#[cfg(feature = "iam-access")]
impl<'r> FromRow<'r, PgRow> for AuthzAuditDbRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            event_id: row.try_get("event_id")?,
            actor_id: row.try_get("actor_id")?,
            actor_source: row.try_get("actor_source")?,
            target_scope_kind: row.try_get("target_scope_kind")?,
            target_scope_id: row.try_get("target_scope_id")?,
            action: row.try_get("action")?,
            allowed: row.try_get("allowed")?,
            deny_reason_code: row.try_get("deny_reason_code")?,
            delegation_id: row.try_get("delegation_id")?,
            delegator_id: row.try_get("delegator_id")?,
            execution_id: row.try_get("execution_id")?,
            task_name: row.try_get("task_name")?,
            correlation_id: row.try_get("correlation_id")?,
            oauth_constrained: row.try_get("oauth_constrained")?,
            occurred_at_ms: row.try_get("occurred_at_ms")?,
        })
    }
}

#[cfg(feature = "iam-access")]
pub(super) fn decode_authz_audit_row(
    row: AuthzAuditDbRow,
) -> Result<(Uuid, AuthzAuditRecord), PgIamError> {
    if row.event_id.is_nil() {
        return Err(PgIamError::Corrupt(DataIntegrityError::new(
            AUTHZ_AUDIT_TABLE_NAME,
            "event_id",
            "stored event_id must not be nil",
        )));
    }
    if !is_valid_token(&row.actor_id) {
        return Err(PgIamError::Corrupt(DataIntegrityError::new(
            AUTHZ_AUDIT_TABLE_NAME,
            "actor_id",
            "stored actor_id is blank or contains disallowed characters",
        )));
    }
    if PrincipalSource::parse(&row.actor_source).is_none() {
        return Err(PgIamError::Corrupt(DataIntegrityError::new(
            AUTHZ_AUDIT_TABLE_NAME,
            "actor_source",
            format!("unrecognized actor_source `{}`", row.actor_source),
        )));
    }
    if !is_valid_token(&row.target_scope_kind) {
        return Err(PgIamError::Corrupt(DataIntegrityError::new(
            AUTHZ_AUDIT_TABLE_NAME,
            "target_scope_kind",
            "stored target_scope_kind is blank or contains disallowed characters",
        )));
    }
    if row
        .target_scope_id
        .as_deref()
        .is_some_and(|id| !is_valid_token(id))
    {
        return Err(PgIamError::Corrupt(DataIntegrityError::new(
            AUTHZ_AUDIT_TABLE_NAME,
            "target_scope_id",
            "stored target_scope_id is blank or contains disallowed characters",
        )));
    }
    if !is_valid_token(&row.action) {
        return Err(PgIamError::Corrupt(DataIntegrityError::new(
            AUTHZ_AUDIT_TABLE_NAME,
            "action",
            "stored action is blank or contains disallowed characters",
        )));
    }
    for (field, value) in [
        ("delegation_id", row.delegation_id.as_deref()),
        ("delegator_id", row.delegator_id.as_deref()),
        ("execution_id", row.execution_id.as_deref()),
        ("task_name", row.task_name.as_deref()),
        ("correlation_id", row.correlation_id.as_deref()),
    ] {
        if value.is_some_and(|v| !is_valid_token(v)) {
            return Err(PgIamError::Corrupt(DataIntegrityError::new(
                AUTHZ_AUDIT_TABLE_NAME,
                field,
                "stored optional audit field is blank or contains disallowed characters",
            )));
        }
    }

    let outcome = match (row.allowed, row.deny_reason_code) {
        (true, None) => AuthzOutcome::Allowed,
        (true, Some(_)) => {
            return Err(PgIamError::Corrupt(DataIntegrityError::new(
                AUTHZ_AUDIT_TABLE_NAME,
                "deny_reason_code",
                "allowed audit event must not store deny_reason_code",
            )));
        }
        (false, Some(reason_code)) if is_valid_token(&reason_code) => {
            AuthzOutcome::Denied { reason_code }
        }
        (false, _) => {
            return Err(PgIamError::Corrupt(DataIntegrityError::new(
                AUTHZ_AUDIT_TABLE_NAME,
                "deny_reason_code",
                "denied audit event must store a valid deny_reason_code",
            )));
        }
    };

    Ok((
        row.event_id,
        AuthzAuditRecord {
            actor_id: row.actor_id,
            actor_source: row.actor_source,
            target_scope_kind: row.target_scope_kind,
            target_scope_id: row.target_scope_id,
            action: row.action,
            outcome,
            delegation_id: row.delegation_id,
            delegator_id: row.delegator_id,
            execution_id: row.execution_id,
            task_name: row.task_name,
            correlation_id: row.correlation_id,
            oauth_constrained: row.oauth_constrained,
            occurred_at: EpochMs::from_millis(row.occurred_at_ms),
        },
    ))
}
