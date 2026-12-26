//! Unified SQLite + PostgreSQL account lifecycle, external identity link, and RFC 9700 opaque
//! session persistence operating on `&mut DbTx<'_>`.

use std::fmt;

use svrkit_core::{DataIntegrityError, EpochMs};
use svrkit_db::{DbBackend, DbRow, DbTx, query};

use crate::account::{
    AccountError, AccountRecord, AccountStatus, AccountTransition, ExternalIdentityLink,
};
use crate::identity::{
    AccessSessionRecord, IdentityBinding, IdentityFact, IdentityRejectReason, RefreshDecision,
    RefreshRotationPolicy, RefreshSessionRecord, SessionRejectReason, VerifiedIdentity,
    decide_refresh_rotation, evaluate_identity,
};
use crate::principal::{PrincipalId, PrincipalKind, PrincipalSource};

use super::store::{SqlIamError, SqlIamStore};

/// Canonical table name storing IAM accounts.
pub const IAM_ACCOUNTS_TABLE: &str = "iam_accounts";

/// Canonical table name storing external identity provider links.
pub const IAM_EXTERNAL_IDENTITIES_TABLE: &str = "iam_external_identities";

/// Canonical table name storing opaque IAM sessions and refresh token families.
pub const IAM_SESSIONS_TABLE: &str = "iam_sessions";

fn is_valid_digest(value: &str) -> bool {
    !value.is_empty() && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Parameters for persisting a new opaque IAM session inside a [`DbTx`].
///
/// Token hashes are redacted from [`fmt::Debug`] output.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NewSqlSession<'a> {
    pub session_id: &'a str,
    pub principal_id: &'a PrincipalId,
    pub binding: IdentityBinding<'a>,
    pub auth_version: u64,
    pub access_token_hash: &'a str,
    pub refresh_token_hash: Option<&'a str>,
    pub issued_at: EpochMs,
    pub access_expires_at: EpochMs,
    pub refresh_expires_at: Option<EpochMs>,
    pub absolute_expires_at: Option<EpochMs>,
}

impl fmt::Debug for NewSqlSession<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewSqlSession")
            .field("session_id", &self.session_id)
            .field("principal_id", &self.principal_id)
            .field("binding", &self.binding)
            .field("auth_version", &self.auth_version)
            .field("access_token_hash", &"<redacted>")
            .field(
                "refresh_token_hash",
                &self.refresh_token_hash.map(|_| "<redacted>"),
            )
            .field("issued_at", &self.issued_at)
            .field("access_expires_at", &self.access_expires_at)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .field("absolute_expires_at", &self.absolute_expires_at)
            .finish()
    }
}

/// Persisted outcome of [`SqlIamStore::rotate_refresh_token_hash`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlRefreshOutcome {
    Rotated {
        session_id: String,
        principal_id: PrincipalId,
        auth_version: u64,
        access_expires_at: EpochMs,
        refresh_expires_at: EpochMs,
    },
    FamilyRevoked {
        session_id: String,
        principal_id: PrincipalId,
    },
}

impl SqlIamStore {
    /// Creates a new active account via [`AccountRecord::create`] and inserts it into `iam_accounts`.
    pub async fn create_account(
        &self,
        tx: &mut DbTx<'_>,
        principal_id: PrincipalId,
        kind: PrincipalKind,
        now: EpochMs,
    ) -> Result<AccountTransition, SqlIamError> {
        let transition = AccountRecord::create(principal_id, kind, now);
        let acct = &transition.account;
        let version = u64_to_i64(acct.version, AccountError::VersionOverflow)?;
        let auth_version = u64_to_i64(acct.auth_version, AccountError::VersionOverflow)?;

        match query(
            "INSERT INTO iam_accounts \
             (principal_id, principal_kind, status, version, auth_version, \
              revocation_watermark_ms, created_at_ms, updated_at_ms) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(acct.principal_id.as_str())
        .bind(acct.kind.as_str())
        .bind(acct.status.as_str())
        .bind(version)
        .bind(auth_version)
        .bind(acct.revocation_watermark)
        .bind(acct.created_at)
        .bind(acct.updated_at)
        .execute(tx)
        .await
        {
            Ok(_) => Ok(transition),
            Err(err) if err.is_unique_violation() => Err(SqlIamError::AlreadyExists {
                entity: IAM_ACCOUNTS_TABLE,
            }),
            Err(err) => Err(err.into()),
        }
    }

    /// Loads and strictly decodes an [`AccountRecord`] by `principal_id`.
    pub async fn load_account(
        &self,
        tx: &mut DbTx<'_>,
        principal_id: &PrincipalId,
    ) -> Result<Option<AccountRecord>, SqlIamError> {
        let row = query(
            "SELECT principal_id, principal_kind, status, version, auth_version, \
                    revocation_watermark_ms, created_at_ms, updated_at_ms \
             FROM iam_accounts \
             WHERE principal_id = $1",
        )
        .bind(principal_id.as_str())
        .fetch_optional(tx)
        .await?;
        row.as_ref().map(|r| decode_account_row(r, 0)).transpose()
    }

    /// Transitions an account's [`AccountStatus`] with optimistic concurrency (`expected_version`).
    pub async fn update_account_status(
        &self,
        tx: &mut DbTx<'_>,
        principal_id: &PrincipalId,
        expected_version: u64,
        next: AccountStatus,
        now: EpochMs,
    ) -> Result<AccountTransition, SqlIamError> {
        let current =
            load_account_for_update(tx, principal_id)
                .await?
                .ok_or(SqlIamError::NotFound {
                    entity: IAM_ACCOUNTS_TABLE,
                })?;
        let transition = current.set_status(expected_version, next, now)?;
        persist_account_transition(self, tx, principal_id, expected_version, &transition, now)
            .await?;
        Ok(transition)
    }

    /// Invalidates all existing credentials and sessions for an account with optimistic
    /// concurrency (`expected_version`).
    pub async fn invalidate_account_credentials(
        &self,
        tx: &mut DbTx<'_>,
        principal_id: &PrincipalId,
        expected_version: u64,
        now: EpochMs,
    ) -> Result<AccountTransition, SqlIamError> {
        let current =
            load_account_for_update(tx, principal_id)
                .await?
                .ok_or(SqlIamError::NotFound {
                    entity: IAM_ACCOUNTS_TABLE,
                })?;
        let transition = current.invalidate_credentials(expected_version, now)?;
        persist_account_transition(self, tx, principal_id, expected_version, &transition, now)
            .await?;
        Ok(transition)
    }

    /// Binds a validated [`ExternalIdentityLink`] to an existing local account.
    pub async fn bind_external_identity(
        &self,
        tx: &mut DbTx<'_>,
        link: &ExternalIdentityLink,
        principal_id: &PrincipalId,
        now: EpochMs,
    ) -> Result<(), SqlIamError> {
        let _ = self
            .load_account(tx, principal_id)
            .await?
            .ok_or(SqlIamError::NotFound {
                entity: IAM_ACCOUNTS_TABLE,
            })?;

        match query(
            "INSERT INTO iam_external_identities \
             (provider, tenant_or_app, external_subject, principal_id, created_at_ms) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(link.provider())
        .bind(link.tenant_or_app())
        .bind(link.external_subject())
        .bind(principal_id.as_str())
        .bind(now)
        .execute(tx)
        .await
        {
            Ok(_) => Ok(()),
            Err(err) if err.is_unique_violation() => Err(SqlIamError::AlreadyExists {
                entity: IAM_EXTERNAL_IDENTITIES_TABLE,
            }),
            Err(err) => Err(err.into()),
        }
    }

    /// Resolves an [`ExternalIdentityLink`] to its bound [`PrincipalId`], if any.
    pub async fn resolve_external_identity(
        &self,
        tx: &mut DbTx<'_>,
        link: &ExternalIdentityLink,
    ) -> Result<Option<PrincipalId>, SqlIamError> {
        let raw: Option<String> = query(
            "SELECT principal_id \
             FROM iam_external_identities \
             WHERE provider = $1 AND tenant_or_app = $2 AND external_subject = $3",
        )
        .bind(link.provider())
        .bind(link.tenant_or_app())
        .bind(link.external_subject())
        .fetch_optional_scalar(tx)
        .await?;

        match raw {
            None => Ok(None),
            Some(value) => {
                let principal_id = PrincipalId::parse(&value).map_err(|err| {
                    DataIntegrityError::with_source(
                        IAM_EXTERNAL_IDENTITIES_TABLE,
                        "principal_id",
                        "stored principal_id is invalid",
                        err,
                    )
                })?;
                Ok(Some(principal_id))
            }
        }
    }

    /// Validates and persists a new opaque session in `iam_sessions`.
    pub async fn insert_session(
        &self,
        tx: &mut DbTx<'_>,
        session: &NewSqlSession<'_>,
    ) -> Result<(), SqlIamError> {
        if !is_valid_digest(session.session_id) {
            return Err(SqlIamError::InvalidInput {
                field: "session_id",
            });
        }
        if !session.binding.is_valid() {
            return Err(SqlIamError::Identity(IdentityRejectReason::InvalidBinding));
        }
        if !is_valid_digest(session.access_token_hash) {
            return Err(SqlIamError::InvalidInput {
                field: "access_token_hash",
            });
        }
        if session.access_expires_at <= session.issued_at {
            return Err(SqlIamError::InvalidInput {
                field: "access_expires_at",
            });
        }
        match (session.refresh_token_hash, session.refresh_expires_at) {
            (Some(refresh_hash), Some(refresh_expires_at)) => {
                if !is_valid_digest(refresh_hash) {
                    return Err(SqlIamError::InvalidInput {
                        field: "refresh_token_hash",
                    });
                }
                if refresh_expires_at <= session.issued_at {
                    return Err(SqlIamError::InvalidInput {
                        field: "refresh_expires_at",
                    });
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(SqlIamError::InvalidInput {
                    field: "refresh_expires_at",
                });
            }
            (None, None) => {}
        }
        if let Some(abs) = session.absolute_expires_at
            && abs <= session.issued_at
        {
            return Err(SqlIamError::InvalidInput {
                field: "absolute_expires_at",
            });
        }

        let auth_version =
            i64::try_from(session.auth_version).map_err(|_| SqlIamError::InvalidInput {
                field: "auth_version",
            })?;

        let account =
            self.load_account(tx, session.principal_id)
                .await?
                .ok_or(SqlIamError::NotFound {
                    entity: IAM_ACCOUNTS_TABLE,
                })?;
        account.check_session_standing(Some(session.auth_version), session.issued_at)?;

        match query(
            "INSERT INTO iam_sessions \
             (session_id, principal_id, issuer, application, environment, auth_version, \
              access_token_hash, current_refresh_hash, previous_refresh_hash, \
              issued_at_ms, access_expires_at_ms, refresh_expires_at_ms, absolute_expires_at_ms, \
              revoked, revoked_at_ms) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL, $9, $10, $11, $12, FALSE, NULL)",
        )
        .bind(session.session_id)
        .bind(session.principal_id.as_str())
        .bind(session.binding.issuer)
        .bind(session.binding.application)
        .bind(session.binding.environment)
        .bind(auth_version)
        .bind(session.access_token_hash)
        .bind(session.refresh_token_hash)
        .bind(session.issued_at)
        .bind(session.access_expires_at)
        .bind(session.refresh_expires_at)
        .bind(session.absolute_expires_at)
        .execute(tx)
        .await
        {
            Ok(_) => Ok(()),
            Err(err) if err.is_unique_violation() => Err(SqlIamError::AlreadyExists {
                entity: IAM_SESSIONS_TABLE,
            }),
            Err(err) => Err(err.into()),
        }
    }

    /// Looks up an opaque session by `access_token_hash` joined with `iam_accounts` and delegates
    /// fail-closed verification to [`evaluate_identity`].
    pub async fn verify_access_token_hash(
        &self,
        tx: &mut DbTx<'_>,
        access_token_hash: &str,
        expected_binding: IdentityBinding<'_>,
        source: PrincipalSource,
        now: EpochMs,
    ) -> Result<VerifiedIdentity, SqlIamError> {
        if !expected_binding.is_valid() {
            return Err(SqlIamError::Identity(IdentityRejectReason::InvalidBinding));
        }
        if !is_valid_digest(access_token_hash) {
            return Err(SqlIamError::InvalidInput {
                field: "access_token_hash",
            });
        }

        let row = query(
            "SELECT \
                s.session_id, s.principal_id, s.issuer, s.application, s.environment, \
                s.auth_version, s.issued_at_ms, s.access_expires_at_ms, \
                s.absolute_expires_at_ms, s.revoked, s.revoked_at_ms, \
                a.principal_id, a.principal_kind, a.status, a.version, a.auth_version, \
                a.revocation_watermark_ms, a.created_at_ms, a.updated_at_ms \
             FROM iam_sessions s \
             LEFT JOIN iam_accounts a ON a.principal_id = s.principal_id \
             WHERE s.access_token_hash = $1",
        )
        .bind(access_token_hash)
        .fetch_optional(tx)
        .await?;

        let Some(row) = row else {
            return Err(SqlIamError::Identity(IdentityRejectReason::Session(
                SessionRejectReason::Unrecognized,
            )));
        };

        let session_id = decode_non_empty_text(&row, 0, IAM_SESSIONS_TABLE, "session_id")?;
        let session_principal_id =
            decode_principal_id(&row, 1, IAM_SESSIONS_TABLE, "principal_id")?;
        let issuer: String = row.try_get_at(2)?;
        let application: String = row.try_get_at(3)?;
        let environment: String = row.try_get_at(4)?;
        let session_auth_version = decode_u64(&row, 5, IAM_SESSIONS_TABLE, "auth_version")?;
        let issued_at: EpochMs = row.try_get_at(6)?;
        let access_expires_at: EpochMs = row.try_get_at(7)?;
        let absolute_expires_at: Option<EpochMs> = row.try_get_at(8)?;
        let session_revoked: bool = row.try_get_at(9)?;
        let session_revoked_at: Option<EpochMs> = row.try_get_at(10)?;

        let account = decode_joined_account_row(&row, 11, &session_principal_id)?;

        let effective_revoked = session_revoked
            || session_revoked_at.is_some()
            || session_auth_version != account.auth_version;
        let access_record = AccessSessionRecord::try_new(
            session_id,
            account.principal_id.as_str(),
            issued_at,
            access_expires_at,
        )
        .map_err(|err| {
            DataIntegrityError::new(
                IAM_SESSIONS_TABLE,
                "access_expires_at_ms",
                format!("persisted session violated access record invariant: {err:?}"),
            )
        })?
        .with_subject_active(account.status.is_active())
        .with_revoked(effective_revoked)
        .with_absolute_expires_at(absolute_expires_at)
        .map_err(|err| {
            DataIntegrityError::new(
                IAM_SESSIONS_TABLE,
                "absolute_expires_at_ms",
                format!("persisted session violated absolute expiry invariant: {err:?}"),
            )
        })?;

        let fact = IdentityFact::new(
            Some(&access_record),
            IdentityBinding::new(&issuer, &application, &environment),
            account.kind,
            source,
        )
        .with_revocation_watermark(account.revocation_watermark);

        Ok(evaluate_identity(&fact, expected_binding, now)?)
    }

    /// Atomically rotates an opaque refresh token inside `tx` per RFC 9700.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors explicit RFC 9700 rotation inputs without hidden state or clocks"
    )]
    pub async fn rotate_refresh_token_hash(
        &self,
        tx: &mut DbTx<'_>,
        presented_refresh_hash: &str,
        next_access_hash: &str,
        next_refresh_hash: &str,
        expected_binding: IdentityBinding<'_>,
        policy: RefreshRotationPolicy,
        now: EpochMs,
    ) -> Result<SqlRefreshOutcome, SqlIamError> {
        if !expected_binding.is_valid() {
            return Err(SqlIamError::Identity(IdentityRejectReason::InvalidBinding));
        }
        if !is_valid_digest(presented_refresh_hash) {
            return Err(SqlIamError::InvalidInput {
                field: "presented_refresh_hash",
            });
        }
        if !is_valid_digest(next_access_hash) {
            return Err(SqlIamError::InvalidInput {
                field: "next_access_hash",
            });
        }
        if !is_valid_digest(next_refresh_hash) || next_refresh_hash == presented_refresh_hash {
            return Err(SqlIamError::InvalidInput {
                field: "next_refresh_hash",
            });
        }

        let loaded = load_refresh_session(tx, presented_refresh_hash).await?;
        let Some(loaded) = loaded else {
            return match decide_refresh_rotation(None, presented_refresh_hash, now, &policy) {
                RefreshDecision::RejectUnauthorized { reason } => Err(SqlIamError::Session(reason)),
                RefreshDecision::Rotated { .. } | RefreshDecision::RevokeFamilyAndReject { .. } => {
                    Err(SqlIamError::Session(SessionRejectReason::Unrecognized))
                }
            };
        };

        IdentityBinding::new(&loaded.issuer, &loaded.application, &loaded.environment)
            .verify_against(expected_binding)?;

        let effective_revoked =
            loaded.revoked || loaded.auth_version != loaded.account.auth_version;
        let refresh_record = RefreshSessionRecord::try_new(
            loaded.session_id.clone(),
            loaded.account.principal_id.as_str(),
            loaded.current_refresh_hash,
            loaded.issued_at,
            loaded.refresh_expires_at,
        )?
        .with_subject_active(loaded.account.status.is_active())
        .with_revoked(effective_revoked)
        .with_previous_refresh_hash(loaded.previous_refresh_hash)
        .with_min_issued_at(loaded.account.revocation_watermark)
        .with_absolute_expires_at(loaded.absolute_expires_at)?;

        match decide_refresh_rotation(Some(&refresh_record), presented_refresh_hash, now, &policy) {
            RefreshDecision::Rotated {
                session_id,
                next_access_expires_at,
                next_refresh_expires_at,
                ..
            } => {
                let res = match query(
                    "UPDATE iam_sessions \
                     SET access_token_hash = $1, \
                         previous_refresh_hash = current_refresh_hash, \
                         current_refresh_hash = $2, \
                         access_expires_at_ms = $3, \
                         refresh_expires_at_ms = $4 \
                     WHERE session_id = $5 AND revoked = FALSE",
                )
                .bind(next_access_hash)
                .bind(next_refresh_hash)
                .bind(next_access_expires_at)
                .bind(next_refresh_expires_at)
                .bind(session_id.as_str())
                .execute(tx)
                .await
                {
                    Ok(res) => res,
                    Err(err) if err.is_unique_violation() => {
                        return Err(SqlIamError::AlreadyExists {
                            entity: IAM_SESSIONS_TABLE,
                        });
                    }
                    Err(err) => return Err(err.into()),
                };

                if res.rows_affected() != 1 {
                    return Err(DataIntegrityError::new(
                        IAM_SESSIONS_TABLE,
                        "session_id",
                        format!(
                            "expected 1 rotated session row, updated {}",
                            res.rows_affected()
                        ),
                    )
                    .into());
                }

                Ok(SqlRefreshOutcome::Rotated {
                    session_id,
                    principal_id: loaded.account.principal_id,
                    auth_version: loaded.auth_version,
                    access_expires_at: next_access_expires_at,
                    refresh_expires_at: next_refresh_expires_at,
                })
            }
            RefreshDecision::RevokeFamilyAndReject {
                session_id,
                revoked_at,
                ..
            } => {
                query(
                    "UPDATE iam_sessions \
                     SET revoked = TRUE, \
                         revoked_at_ms = COALESCE(revoked_at_ms, $1) \
                     WHERE session_id = $2",
                )
                .bind(revoked_at)
                .bind(session_id.as_str())
                .execute(tx)
                .await?;

                Ok(SqlRefreshOutcome::FamilyRevoked {
                    session_id,
                    principal_id: loaded.account.principal_id,
                })
            }
            RefreshDecision::RejectUnauthorized { reason } => Err(SqlIamError::Session(reason)),
        }
    }

    /// Revokes a single active session idempotently inside `tx`.
    pub async fn revoke_session(
        &self,
        tx: &mut DbTx<'_>,
        session_id: &str,
        now: EpochMs,
    ) -> Result<bool, SqlIamError> {
        if !is_valid_digest(session_id) {
            return Err(SqlIamError::InvalidInput {
                field: "session_id",
            });
        }
        let res = query(
            "UPDATE iam_sessions \
             SET revoked = TRUE, \
                 revoked_at_ms = COALESCE(revoked_at_ms, $1) \
             WHERE session_id = $2 AND revoked = FALSE",
        )
        .bind(now)
        .bind(session_id)
        .execute(tx)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Revokes all active sessions belonging to `principal_id` idempotently inside `tx`.
    pub async fn revoke_all_account_sessions(
        &self,
        tx: &mut DbTx<'_>,
        principal_id: &PrincipalId,
        now: EpochMs,
    ) -> Result<usize, SqlIamError> {
        let res = query(
            "UPDATE iam_sessions \
             SET revoked = TRUE, \
                 revoked_at_ms = COALESCE(revoked_at_ms, $1) \
             WHERE principal_id = $2 AND revoked = FALSE",
        )
        .bind(now)
        .bind(principal_id.as_str())
        .execute(tx)
        .await?;
        Ok(usize::try_from(res.rows_affected()).unwrap_or(usize::MAX))
    }
}

struct LoadedRefreshSession {
    session_id: String,
    issuer: String,
    application: String,
    environment: String,
    auth_version: u64,
    current_refresh_hash: String,
    previous_refresh_hash: Option<String>,
    issued_at: EpochMs,
    refresh_expires_at: EpochMs,
    absolute_expires_at: Option<EpochMs>,
    revoked: bool,
    account: AccountRecord,
}

async fn load_account_for_update(
    tx: &mut DbTx<'_>,
    principal_id: &PrincipalId,
) -> Result<Option<AccountRecord>, SqlIamError> {
    let sql = match tx.backend() {
        DbBackend::Postgres => {
            "SELECT principal_id, principal_kind, status, version, auth_version, \
                    revocation_watermark_ms, created_at_ms, updated_at_ms \
             FROM iam_accounts \
             WHERE principal_id = $1 \
             FOR UPDATE"
        }
        DbBackend::Sqlite => {
            "SELECT principal_id, principal_kind, status, version, auth_version, \
                    revocation_watermark_ms, created_at_ms, updated_at_ms \
             FROM iam_accounts \
             WHERE principal_id = $1"
        }
    };
    let row = query(sql)
        .bind(principal_id.as_str())
        .fetch_optional(tx)
        .await?;
    row.as_ref().map(|r| decode_account_row(r, 0)).transpose()
}

async fn load_refresh_session(
    tx: &mut DbTx<'_>,
    presented_refresh_hash: &str,
) -> Result<Option<LoadedRefreshSession>, SqlIamError> {
    let sql = match tx.backend() {
        DbBackend::Postgres => {
            "SELECT \
                s.session_id, s.principal_id, s.issuer, s.application, s.environment, \
                s.auth_version, s.current_refresh_hash, s.previous_refresh_hash, \
                s.issued_at_ms, s.refresh_expires_at_ms, s.absolute_expires_at_ms, s.revoked, \
                a.principal_id, a.principal_kind, a.status, a.version, a.auth_version, \
                a.revocation_watermark_ms, a.created_at_ms, a.updated_at_ms \
             FROM iam_sessions s \
             LEFT JOIN iam_accounts a ON a.principal_id = s.principal_id \
             WHERE s.current_refresh_hash = $1 OR s.previous_refresh_hash = $1 \
             FOR UPDATE OF s"
        }
        DbBackend::Sqlite => {
            "SELECT \
                s.session_id, s.principal_id, s.issuer, s.application, s.environment, \
                s.auth_version, s.current_refresh_hash, s.previous_refresh_hash, \
                s.issued_at_ms, s.refresh_expires_at_ms, s.absolute_expires_at_ms, s.revoked, \
                a.principal_id, a.principal_kind, a.status, a.version, a.auth_version, \
                a.revocation_watermark_ms, a.created_at_ms, a.updated_at_ms \
             FROM iam_sessions s \
             LEFT JOIN iam_accounts a ON a.principal_id = s.principal_id \
             WHERE s.current_refresh_hash = $1 OR s.previous_refresh_hash = $1"
        }
    };

    let rows = query(sql)
        .bind(presented_refresh_hash)
        .fetch_all(tx)
        .await?;
    if rows.is_empty() {
        return Ok(None);
    }
    if rows.len() > 1 {
        return Err(DataIntegrityError::new(
            IAM_SESSIONS_TABLE,
            "current_refresh_hash",
            "refresh token hash ambiguously matched multiple session rows",
        )
        .into());
    }
    let Some(row) = rows.first() else {
        return Ok(None);
    };

    let session_id = decode_non_empty_text(row, 0, IAM_SESSIONS_TABLE, "session_id")?;
    let session_principal_id = decode_principal_id(row, 1, IAM_SESSIONS_TABLE, "principal_id")?;
    let issuer: String = row.try_get_at(2)?;
    let application: String = row.try_get_at(3)?;
    let environment: String = row.try_get_at(4)?;
    let auth_version = decode_u64(row, 5, IAM_SESSIONS_TABLE, "auth_version")?;
    let current_refresh_hash: Option<String> = row.try_get_at(6)?;
    let current_refresh_hash = current_refresh_hash
        .filter(|h| is_valid_digest(h))
        .ok_or_else(|| {
            DataIntegrityError::new(
                IAM_SESSIONS_TABLE,
                "current_refresh_hash",
                "refresh session row has missing or invalid current_refresh_hash",
            )
        })?;
    let previous_refresh_hash: Option<String> = row.try_get_at(7)?;
    if let Some(prev) = previous_refresh_hash.as_deref()
        && !is_valid_digest(prev)
    {
        return Err(DataIntegrityError::new(
            IAM_SESSIONS_TABLE,
            "previous_refresh_hash",
            "stored previous_refresh_hash is invalid",
        )
        .into());
    }
    let issued_at: EpochMs = row.try_get_at(8)?;
    let refresh_expires_at: Option<EpochMs> = row.try_get_at(9)?;
    let refresh_expires_at = refresh_expires_at.ok_or_else(|| {
        DataIntegrityError::new(
            IAM_SESSIONS_TABLE,
            "refresh_expires_at_ms",
            "refresh session row is missing refresh_expires_at_ms",
        )
    })?;
    let absolute_expires_at: Option<EpochMs> = row.try_get_at(10)?;
    let revoked: bool = row.try_get_at(11)?;
    let account = decode_joined_account_row(row, 12, &session_principal_id)?;

    Ok(Some(LoadedRefreshSession {
        session_id,
        issuer,
        application,
        environment,
        auth_version,
        current_refresh_hash,
        previous_refresh_hash,
        issued_at,
        refresh_expires_at,
        absolute_expires_at,
        revoked,
        account,
    }))
}

async fn persist_account_transition(
    store: &SqlIamStore,
    tx: &mut DbTx<'_>,
    principal_id: &PrincipalId,
    expected_version: u64,
    transition: &AccountTransition,
    now: EpochMs,
) -> Result<(), SqlIamError> {
    let acct = &transition.account;
    let next_version = u64_to_i64(acct.version, AccountError::VersionOverflow)?;
    let next_auth_version = u64_to_i64(acct.auth_version, AccountError::VersionOverflow)?;
    let expected_version_i64 = u64_to_i64(expected_version, AccountError::VersionOverflow)?;

    let res = query(
        "UPDATE iam_accounts \
         SET status = $1, \
             version = $2, \
             auth_version = $3, \
             revocation_watermark_ms = $4, \
             updated_at_ms = $5 \
         WHERE principal_id = $6 AND version = $7",
    )
    .bind(acct.status.as_str())
    .bind(next_version)
    .bind(next_auth_version)
    .bind(acct.revocation_watermark)
    .bind(acct.updated_at)
    .bind(principal_id.as_str())
    .bind(expected_version_i64)
    .execute(tx)
    .await?;

    if res.rows_affected() != 1 {
        let actual = store
            .load_account(tx, principal_id)
            .await?
            .map_or(0, |a| a.version);
        return Err(SqlIamError::Account(AccountError::VersionConflict {
            expected: expected_version,
            actual,
        }));
    }

    if transition.invalidate_sessions {
        let _ = store
            .revoke_all_account_sessions(tx, principal_id, now)
            .await?;
    }
    Ok(())
}

fn decode_joined_account_row(
    row: &DbRow,
    offset: usize,
    expected_principal_id: &PrincipalId,
) -> Result<AccountRecord, SqlIamError> {
    let joined_id: Option<String> = row.try_get_at(offset)?;
    if joined_id.is_none() {
        return Err(DataIntegrityError::new(
            IAM_SESSIONS_TABLE,
            "principal_id",
            "session row references missing account in iam_accounts",
        )
        .into());
    }
    let account = decode_account_row(row, offset)?;
    if &account.principal_id != expected_principal_id {
        return Err(DataIntegrityError::new(
            IAM_SESSIONS_TABLE,
            "principal_id",
            "session principal_id does not match joined account principal_id",
        )
        .into());
    }
    Ok(account)
}

fn decode_account_row(row: &DbRow, offset: usize) -> Result<AccountRecord, SqlIamError> {
    let principal_id = decode_principal_id(row, offset, IAM_ACCOUNTS_TABLE, "principal_id")?;
    let kind_raw: String = row.try_get_at(offset + 1)?;
    let kind = PrincipalKind::parse(&kind_raw).ok_or_else(|| {
        DataIntegrityError::new(
            IAM_ACCOUNTS_TABLE,
            "principal_kind",
            format!("unrecognized principal_kind `{kind_raw}`"),
        )
    })?;
    let status_raw: String = row.try_get_at(offset + 2)?;
    let status = AccountStatus::parse(&status_raw).ok_or_else(|| {
        DataIntegrityError::new(
            IAM_ACCOUNTS_TABLE,
            "status",
            format!("unrecognized account status `{status_raw}`"),
        )
    })?;
    let version = decode_u64(row, offset + 3, IAM_ACCOUNTS_TABLE, "version")?;
    let auth_version = decode_u64(row, offset + 4, IAM_ACCOUNTS_TABLE, "auth_version")?;
    let revocation_watermark: Option<EpochMs> = row.try_get_at(offset + 5)?;
    let created_at: EpochMs = row.try_get_at(offset + 6)?;
    let updated_at: EpochMs = row.try_get_at(offset + 7)?;

    Ok(AccountRecord {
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

fn decode_principal_id(
    row: &DbRow,
    idx: usize,
    entity: &'static str,
    field: &'static str,
) -> Result<PrincipalId, SqlIamError> {
    let raw: String = row.try_get_at(idx)?;
    PrincipalId::parse(&raw).map_err(|err| {
        DataIntegrityError::with_source(entity, field, "stored principal_id is invalid", err).into()
    })
}

fn decode_non_empty_text(
    row: &DbRow,
    idx: usize,
    entity: &'static str,
    field: &'static str,
) -> Result<String, SqlIamError> {
    let raw: String = row.try_get_at(idx)?;
    if !is_valid_digest(&raw) {
        return Err(DataIntegrityError::new(
            entity,
            field,
            format!("stored `{field}` is empty or contains disallowed characters"),
        )
        .into());
    }
    Ok(raw)
}

fn decode_u64(
    row: &DbRow,
    idx: usize,
    entity: &'static str,
    field: &'static str,
) -> Result<u64, SqlIamError> {
    let raw: i64 = row.try_get_at(idx)?;
    u64::try_from(raw).map_err(|_| {
        DataIntegrityError::new(
            entity,
            field,
            format!("stored `{field}` value {raw} must be non-negative"),
        )
        .into()
    })
}

fn u64_to_i64(value: u64, overflow_err: AccountError) -> Result<i64, SqlIamError> {
    i64::try_from(value).map_err(|_| SqlIamError::Account(overflow_err))
}
