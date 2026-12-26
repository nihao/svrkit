//! Account lifecycle, external identity link, and RFC 9700 opaque session persistence for SQLite.

use std::fmt;

use crate::account::{
    AccountError, AccountRecord, AccountStatus, AccountTransition, ExternalIdentityLink,
};
use crate::identity::{
    AccessSessionRecord, IdentityBinding, IdentityFact, IdentityRejectReason, RefreshDecision,
    RefreshRotationPolicy, RefreshSessionRecord, SessionRejectReason, VerifiedIdentity,
    decide_refresh_rotation, evaluate_identity,
};
use crate::principal::{PrincipalId, PrincipalKind, PrincipalSource};
use svrkit_core::{DataIntegrityError, EpochMs};
use svrkit_sqlite::rusqlite::{Connection, OptionalExtension as _, Row, Transaction, params};

use svrkit_sqlite::Migration;
use svrkit_sqlite::SqliteError;

use super::{
    SqliteIamError, SqliteIamStore, corrupt_column, decode_bool_flag, is_unique_constraint,
};

fn is_valid_digest(value: &str) -> bool {
    !value.is_empty() && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Canonical SQLite table name storing IAM accounts.
pub const IAM_ACCOUNTS_TABLE: &str = "iam_accounts";

/// Canonical SQLite table name storing external identity provider links.
pub const IAM_EXTERNAL_IDENTITIES_TABLE: &str = "iam_external_identities";

/// Canonical SQLite table name storing opaque IAM sessions and refresh token families.
pub const IAM_SESSIONS_TABLE: &str = "iam_sessions";

/// Explicit DDL creating `iam_accounts`, `iam_external_identities`, `iam_sessions`, and their
/// supporting indexes.
pub const IAM_SCHEMA_DDL: &str = "\
CREATE TABLE IF NOT EXISTS iam_accounts (
    principal_id TEXT PRIMARY KEY,
    principal_kind TEXT NOT NULL,
    status TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version >= 1),
    auth_version INTEGER NOT NULL CHECK (auth_version >= 1),
    revocation_watermark_ms INTEGER,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS iam_external_identities (
    provider TEXT NOT NULL,
    tenant_or_app TEXT NOT NULL,
    external_subject TEXT NOT NULL,
    principal_id TEXT NOT NULL REFERENCES iam_accounts(principal_id),
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (provider, tenant_or_app, external_subject)
);
CREATE INDEX IF NOT EXISTS idx_iam_external_identities_principal
    ON iam_external_identities (principal_id);
CREATE TABLE IF NOT EXISTS iam_sessions (
    session_id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL REFERENCES iam_accounts(principal_id),
    issuer TEXT NOT NULL,
    application TEXT NOT NULL,
    environment TEXT NOT NULL,
    auth_version INTEGER NOT NULL CHECK (auth_version >= 1),
    access_token_hash TEXT NOT NULL UNIQUE,
    current_refresh_hash TEXT UNIQUE,
    previous_refresh_hash TEXT,
    issued_at_ms INTEGER NOT NULL,
    access_expires_at_ms INTEGER NOT NULL,
    refresh_expires_at_ms INTEGER,
    absolute_expires_at_ms INTEGER,
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
    revoked_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_iam_sessions_principal_revoked
    ON iam_sessions (principal_id, revoked);
CREATE INDEX IF NOT EXISTS idx_iam_sessions_previous_refresh
    ON iam_sessions (previous_refresh_hash)
    WHERE previous_refresh_hash IS NOT NULL;";

/// Constructs an explicit [`Migration`] creating all SQLite IAM identity tables and indexes at
/// the caller-chosen `version`.
#[must_use]
pub const fn iam_schema_migration(version: i64) -> Migration {
    Migration::new(version, "create_iam_tables", IAM_SCHEMA_DDL)
}

/// Explicitly executes [`IAM_SCHEMA_DDL`] inside `tx`.
pub fn ensure_iam_tables(tx: &Transaction<'_>) -> Result<(), SqliteError> {
    tx.execute_batch(IAM_SCHEMA_DDL)?;
    Ok(())
}

/// Parameters for persisting a new opaque IAM session inside a SQLite transaction.
///
/// Token hashes are redacted from [`fmt::Debug`] output.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NewSqliteSession<'a> {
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

impl fmt::Debug for NewSqliteSession<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewSqliteSession")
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

/// Persisted outcome of [`SqliteIamStore::rotate_refresh_token_hash`] / [`rotate_refresh_token_hash`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqliteRefreshOutcome {
    /// Active refresh token rotated; new access/refresh hashes and expiries were written in `tx`.
    Rotated {
        session_id: String,
        principal_id: PrincipalId,
        auth_version: u64,
        access_expires_at: EpochMs,
        refresh_expires_at: EpochMs,
    },
    /// Replay of a previously rotated refresh token was detected per RFC 9700 and the entire
    /// session family was marked revoked in `tx`. Callers MUST commit `tx` before rejecting the
    /// request.
    FamilyRevoked {
        session_id: String,
        principal_id: PrincipalId,
    },
}

impl SqliteIamStore {
    /// Returns explicit, idempotent SQLite DDL for `iam_accounts`, `iam_external_identities`,
    /// and `iam_sessions`.
    #[must_use]
    pub const fn identity_schema_ddl(&self) -> &'static str {
        IAM_SCHEMA_DDL
    }

    /// Creates a new active account via [`AccountRecord::create`] and inserts it into
    /// `iam_accounts`.
    pub fn create_account(
        &self,
        tx: &Transaction<'_>,
        principal_id: PrincipalId,
        kind: PrincipalKind,
        now: EpochMs,
    ) -> Result<AccountTransition, SqliteIamError> {
        let transition = AccountRecord::create(principal_id, kind, now);
        let acct = &transition.account;
        let version = u64_to_sqlite_i64(acct.version, AccountError::VersionOverflow)?;
        let auth_version = u64_to_sqlite_i64(acct.auth_version, AccountError::VersionOverflow)?;

        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO iam_accounts \
                 (principal_id, principal_kind, status, version, auth_version, \
                  revocation_watermark_ms, created_at_ms, updated_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )
            .map_err(SqliteError::from)?;

        match stmt.execute(params![
            acct.principal_id.as_str(),
            acct.kind.as_str(),
            acct.status.as_str(),
            version,
            auth_version,
            acct.revocation_watermark.map(EpochMs::as_millis),
            acct.created_at.as_millis(),
            acct.updated_at.as_millis(),
        ]) {
            Ok(_) => Ok(transition),
            Err(err) if is_unique_constraint(&err) => Err(SqliteIamError::AlreadyExists {
                entity: IAM_ACCOUNTS_TABLE,
            }),
            Err(err) => Err(SqliteError::from(err).into()),
        }
    }

    /// Loads and strictly decodes an [`AccountRecord`] by `principal_id`.
    pub fn load_account(
        &self,
        conn: &Connection,
        principal_id: &PrincipalId,
    ) -> Result<Option<AccountRecord>, SqliteIamError> {
        let mut stmt = conn
            .prepare_cached(
                "SELECT principal_id, principal_kind, status, version, auth_version, \
                        revocation_watermark_ms, created_at_ms, updated_at_ms \
                 FROM iam_accounts \
                 WHERE principal_id = ?1",
            )
            .map_err(SqliteError::from)?;

        let mut rows = stmt
            .query(params![principal_id.as_str()])
            .map_err(SqliteError::from)?;

        let Some(row) = rows.next().map_err(SqliteError::from)? else {
            return Ok(None);
        };

        let account = decode_account_row(row, 0)?;
        Ok(Some(account))
    }

    /// Transitions an account's [`AccountStatus`] with optimistic concurrency (`expected_version`)
    /// via [`AccountRecord::set_status`].
    pub fn update_account_status(
        &self,
        tx: &Transaction<'_>,
        principal_id: &PrincipalId,
        expected_version: u64,
        next: AccountStatus,
        now: EpochMs,
    ) -> Result<AccountTransition, SqliteIamError> {
        let current = self
            .load_account(tx, principal_id)?
            .ok_or(SqliteIamError::NotFound {
                entity: IAM_ACCOUNTS_TABLE,
            })?;
        let transition = current.set_status(expected_version, next, now)?;
        persist_account_transition(self, tx, principal_id, expected_version, &transition, now)?;
        Ok(transition)
    }

    /// Invalidates all existing credentials and sessions for an account with optimistic
    /// concurrency (`expected_version`) via [`AccountRecord::invalidate_credentials`].
    pub fn invalidate_account_credentials(
        &self,
        tx: &Transaction<'_>,
        principal_id: &PrincipalId,
        expected_version: u64,
        now: EpochMs,
    ) -> Result<AccountTransition, SqliteIamError> {
        let current = self
            .load_account(tx, principal_id)?
            .ok_or(SqliteIamError::NotFound {
                entity: IAM_ACCOUNTS_TABLE,
            })?;
        let transition = current.invalidate_credentials(expected_version, now)?;
        persist_account_transition(self, tx, principal_id, expected_version, &transition, now)?;
        Ok(transition)
    }

    /// Binds a validated [`ExternalIdentityLink`] to an existing local account in
    /// `iam_external_identities`.
    pub fn bind_external_identity(
        &self,
        tx: &Transaction<'_>,
        link: &ExternalIdentityLink,
        principal_id: &PrincipalId,
        now: EpochMs,
    ) -> Result<(), SqliteIamError> {
        let _ = self
            .load_account(tx, principal_id)?
            .ok_or(SqliteIamError::NotFound {
                entity: IAM_ACCOUNTS_TABLE,
            })?;

        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO iam_external_identities \
                 (provider, tenant_or_app, external_subject, principal_id, created_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .map_err(SqliteError::from)?;

        match stmt.execute(params![
            link.provider(),
            link.tenant_or_app(),
            link.external_subject(),
            principal_id.as_str(),
            now.as_millis(),
        ]) {
            Ok(_) => Ok(()),
            Err(err) if is_unique_constraint(&err) => Err(SqliteIamError::AlreadyExists {
                entity: IAM_EXTERNAL_IDENTITIES_TABLE,
            }),
            Err(err) => Err(SqliteError::from(err).into()),
        }
    }

    /// Resolves an [`ExternalIdentityLink`] to its bound [`PrincipalId`], if any.
    pub fn resolve_external_identity(
        &self,
        conn: &Connection,
        link: &ExternalIdentityLink,
    ) -> Result<Option<PrincipalId>, SqliteIamError> {
        let mut stmt = conn
            .prepare_cached(
                "SELECT principal_id \
                 FROM iam_external_identities \
                 WHERE provider = ?1 AND tenant_or_app = ?2 AND external_subject = ?3",
            )
            .map_err(SqliteError::from)?;

        let raw: Option<String> = stmt
            .query_row(
                params![
                    link.provider(),
                    link.tenant_or_app(),
                    link.external_subject()
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| match err {
                svrkit_sqlite::rusqlite::Error::InvalidColumnType(_, _, _)
                | svrkit_sqlite::rusqlite::Error::FromSqlConversionFailure(_, _, _) => {
                    SqliteIamError::Corrupt(corrupt_column(
                        IAM_EXTERNAL_IDENTITIES_TABLE,
                        "principal_id",
                        err,
                    ))
                }
                other => SqliteError::from(other).into(),
            })?;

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
    pub fn insert_session(
        &self,
        tx: &Transaction<'_>,
        session: &NewSqliteSession<'_>,
    ) -> Result<(), SqliteIamError> {
        if !is_valid_digest(session.session_id) {
            return Err(SqliteIamError::InvalidInput {
                field: "session_id",
            });
        }
        if !session.binding.is_valid() {
            return Err(SqliteIamError::Identity(
                IdentityRejectReason::InvalidBinding,
            ));
        }
        if !is_valid_digest(session.access_token_hash) {
            return Err(SqliteIamError::InvalidInput {
                field: "access_token_hash",
            });
        }
        if session.access_expires_at <= session.issued_at {
            return Err(SqliteIamError::InvalidInput {
                field: "access_expires_at",
            });
        }
        match (session.refresh_token_hash, session.refresh_expires_at) {
            (Some(refresh_hash), Some(refresh_expires_at)) => {
                if !is_valid_digest(refresh_hash) {
                    return Err(SqliteIamError::InvalidInput {
                        field: "refresh_token_hash",
                    });
                }
                if refresh_expires_at <= session.issued_at {
                    return Err(SqliteIamError::InvalidInput {
                        field: "refresh_expires_at",
                    });
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(SqliteIamError::InvalidInput {
                    field: "refresh_expires_at",
                });
            }
            (None, None) => {}
        }
        if let Some(abs) = session.absolute_expires_at
            && abs <= session.issued_at
        {
            return Err(SqliteIamError::InvalidInput {
                field: "absolute_expires_at",
            });
        }

        let auth_version =
            i64::try_from(session.auth_version).map_err(|_| SqliteIamError::InvalidInput {
                field: "auth_version",
            })?;

        let account =
            self.load_account(tx, session.principal_id)?
                .ok_or(SqliteIamError::NotFound {
                    entity: IAM_ACCOUNTS_TABLE,
                })?;
        account.check_session_standing(Some(session.auth_version), session.issued_at)?;

        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO iam_sessions \
                 (session_id, principal_id, issuer, application, environment, auth_version, \
                  access_token_hash, current_refresh_hash, previous_refresh_hash, \
                  issued_at_ms, access_expires_at_ms, refresh_expires_at_ms, absolute_expires_at_ms, \
                  revoked, revoked_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?10, ?11, ?12, 0, NULL)",
            )
            .map_err(SqliteError::from)?;

        match stmt.execute(params![
            session.session_id,
            session.principal_id.as_str(),
            session.binding.issuer,
            session.binding.application,
            session.binding.environment,
            auth_version,
            session.access_token_hash,
            session.refresh_token_hash,
            session.issued_at.as_millis(),
            session.access_expires_at.as_millis(),
            session.refresh_expires_at.map(EpochMs::as_millis),
            session.absolute_expires_at.map(EpochMs::as_millis),
        ]) {
            Ok(_) => Ok(()),
            Err(err) if is_unique_constraint(&err) => Err(SqliteIamError::AlreadyExists {
                entity: IAM_SESSIONS_TABLE,
            }),
            Err(err) => Err(SqliteError::from(err).into()),
        }
    }

    /// Looks up an opaque session by `access_token_hash` joined with `iam_accounts` and delegates
    /// fail-closed verification to [`evaluate_identity`].
    pub fn verify_access_token_hash(
        &self,
        conn: &Connection,
        access_token_hash: &str,
        expected_binding: IdentityBinding<'_>,
        source: PrincipalSource,
        now: EpochMs,
    ) -> Result<VerifiedIdentity, SqliteIamError> {
        if !expected_binding.is_valid() {
            return Err(SqliteIamError::Identity(
                IdentityRejectReason::InvalidBinding,
            ));
        }
        if !is_valid_digest(access_token_hash) {
            return Err(SqliteIamError::InvalidInput {
                field: "access_token_hash",
            });
        }

        let mut stmt = conn
            .prepare_cached(
                "SELECT \
                    s.session_id, s.principal_id, s.issuer, s.application, s.environment, \
                    s.auth_version, s.issued_at_ms, s.access_expires_at_ms, \
                    s.absolute_expires_at_ms, s.revoked, s.revoked_at_ms, \
                    a.principal_id, a.principal_kind, a.status, a.version, a.auth_version, \
                    a.revocation_watermark_ms, a.created_at_ms, a.updated_at_ms \
                 FROM iam_sessions s \
                 LEFT JOIN iam_accounts a ON a.principal_id = s.principal_id \
                 WHERE s.access_token_hash = ?1",
            )
            .map_err(SqliteError::from)?;

        let mut rows = stmt
            .query(params![access_token_hash])
            .map_err(SqliteError::from)?;

        let Some(row) = rows.next().map_err(SqliteError::from)? else {
            return Err(SqliteIamError::Identity(IdentityRejectReason::Session(
                SessionRejectReason::Unrecognized,
            )));
        };

        let session_id = decode_non_empty_text(row, 0, IAM_SESSIONS_TABLE, "session_id")?;
        let session_principal_id = decode_principal_id(row, 1, IAM_SESSIONS_TABLE, "principal_id")?;
        let issuer: String = row
            .get(2)
            .map_err(|err| corrupt_column(IAM_SESSIONS_TABLE, "issuer", err))?;
        let application: String = row
            .get(3)
            .map_err(|err| corrupt_column(IAM_SESSIONS_TABLE, "application", err))?;
        let environment: String = row
            .get(4)
            .map_err(|err| corrupt_column(IAM_SESSIONS_TABLE, "environment", err))?;
        let session_auth_version = decode_u64(row, 5, IAM_SESSIONS_TABLE, "auth_version")?;
        let issued_at_ms: i64 = row
            .get(6)
            .map_err(|err| corrupt_column(IAM_SESSIONS_TABLE, "issued_at_ms", err))?;
        let access_expires_at_ms: i64 = row
            .get(7)
            .map_err(|err| corrupt_column(IAM_SESSIONS_TABLE, "access_expires_at_ms", err))?;
        let absolute_expires_at_ms: Option<i64> = row
            .get(8)
            .map_err(|err| corrupt_column(IAM_SESSIONS_TABLE, "absolute_expires_at_ms", err))?;
        let session_revoked = decode_bool_flag(row, 9, IAM_SESSIONS_TABLE, "revoked")?;
        let session_revoked_at_ms: Option<i64> = row
            .get(10)
            .map_err(|err| corrupt_column(IAM_SESSIONS_TABLE, "revoked_at_ms", err))?;

        let account = decode_joined_account_row(row, 11, &session_principal_id)?;

        let effective_revoked = session_revoked
            || session_revoked_at_ms.is_some()
            || session_auth_version != account.auth_version;
        let access_record = AccessSessionRecord::try_new(
            session_id,
            account.principal_id.as_str(),
            EpochMs::from_millis(issued_at_ms),
            EpochMs::from_millis(access_expires_at_ms),
        )
        .map_err(|err| SqliteIamError::Identity(IdentityRejectReason::Session(err)))?
        .with_subject_active(account.status.is_active())
        .with_revoked(effective_revoked)
        .with_absolute_expires_at(absolute_expires_at_ms.map(EpochMs::from_millis))
        .map_err(|err| SqliteIamError::Identity(IdentityRejectReason::Session(err)))?;
        let fact = IdentityFact::new(
            Some(&access_record),
            IdentityBinding::new(&issuer, &application, &environment),
            account.kind,
            source,
        )
        .with_revocation_watermark(account.revocation_watermark);

        Ok(evaluate_identity(&fact, expected_binding, now)?)
    }

    /// Atomically rotates an opaque refresh token inside `tx` per RFC 9700, delegating the pure
    /// rotation and replay-detection decision to [`decide_refresh_rotation`].
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors the explicit RFC 9700 rotation inputs without hidden state or clocks"
    )]
    pub fn rotate_refresh_token_hash(
        &self,
        tx: &Transaction<'_>,
        presented_refresh_hash: &str,
        next_access_hash: &str,
        next_refresh_hash: &str,
        expected_binding: IdentityBinding<'_>,
        policy: RefreshRotationPolicy,
        now: EpochMs,
    ) -> Result<SqliteRefreshOutcome, SqliteIamError> {
        if !expected_binding.is_valid() {
            return Err(SqliteIamError::Identity(
                IdentityRejectReason::InvalidBinding,
            ));
        }
        if !is_valid_digest(presented_refresh_hash) {
            return Err(SqliteIamError::InvalidInput {
                field: "presented_refresh_hash",
            });
        }
        if !is_valid_digest(next_access_hash) {
            return Err(SqliteIamError::InvalidInput {
                field: "next_access_hash",
            });
        }
        if !is_valid_digest(next_refresh_hash) || next_refresh_hash == presented_refresh_hash {
            return Err(SqliteIamError::InvalidInput {
                field: "next_refresh_hash",
            });
        }

        let loaded = load_refresh_session(tx, presented_refresh_hash)?;
        let Some(loaded) = loaded else {
            return match decide_refresh_rotation(None, presented_refresh_hash, now, &policy) {
                RefreshDecision::RejectUnauthorized { reason } => {
                    Err(SqliteIamError::Session(reason))
                }
                RefreshDecision::Rotated { .. } | RefreshDecision::RevokeFamilyAndReject { .. } => {
                    Err(SqliteIamError::Session(SessionRejectReason::Unrecognized))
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
            EpochMs::from_millis(loaded.issued_at_ms),
            EpochMs::from_millis(loaded.refresh_expires_at_ms),
        )?
        .with_subject_active(loaded.account.status.is_active())
        .with_revoked(effective_revoked)
        .with_previous_refresh_hash(loaded.previous_refresh_hash)
        .with_min_issued_at(loaded.account.revocation_watermark)
        .with_absolute_expires_at(loaded.absolute_expires_at_ms.map(EpochMs::from_millis))?;

        match decide_refresh_rotation(Some(&refresh_record), presented_refresh_hash, now, &policy) {
            RefreshDecision::Rotated {
                session_id,
                next_access_expires_at,
                next_refresh_expires_at,
                ..
            } => {
                let mut stmt = tx
                    .prepare_cached(
                        "UPDATE iam_sessions \
                         SET access_token_hash = ?1, \
                             previous_refresh_hash = current_refresh_hash, \
                             current_refresh_hash = ?2, \
                             access_expires_at_ms = ?3, \
                             refresh_expires_at_ms = ?4 \
                         WHERE session_id = ?5 AND revoked = 0",
                    )
                    .map_err(SqliteError::from)?;

                let updated = match stmt.execute(params![
                    next_access_hash,
                    next_refresh_hash,
                    next_access_expires_at.as_millis(),
                    next_refresh_expires_at.as_millis(),
                    session_id,
                ]) {
                    Ok(n) => n,
                    Err(err) if is_unique_constraint(&err) => {
                        return Err(SqliteIamError::AlreadyExists {
                            entity: IAM_SESSIONS_TABLE,
                        });
                    }
                    Err(err) => return Err(SqliteError::from(err).into()),
                };

                if updated != 1 {
                    return Err(DataIntegrityError::new(
                        IAM_SESSIONS_TABLE,
                        "session_id",
                        format!("expected 1 rotated session row, updated {updated}"),
                    )
                    .into());
                }

                Ok(SqliteRefreshOutcome::Rotated {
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
                let mut stmt = tx
                    .prepare_cached(
                        "UPDATE iam_sessions \
                         SET revoked = 1, \
                             revoked_at_ms = COALESCE(revoked_at_ms, ?1) \
                         WHERE session_id = ?2",
                    )
                    .map_err(SqliteError::from)?;
                stmt.execute(params![revoked_at.as_millis(), session_id])
                    .map_err(SqliteError::from)?;

                Ok(SqliteRefreshOutcome::FamilyRevoked {
                    session_id,
                    principal_id: loaded.account.principal_id,
                })
            }
            RefreshDecision::RejectUnauthorized { reason } => Err(SqliteIamError::Session(reason)),
        }
    }

    /// Revokes a single active session idempotently inside `tx`, preserving any earlier
    /// `revoked_at_ms`.
    pub fn revoke_session(
        &self,
        tx: &Transaction<'_>,
        session_id: &str,
        now: EpochMs,
    ) -> Result<bool, SqliteIamError> {
        if !is_valid_digest(session_id) {
            return Err(SqliteIamError::InvalidInput {
                field: "session_id",
            });
        }

        let mut stmt = tx
            .prepare_cached(
                "UPDATE iam_sessions \
                 SET revoked = 1, \
                     revoked_at_ms = COALESCE(revoked_at_ms, ?1) \
                 WHERE session_id = ?2 AND revoked = 0",
            )
            .map_err(SqliteError::from)?;

        let updated = stmt
            .execute(params![now.as_millis(), session_id])
            .map_err(SqliteError::from)?;
        Ok(updated > 0)
    }

    /// Revokes all active sessions belonging to `principal_id` idempotently inside `tx`,
    /// preserving any earlier `revoked_at_ms`.
    pub fn revoke_all_account_sessions(
        &self,
        tx: &Transaction<'_>,
        principal_id: &PrincipalId,
        now: EpochMs,
    ) -> Result<usize, SqliteIamError> {
        let mut stmt = tx
            .prepare_cached(
                "UPDATE iam_sessions \
                 SET revoked = 1, \
                     revoked_at_ms = COALESCE(revoked_at_ms, ?1) \
                 WHERE principal_id = ?2 AND revoked = 0",
            )
            .map_err(SqliteError::from)?;

        let updated = stmt
            .execute(params![now.as_millis(), principal_id.as_str()])
            .map_err(SqliteError::from)?;
        Ok(updated)
    }
}

/// Creates a new active account via [`AccountRecord::create`] and inserts it into `iam_accounts`.
pub fn create_account(
    tx: &Transaction<'_>,
    principal_id: PrincipalId,
    kind: PrincipalKind,
    now: EpochMs,
) -> Result<AccountTransition, SqliteIamError> {
    SqliteIamStore::new().create_account(tx, principal_id, kind, now)
}

/// Loads and strictly decodes an [`AccountRecord`] by `principal_id`.
pub fn load_account(
    conn: &Connection,
    principal_id: &PrincipalId,
) -> Result<Option<AccountRecord>, SqliteIamError> {
    SqliteIamStore::new().load_account(conn, principal_id)
}

/// Transitions an account's [`AccountStatus`] with optimistic concurrency (`expected_version`) via
/// [`AccountRecord::set_status`].
pub fn update_account_status(
    tx: &Transaction<'_>,
    principal_id: &PrincipalId,
    expected_version: u64,
    next: AccountStatus,
    now: EpochMs,
) -> Result<AccountTransition, SqliteIamError> {
    SqliteIamStore::new().update_account_status(tx, principal_id, expected_version, next, now)
}

/// Invalidates all existing credentials and sessions for an account with optimistic concurrency
/// (`expected_version`) via [`AccountRecord::invalidate_credentials`].
pub fn invalidate_account_credentials(
    tx: &Transaction<'_>,
    principal_id: &PrincipalId,
    expected_version: u64,
    now: EpochMs,
) -> Result<AccountTransition, SqliteIamError> {
    SqliteIamStore::new().invalidate_account_credentials(tx, principal_id, expected_version, now)
}

/// Binds a validated [`ExternalIdentityLink`] to an existing local account in
/// `iam_external_identities`.
pub fn bind_external_identity(
    tx: &Transaction<'_>,
    link: &ExternalIdentityLink,
    principal_id: &PrincipalId,
    now: EpochMs,
) -> Result<(), SqliteIamError> {
    SqliteIamStore::new().bind_external_identity(tx, link, principal_id, now)
}

/// Resolves an [`ExternalIdentityLink`] to its bound [`PrincipalId`], if any.
pub fn resolve_external_identity(
    conn: &Connection,
    link: &ExternalIdentityLink,
) -> Result<Option<PrincipalId>, SqliteIamError> {
    SqliteIamStore::new().resolve_external_identity(conn, link)
}

/// Validates and persists a new opaque session in `iam_sessions`.
pub fn insert_session(
    tx: &Transaction<'_>,
    session: &NewSqliteSession<'_>,
) -> Result<(), SqliteIamError> {
    SqliteIamStore::new().insert_session(tx, session)
}

/// Looks up an opaque session by `access_token_hash` joined with `iam_accounts` and delegates
/// fail-closed verification to [`evaluate_identity`].
pub fn verify_access_token_hash(
    conn: &Connection,
    access_token_hash: &str,
    expected_binding: IdentityBinding<'_>,
    source: PrincipalSource,
    now: EpochMs,
) -> Result<VerifiedIdentity, SqliteIamError> {
    SqliteIamStore::new().verify_access_token_hash(
        conn,
        access_token_hash,
        expected_binding,
        source,
        now,
    )
}

/// Atomically rotates an opaque refresh token inside `tx` per RFC 9700, delegating the pure
/// rotation and replay-detection decision to [`decide_refresh_rotation`].
pub fn rotate_refresh_token_hash(
    tx: &Transaction<'_>,
    presented_refresh_hash: &str,
    next_access_hash: &str,
    next_refresh_hash: &str,
    expected_binding: IdentityBinding<'_>,
    policy: RefreshRotationPolicy,
    now: EpochMs,
) -> Result<SqliteRefreshOutcome, SqliteIamError> {
    SqliteIamStore::new().rotate_refresh_token_hash(
        tx,
        presented_refresh_hash,
        next_access_hash,
        next_refresh_hash,
        expected_binding,
        policy,
        now,
    )
}

/// Revokes a single active session idempotently inside `tx`, preserving any earlier
/// `revoked_at_ms`.
pub fn revoke_session(
    tx: &Transaction<'_>,
    session_id: &str,
    now: EpochMs,
) -> Result<bool, SqliteIamError> {
    SqliteIamStore::new().revoke_session(tx, session_id, now)
}

/// Revokes all active sessions belonging to `principal_id` idempotently inside `tx`, preserving
/// any earlier `revoked_at_ms`.
pub fn revoke_all_account_sessions(
    tx: &Transaction<'_>,
    principal_id: &PrincipalId,
    now: EpochMs,
) -> Result<usize, SqliteIamError> {
    SqliteIamStore::new().revoke_all_account_sessions(tx, principal_id, now)
}

struct LoadedRefreshSession {
    session_id: String,
    issuer: String,
    application: String,
    environment: String,
    auth_version: u64,
    current_refresh_hash: String,
    previous_refresh_hash: Option<String>,
    issued_at_ms: i64,
    refresh_expires_at_ms: i64,
    absolute_expires_at_ms: Option<i64>,
    revoked: bool,
    account: AccountRecord,
}

fn load_refresh_session(
    tx: &Transaction<'_>,
    presented_refresh_hash: &str,
) -> Result<Option<LoadedRefreshSession>, SqliteIamError> {
    let mut stmt = tx
        .prepare_cached(
            "SELECT \
                s.session_id, s.principal_id, s.issuer, s.application, s.environment, \
                s.auth_version, s.current_refresh_hash, s.previous_refresh_hash, \
                s.issued_at_ms, s.refresh_expires_at_ms, s.absolute_expires_at_ms, s.revoked, \
                a.principal_id, a.principal_kind, a.status, a.version, a.auth_version, \
                a.revocation_watermark_ms, a.created_at_ms, a.updated_at_ms \
             FROM iam_sessions s \
             LEFT JOIN iam_accounts a ON a.principal_id = s.principal_id \
             WHERE s.current_refresh_hash = ?1 OR s.previous_refresh_hash = ?1",
        )
        .map_err(SqliteError::from)?;

    let mut rows = stmt
        .query(params![presented_refresh_hash])
        .map_err(SqliteError::from)?;

    let Some(row) = rows.next().map_err(SqliteError::from)? else {
        return Ok(None);
    };

    let session_id = decode_non_empty_text(row, 0, IAM_SESSIONS_TABLE, "session_id")?;
    let session_principal_id = decode_principal_id(row, 1, IAM_SESSIONS_TABLE, "principal_id")?;
    let issuer: String = row
        .get(2)
        .map_err(|err| corrupt_column(IAM_SESSIONS_TABLE, "issuer", err))?;
    let application: String = row
        .get(3)
        .map_err(|err| corrupt_column(IAM_SESSIONS_TABLE, "application", err))?;
    let environment: String = row
        .get(4)
        .map_err(|err| corrupt_column(IAM_SESSIONS_TABLE, "environment", err))?;
    let auth_version = decode_u64(row, 5, IAM_SESSIONS_TABLE, "auth_version")?;
    let current_refresh_hash: Option<String> = row
        .get(6)
        .map_err(|err| corrupt_column(IAM_SESSIONS_TABLE, "current_refresh_hash", err))?;
    let current_refresh_hash = current_refresh_hash
        .filter(|h| is_valid_digest(h))
        .ok_or_else(|| {
            DataIntegrityError::new(
                IAM_SESSIONS_TABLE,
                "current_refresh_hash",
                "refresh session row has missing or invalid current_refresh_hash",
            )
        })?;
    let previous_refresh_hash: Option<String> = row
        .get(7)
        .map_err(|err| corrupt_column(IAM_SESSIONS_TABLE, "previous_refresh_hash", err))?;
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
    let issued_at_ms: i64 = row
        .get(8)
        .map_err(|err| corrupt_column(IAM_SESSIONS_TABLE, "issued_at_ms", err))?;
    let refresh_expires_at_ms: Option<i64> = row
        .get(9)
        .map_err(|err| corrupt_column(IAM_SESSIONS_TABLE, "refresh_expires_at_ms", err))?;
    let refresh_expires_at_ms = refresh_expires_at_ms.ok_or_else(|| {
        DataIntegrityError::new(
            IAM_SESSIONS_TABLE,
            "refresh_expires_at_ms",
            "refresh session row is missing refresh_expires_at_ms",
        )
    })?;
    let absolute_expires_at_ms: Option<i64> = row
        .get(10)
        .map_err(|err| corrupt_column(IAM_SESSIONS_TABLE, "absolute_expires_at_ms", err))?;
    let revoked = decode_bool_flag(row, 11, IAM_SESSIONS_TABLE, "revoked")?;
    let account = decode_joined_account_row(row, 12, &session_principal_id)?;

    if rows.next().map_err(SqliteError::from)?.is_some() {
        return Err(DataIntegrityError::new(
            IAM_SESSIONS_TABLE,
            "current_refresh_hash",
            "refresh token hash ambiguously matched multiple session rows",
        )
        .into());
    }

    Ok(Some(LoadedRefreshSession {
        session_id,
        issuer,
        application,
        environment,
        auth_version,
        current_refresh_hash,
        previous_refresh_hash,
        issued_at_ms,
        refresh_expires_at_ms,
        absolute_expires_at_ms,
        revoked,
        account,
    }))
}

fn persist_account_transition(
    store: &SqliteIamStore,
    tx: &Transaction<'_>,
    principal_id: &PrincipalId,
    expected_version: u64,
    transition: &AccountTransition,
    now: EpochMs,
) -> Result<(), SqliteIamError> {
    let acct = &transition.account;
    let next_version = u64_to_sqlite_i64(acct.version, AccountError::VersionOverflow)?;
    let next_auth_version = u64_to_sqlite_i64(acct.auth_version, AccountError::VersionOverflow)?;
    let expected_version_i64 = u64_to_sqlite_i64(expected_version, AccountError::VersionOverflow)?;

    let mut stmt = tx
        .prepare_cached(
            "UPDATE iam_accounts \
             SET status = ?1, \
                 version = ?2, \
                 auth_version = ?3, \
                 revocation_watermark_ms = ?4, \
                 updated_at_ms = ?5 \
             WHERE principal_id = ?6 AND version = ?7",
        )
        .map_err(SqliteError::from)?;

    let updated = stmt
        .execute(params![
            acct.status.as_str(),
            next_version,
            next_auth_version,
            acct.revocation_watermark.map(EpochMs::as_millis),
            acct.updated_at.as_millis(),
            principal_id.as_str(),
            expected_version_i64,
        ])
        .map_err(SqliteError::from)?;

    if updated != 1 {
        let actual = store
            .load_account(tx, principal_id)?
            .map_or(0, |a| a.version);
        return Err(SqliteIamError::Account(AccountError::VersionConflict {
            expected: expected_version,
            actual,
        }));
    }

    if transition.invalidate_sessions {
        let _ = store.revoke_all_account_sessions(tx, principal_id, now)?;
    }

    Ok(())
}

fn decode_joined_account_row(
    row: &Row<'_>,
    offset: usize,
    expected_principal_id: &PrincipalId,
) -> Result<AccountRecord, SqliteIamError> {
    let joined_id: Option<String> = row
        .get(offset)
        .map_err(|err| corrupt_column(IAM_ACCOUNTS_TABLE, "principal_id", err))?;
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

fn decode_account_row(row: &Row<'_>, offset: usize) -> Result<AccountRecord, SqliteIamError> {
    let principal_id = decode_principal_id(row, offset, IAM_ACCOUNTS_TABLE, "principal_id")?;

    let kind_raw: String = row
        .get(offset + 1)
        .map_err(|err| corrupt_column(IAM_ACCOUNTS_TABLE, "principal_kind", err))?;
    let kind = PrincipalKind::parse(&kind_raw).ok_or_else(|| {
        DataIntegrityError::new(
            IAM_ACCOUNTS_TABLE,
            "principal_kind",
            format!("unrecognized principal_kind `{kind_raw}`"),
        )
    })?;

    let status_raw: String = row
        .get(offset + 2)
        .map_err(|err| corrupt_column(IAM_ACCOUNTS_TABLE, "status", err))?;
    let status = AccountStatus::parse(&status_raw).ok_or_else(|| {
        DataIntegrityError::new(
            IAM_ACCOUNTS_TABLE,
            "status",
            format!("unrecognized account status `{status_raw}`"),
        )
    })?;

    let version = decode_u64(row, offset + 3, IAM_ACCOUNTS_TABLE, "version")?;
    let auth_version = decode_u64(row, offset + 4, IAM_ACCOUNTS_TABLE, "auth_version")?;
    let revocation_watermark_ms: Option<i64> = row
        .get(offset + 5)
        .map_err(|err| corrupt_column(IAM_ACCOUNTS_TABLE, "revocation_watermark_ms", err))?;
    let created_at_ms: i64 = row
        .get(offset + 6)
        .map_err(|err| corrupt_column(IAM_ACCOUNTS_TABLE, "created_at_ms", err))?;
    let updated_at_ms: i64 = row
        .get(offset + 7)
        .map_err(|err| corrupt_column(IAM_ACCOUNTS_TABLE, "updated_at_ms", err))?;

    Ok(AccountRecord {
        principal_id,
        kind,
        status,
        version,
        auth_version,
        revocation_watermark: revocation_watermark_ms.map(EpochMs::from_millis),
        created_at: EpochMs::from_millis(created_at_ms),
        updated_at: EpochMs::from_millis(updated_at_ms),
    })
}

fn decode_principal_id(
    row: &Row<'_>,
    idx: usize,
    entity: &'static str,
    field: &'static str,
) -> Result<PrincipalId, SqliteIamError> {
    let raw: String = row
        .get(idx)
        .map_err(|err| corrupt_column(entity, field, err))?;
    PrincipalId::parse(&raw).map_err(|err| {
        DataIntegrityError::with_source(entity, field, "stored principal_id is invalid", err).into()
    })
}

fn decode_non_empty_text(
    row: &Row<'_>,
    idx: usize,
    entity: &'static str,
    field: &'static str,
) -> Result<String, SqliteIamError> {
    let raw: String = row
        .get(idx)
        .map_err(|err| corrupt_column(entity, field, err))?;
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
    row: &Row<'_>,
    idx: usize,
    entity: &'static str,
    field: &'static str,
) -> Result<u64, SqliteIamError> {
    let raw: i64 = row
        .get(idx)
        .map_err(|err| corrupt_column(entity, field, err))?;
    u64::try_from(raw).map_err(|_| {
        DataIntegrityError::new(
            entity,
            field,
            format!("stored `{field}` value {raw} must be non-negative"),
        )
        .into()
    })
}

fn u64_to_sqlite_i64(value: u64, overflow_err: AccountError) -> Result<i64, SqliteIamError> {
    i64::try_from(value).map_err(|_| SqliteIamError::Account(overflow_err))
}
