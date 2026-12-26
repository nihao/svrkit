//! Account lifecycle, external identity link, and RFC 9700 opaque session persistence
//! enforcing canonical `iam_accounts -> iam_sessions (ORDER BY session_id ASC)` row lock ordering.

use std::fmt;

use sqlx::{PgExecutor, Postgres, Transaction};
use svrkit_auth::{
    RefreshDecision, RefreshRotationPolicy, SessionRejectReason, decide_refresh_rotation,
};
use svrkit_core::{DataIntegrityError, EpochMs};
use svrkit_iam::account::{
    AccountError, AccountRecord, AccountStatus, AccountTransition, ExternalIdentityLink,
};
use svrkit_iam::identity::{
    IdentityBinding, IdentityFact, IdentityRejectReason, VerifiedIdentity, evaluate_identity,
};
use svrkit_iam::{PrincipalId, PrincipalKind, PrincipalSource};

use super::codec::{
    AccessSessionDbRow, AccountDbRow, RefreshSessionOnlyDbRow, decode_account_row,
    decode_principal_id, decode_refresh_session_row, evaluate_decoded_access_row, u64_to_pg_bigint,
};
use super::{
    ACCOUNTS_TABLE_NAME, EXTERNAL_IDENTITIES_TABLE_NAME, PgIamError, PgIamStore,
    SESSIONS_TABLE_NAME, SQLSTATE_FOREIGN_KEY_VIOLATION, SQLSTATE_UNIQUE_VIOLATION, is_sqlstate,
    is_valid_token, quoted_table,
};

/// Parameters for inserting a new persisted opaque session (using pre-hashed token digests).
///
/// Token digests are redacted in [`fmt::Debug`] output.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NewPgSession<'a> {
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

impl fmt::Debug for NewPgSession<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewPgSession")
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

/// Outcome of an atomic RFC 9700 refresh-token rotation in PostgreSQL.
///
/// When [`PgRefreshOutcome::FamilyRevoked`] is returned, the session family has been marked
/// revoked inside `tx`; the caller **MUST commit** `tx` before rejecting the client so the
/// replay revocation is durably persisted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgRefreshOutcome {
    /// Active refresh token rotated; stored hashes and expirations were updated in `tx`.
    Rotated {
        session_id: String,
        principal_id: PrincipalId,
        principal_kind: PrincipalKind,
        access_expires_at: EpochMs,
        refresh_expires_at: EpochMs,
    },
    /// Replay of a previously rotated refresh token was detected (RFC 9700); the entire session
    /// family was revoked inside `tx`. Commit `tx` before returning an unauthorized error.
    FamilyRevoked {
        session_id: String,
        principal_id: PrincipalId,
        revoked_at: EpochMs,
        reason: SessionRejectReason,
    },
}

impl PgIamStore {
    /// Creates a new active account via [`AccountRecord::create`] inside `tx`.
    ///
    /// Maps unique constraint violation (`23505`) to [`PgIamError::AlreadyExists`].
    pub async fn create_account(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        principal_id: PrincipalId,
        kind: PrincipalKind,
        now: EpochMs,
    ) -> Result<AccountTransition, PgIamError> {
        let transition = AccountRecord::create(principal_id, kind, now);
        let acct = &transition.account;
        let version = u64_to_pg_bigint(acct.version)?;
        let auth_version = u64_to_pg_bigint(acct.auth_version)?;

        let accounts = quoted_table(&self.accounts_table);
        let sql = format!(
            "INSERT INTO {accounts} \
             (principal_id, principal_kind, status, version, auth_version, \
              revocation_watermark_ms, created_at_ms, updated_at_ms) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"
        );
        let rows = sqlx::query(&sql)
            .bind(acct.principal_id.as_str())
            .bind(acct.kind.as_str())
            .bind(acct.status.as_str())
            .bind(version)
            .bind(auth_version)
            .bind(acct.revocation_watermark.map(EpochMs::as_millis))
            .bind(acct.created_at.as_millis())
            .bind(acct.updated_at.as_millis())
            .execute(&mut **tx)
            .await
            .map_err(|err| {
                if is_sqlstate(&err, SQLSTATE_UNIQUE_VIOLATION) {
                    PgIamError::AlreadyExists { entity: "account" }
                } else {
                    PgIamError::Database(err)
                }
            })?
            .rows_affected();

        if rows != 1 {
            return Err(PgIamError::Corrupt(DataIntegrityError::row_count(
                ACCOUNTS_TABLE_NAME,
                1,
                rows,
            )));
        }

        Ok(transition)
    }

    /// Loads an account by [`PrincipalId`], failing closed with [`PgIamError::Corrupt`] if any
    /// stored column violates domain invariants.
    pub async fn load_account<'e, E: PgExecutor<'e>>(
        &self,
        executor: E,
        principal_id: &PrincipalId,
    ) -> Result<Option<AccountRecord>, PgIamError> {
        let accounts = quoted_table(&self.accounts_table);
        let sql = format!(
            "SELECT principal_id, principal_kind, status, version, auth_version, \
                    revocation_watermark_ms, created_at_ms, updated_at_ms \
             FROM {accounts} \
             WHERE principal_id = $1"
        );
        let row: Option<AccountDbRow> = sqlx::query_as(&sql)
            .bind(principal_id.as_str())
            .fetch_optional(executor)
            .await?;
        row.map(decode_account_row).transpose()
    }

    /// Updates an account's lifecycle status with `FOR UPDATE` row locking and optimistic CAS.
    ///
    /// Delegates transition rules to [`AccountRecord::set_status`] and, when
    /// `transition.invalidate_sessions` is `true`, revokes all active sessions for the account
    /// within the same transaction in deterministic `session_id ASC` order.
    pub async fn update_account_status(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        principal_id: &PrincipalId,
        expected_version: u64,
        next: AccountStatus,
        now: EpochMs,
    ) -> Result<AccountTransition, PgIamError> {
        let current = self.lock_account_for_update(tx, principal_id).await?;
        let transition = current.set_status(expected_version, next, now)?;
        self.apply_account_transition(tx, &current, &transition, expected_version, now)
            .await?;
        Ok(transition)
    }

    /// Invalidates all credentials and sessions for an account with `FOR UPDATE` row locking and
    /// optimistic CAS.
    ///
    /// Delegates transition rules to [`AccountRecord::invalidate_credentials`] and revokes all
    /// active sessions for the account within the same transaction in deterministic `session_id ASC`
    /// order.
    pub async fn invalidate_account_credentials(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        principal_id: &PrincipalId,
        expected_version: u64,
        now: EpochMs,
    ) -> Result<AccountTransition, PgIamError> {
        let current = self.lock_account_for_update(tx, principal_id).await?;
        let transition = current.invalidate_credentials(expected_version, now)?;
        self.apply_account_transition(tx, &current, &transition, expected_version, now)
            .await?;
        Ok(transition)
    }

    /// Binds an [`ExternalIdentityLink`] to an existing account inside `tx`.
    ///
    /// Maps unique violation (`23505`) to [`PgIamError::AlreadyExists`] and foreign-key violation
    /// (`23503`) to [`PgIamError::NotFound`].
    pub async fn bind_external_identity(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        link: &ExternalIdentityLink,
        principal_id: &PrincipalId,
        now: EpochMs,
    ) -> Result<(), PgIamError> {
        let ext = quoted_table(&self.external_identities_table);
        let sql = format!(
            "INSERT INTO {ext} \
             (provider, tenant_or_app, external_subject, principal_id, created_at_ms) \
             VALUES ($1, $2, $3, $4, $5)"
        );
        let rows = sqlx::query(&sql)
            .bind(link.provider())
            .bind(link.tenant_or_app())
            .bind(link.external_subject())
            .bind(principal_id.as_str())
            .bind(now.as_millis())
            .execute(&mut **tx)
            .await
            .map_err(|err| {
                if is_sqlstate(&err, SQLSTATE_UNIQUE_VIOLATION) {
                    PgIamError::AlreadyExists {
                        entity: "external_identity",
                    }
                } else if is_sqlstate(&err, SQLSTATE_FOREIGN_KEY_VIOLATION) {
                    PgIamError::NotFound { entity: "account" }
                } else {
                    PgIamError::Database(err)
                }
            })?
            .rows_affected();

        if rows != 1 {
            return Err(PgIamError::Corrupt(DataIntegrityError::row_count(
                EXTERNAL_IDENTITIES_TABLE_NAME,
                1,
                rows,
            )));
        }

        Ok(())
    }

    /// Resolves an [`ExternalIdentityLink`] to its bound [`PrincipalId`].
    pub async fn resolve_external_identity<'e, E: PgExecutor<'e>>(
        &self,
        executor: E,
        link: &ExternalIdentityLink,
    ) -> Result<Option<PrincipalId>, PgIamError> {
        let ext = quoted_table(&self.external_identities_table);
        let sql = format!(
            "SELECT principal_id \
             FROM {ext} \
             WHERE provider = $1 AND tenant_or_app = $2 AND external_subject = $3"
        );
        let raw: Option<String> = sqlx::query_scalar(&sql)
            .bind(link.provider())
            .bind(link.tenant_or_app())
            .bind(link.external_subject())
            .fetch_optional(executor)
            .await?;

        raw.map(|value| decode_principal_id(EXTERNAL_IDENTITIES_TABLE_NAME, &value))
            .transpose()
    }

    /// Persists a new opaque session using caller-hashed access and optional refresh digests.
    ///
    /// Acquires a `FOR SHARE` row lock on `iam_accounts` inside `tx` and verifies active standing,
    /// `auth_version`, and `revocation_watermark` via [`AccountRecord::check_session_standing`]
    /// before inserting so disabled/revoked accounts can never be issued new sessions.
    pub async fn insert_session(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        session: &NewPgSession<'_>,
    ) -> Result<(), PgIamError> {
        validate_new_session(session)?;
        let auth_version =
            u64_to_pg_bigint(session.auth_version).map_err(|_| PgIamError::InvalidInput {
                field: "auth_version",
            })?;

        // Canonical lock order (`iam_accounts` first): prevents concurrent disable/invalidation
        // TOCTOU and blocks issuing sessions to disabled, suspended, or stale-version accounts.
        let account = self
            .lock_account_for_share(tx, session.principal_id)
            .await?;
        account.check_session_standing(Some(session.auth_version), session.issued_at)?;

        let sessions = quoted_table(&self.sessions_table);
        let sql = format!(
            "INSERT INTO {sessions} \
             (session_id, principal_id, issuer, application, environment, auth_version, \
              access_token_hash, current_refresh_hash, previous_refresh_hash, \
              issued_at_ms, access_expires_at_ms, refresh_expires_at_ms, \
              absolute_expires_at_ms, revoked, revoked_at_ms) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL, $9, $10, $11, $12, false, NULL)"
        );
        let rows = sqlx::query(&sql)
            .bind(session.session_id)
            .bind(session.principal_id.as_str())
            .bind(session.binding.issuer)
            .bind(session.binding.application)
            .bind(session.binding.environment)
            .bind(auth_version)
            .bind(session.access_token_hash)
            .bind(session.refresh_token_hash)
            .bind(session.issued_at.as_millis())
            .bind(session.access_expires_at.as_millis())
            .bind(session.refresh_expires_at.map(EpochMs::as_millis))
            .bind(session.absolute_expires_at.map(EpochMs::as_millis))
            .execute(&mut **tx)
            .await
            .map_err(|err| {
                if is_sqlstate(&err, SQLSTATE_UNIQUE_VIOLATION) {
                    PgIamError::AlreadyExists { entity: "session" }
                } else if is_sqlstate(&err, SQLSTATE_FOREIGN_KEY_VIOLATION) {
                    PgIamError::NotFound { entity: "account" }
                } else {
                    PgIamError::Database(err)
                }
            })?
            .rows_affected();

        if rows != 1 {
            return Err(PgIamError::Corrupt(DataIntegrityError::row_count(
                SESSIONS_TABLE_NAME,
                1,
                rows,
            )));
        }

        Ok(())
    }

    /// Verifies a presented access token digest against persisted session + account state,
    /// delegating binding and lifecycle checks to [`evaluate_identity`].
    ///
    /// Uses a `LEFT JOIN` so orphaned session rows fail closed with [`PgIamError::Corrupt`].
    pub async fn verify_access_token_hash<'e, E: PgExecutor<'e>>(
        &self,
        executor: E,
        access_token_hash: &str,
        expected_binding: IdentityBinding<'_>,
        source: PrincipalSource,
        now: EpochMs,
    ) -> Result<VerifiedIdentity, PgIamError> {
        if !expected_binding.is_valid() {
            return Err(PgIamError::Identity(IdentityRejectReason::InvalidBinding));
        }
        if !is_valid_token(access_token_hash) {
            return Err(PgIamError::Identity(IdentityRejectReason::Session(
                SessionRejectReason::Unrecognized,
            )));
        }

        let sessions = quoted_table(&self.sessions_table);
        let accounts = quoted_table(&self.accounts_table);
        let sql = format!(
            "SELECT \
                s.session_id, \
                s.principal_id, \
                s.issuer, \
                s.application, \
                s.environment, \
                s.auth_version AS session_auth_version, \
                s.issued_at_ms, \
                s.access_expires_at_ms, \
                s.absolute_expires_at_ms, \
                s.revoked, \
                s.revoked_at_ms, \
                a.principal_id AS account_principal_id, \
                a.principal_kind, \
                a.status, \
                a.version AS account_version, \
                a.auth_version AS account_auth_version, \
                a.revocation_watermark_ms, \
                a.created_at_ms, \
                a.updated_at_ms \
             FROM {sessions} s \
             LEFT JOIN {accounts} a ON a.principal_id = s.principal_id \
             WHERE s.access_token_hash = $1"
        );
        let row: Option<AccessSessionDbRow> = sqlx::query_as(&sql)
            .bind(access_token_hash)
            .fetch_optional(executor)
            .await?;

        let Some(row) = row else {
            let fact = IdentityFact {
                session: None,
                binding: expected_binding,
                principal_kind: PrincipalKind::User,
                source,
                revocation_watermark: None,
            };
            return evaluate_identity(&fact, expected_binding, now).map_err(PgIamError::Identity);
        };

        evaluate_decoded_access_row(row, expected_binding, source, now)
    }

    /// Atomically locks the owning account (`FOR SHARE`) and matching session row (`FOR UPDATE`)
    /// in canonical `iam_accounts -> iam_sessions` order, evaluates RFC 9700 rotation and replay
    /// rules via [`decide_refresh_rotation`], and persists either rotated token hashes or
    /// idempotent family-wide revocation within `tx`.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors the explicit RFC 9700 rotation inputs without hidden state or clocks"
    )]
    pub async fn rotate_refresh_token_hash(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        presented_refresh_hash: &str,
        next_access_hash: &str,
        next_refresh_hash: &str,
        expected_binding: IdentityBinding<'_>,
        policy: RefreshRotationPolicy,
        now: EpochMs,
    ) -> Result<PgRefreshOutcome, PgIamError> {
        if !expected_binding.is_valid() {
            return Err(PgIamError::Identity(IdentityRejectReason::InvalidBinding));
        }
        if !is_valid_token(next_access_hash) {
            return Err(PgIamError::InvalidInput {
                field: "next_access_hash",
            });
        }
        if !is_valid_token(next_refresh_hash) || next_refresh_hash == presented_refresh_hash {
            return Err(PgIamError::InvalidInput {
                field: "next_refresh_hash",
            });
        }
        if !is_valid_token(presented_refresh_hash) {
            return reject_unrecognized_refresh(now, &policy);
        }

        let sessions = quoted_table(&self.sessions_table);
        // Step 1: Unlocked candidate lookup to resolve `(session_id, principal_id)` so locks are
        // always acquired in canonical `iam_accounts -> iam_sessions` order.
        let candidate_sql = format!(
            "SELECT session_id, principal_id \
             FROM {sessions} \
             WHERE current_refresh_hash = $1 OR previous_refresh_hash = $1"
        );
        let mut candidates: Vec<(String, String)> = sqlx::query_as(&candidate_sql)
            .bind(presented_refresh_hash)
            .fetch_all(&mut **tx)
            .await?;

        if candidates.is_empty() {
            return reject_unrecognized_refresh(now, &policy);
        }
        if candidates.len() > 1 {
            return Err(PgIamError::Corrupt(DataIntegrityError::row_count(
                SESSIONS_TABLE_NAME,
                1,
                candidates.len() as u64,
            )));
        }

        let (candidate_session_id, candidate_principal_raw) = candidates.remove(0);
        if !is_valid_token(&candidate_session_id) {
            return Err(PgIamError::Corrupt(DataIntegrityError::new(
                SESSIONS_TABLE_NAME,
                "session_id",
                "stored session_id is blank or contains disallowed characters",
            )));
        }
        let candidate_principal_id =
            decode_principal_id(SESSIONS_TABLE_NAME, &candidate_principal_raw)?;

        // Step 2: Lock `iam_accounts` FIRST (`FOR SHARE`) so concurrent `update_account_status` /
        // `invalidate_account_credentials` (`FOR UPDATE`) strictly serialize without TOCTOU or
        // lock-order inversion deadlocks.
        let account = match self
            .lock_account_for_share(tx, &candidate_principal_id)
            .await
        {
            Ok(account) => account,
            Err(PgIamError::NotFound { .. }) => {
                return Err(PgIamError::Corrupt(DataIntegrityError::new(
                    SESSIONS_TABLE_NAME,
                    "principal_id",
                    "orphaned session row references missing account",
                )));
            }
            Err(err) => return Err(err),
        };

        // Step 3: Lock `iam_sessions` SECOND (`FOR UPDATE`) and re-read authoritative row state.
        let lock_session_sql = format!(
            "SELECT \
                session_id, \
                principal_id, \
                issuer, \
                application, \
                environment, \
                auth_version AS session_auth_version, \
                current_refresh_hash, \
                previous_refresh_hash, \
                issued_at_ms, \
                refresh_expires_at_ms, \
                absolute_expires_at_ms, \
                revoked, \
                revoked_at_ms \
             FROM {sessions} \
             WHERE session_id = $1 \
             FOR UPDATE"
        );
        let Some(locked_session): Option<RefreshSessionOnlyDbRow> =
            sqlx::query_as(&lock_session_sql)
                .bind(&candidate_session_id)
                .fetch_optional(&mut **tx)
                .await?
        else {
            return reject_unrecognized_refresh(now, &policy);
        };

        if locked_session.principal_id != account.principal_id.as_str() {
            return Err(PgIamError::Corrupt(DataIntegrityError::new(
                SESSIONS_TABLE_NAME,
                "principal_id",
                "locked session principal_id diverged from account",
            )));
        }

        let (refresh_record, presented_binding) =
            decode_refresh_session_row(&account, locked_session, presented_refresh_hash)?;
        presented_binding
            .verify_against(expected_binding)
            .map_err(PgIamError::Identity)?;

        match decide_refresh_rotation(
            Some(&refresh_record),
            presented_refresh_hash,
            now.as_millis(),
            &policy,
        ) {
            RefreshDecision::Rotated {
                session_id,
                next_access_expires_at_ms,
                next_refresh_expires_at_ms,
                ..
            } => {
                let update_sql = format!(
                    "UPDATE {sessions} \
                     SET access_token_hash = $1, \
                         previous_refresh_hash = current_refresh_hash, \
                         current_refresh_hash = $2, \
                         access_expires_at_ms = $3, \
                         refresh_expires_at_ms = $4 \
                     WHERE session_id = $5"
                );
                let updated = sqlx::query(&update_sql)
                    .bind(next_access_hash)
                    .bind(next_refresh_hash)
                    .bind(next_access_expires_at_ms)
                    .bind(next_refresh_expires_at_ms)
                    .bind(&session_id)
                    .execute(&mut **tx)
                    .await
                    .map_err(|err| {
                        if is_sqlstate(&err, SQLSTATE_UNIQUE_VIOLATION) {
                            PgIamError::AlreadyExists { entity: "session" }
                        } else {
                            PgIamError::Database(err)
                        }
                    })?
                    .rows_affected();

                if updated != 1 {
                    return Err(PgIamError::Corrupt(DataIntegrityError::row_count(
                        SESSIONS_TABLE_NAME,
                        1,
                        updated,
                    )));
                }

                Ok(PgRefreshOutcome::Rotated {
                    session_id,
                    principal_id: account.principal_id,
                    principal_kind: account.kind,
                    access_expires_at: EpochMs::from_millis(next_access_expires_at_ms),
                    refresh_expires_at: EpochMs::from_millis(next_refresh_expires_at_ms),
                })
            }
            RefreshDecision::RevokeFamilyAndReject {
                session_id,
                revoked_at_ms,
                reason,
                ..
            } => {
                let revoke_sql = format!(
                    "UPDATE {sessions} \
                     SET revoked = true, \
                         revoked_at_ms = COALESCE(revoked_at_ms, $1) \
                     WHERE session_id = $2"
                );
                let updated = sqlx::query(&revoke_sql)
                    .bind(revoked_at_ms)
                    .bind(&session_id)
                    .execute(&mut **tx)
                    .await?
                    .rows_affected();

                if updated != 1 {
                    return Err(PgIamError::Corrupt(DataIntegrityError::row_count(
                        SESSIONS_TABLE_NAME,
                        1,
                        updated,
                    )));
                }

                Ok(PgRefreshOutcome::FamilyRevoked {
                    session_id,
                    principal_id: account.principal_id,
                    revoked_at: EpochMs::from_millis(revoked_at_ms),
                    reason,
                })
            }
            RefreshDecision::RejectUnauthorized { reason } => Err(PgIamError::Session(reason)),
        }
    }

    /// Idempotently revokes a single active session inside `tx`, returning `true` if the session
    /// transitioned from active to revoked.
    pub async fn revoke_session(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        session_id: &str,
        now: EpochMs,
    ) -> Result<bool, PgIamError> {
        if !is_valid_token(session_id) {
            return Err(PgIamError::InvalidInput {
                field: "session_id",
            });
        }
        let sessions = quoted_table(&self.sessions_table);
        let sql = format!(
            "UPDATE {sessions} \
             SET revoked = true, \
                 revoked_at_ms = COALESCE(revoked_at_ms, $1) \
             WHERE session_id = $2 AND revoked = false"
        );
        let rows = sqlx::query(&sql)
            .bind(now.as_millis())
            .bind(session_id)
            .execute(&mut **tx)
            .await?
            .rows_affected();
        Ok(rows > 0)
    }

    /// Idempotently revokes all currently active sessions belonging to `principal_id` inside `tx`
    /// in deterministic `session_id ASC` lock order, returning the count of newly revoked sessions.
    pub async fn revoke_all_account_sessions(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        principal_id: &PrincipalId,
        now: EpochMs,
    ) -> Result<u64, PgIamError> {
        let sessions = quoted_table(&self.sessions_table);
        let sql = format!(
            "WITH locked AS ( \
                SELECT session_id \
                FROM {sessions} \
                WHERE principal_id = $2 AND revoked = false \
                ORDER BY session_id ASC \
                FOR UPDATE \
             ) \
             UPDATE {sessions} s \
             SET revoked = true, \
                 revoked_at_ms = COALESCE(revoked_at_ms, $1) \
             FROM locked \
             WHERE s.session_id = locked.session_id"
        );
        let rows = sqlx::query(&sql)
            .bind(now.as_millis())
            .bind(principal_id.as_str())
            .execute(&mut **tx)
            .await?
            .rows_affected();
        Ok(rows)
    }

    async fn lock_account_with_clause(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        principal_id: &PrincipalId,
        lock_clause: &'static str,
    ) -> Result<AccountRecord, PgIamError> {
        let accounts = quoted_table(&self.accounts_table);
        let sql = format!(
            "SELECT principal_id, principal_kind, status, version, auth_version, \
                    revocation_watermark_ms, created_at_ms, updated_at_ms \
             FROM {accounts} \
             WHERE principal_id = $1 \
             {lock_clause}"
        );
        let row: Option<AccountDbRow> = sqlx::query_as(&sql)
            .bind(principal_id.as_str())
            .fetch_optional(&mut **tx)
            .await?;
        let Some(row) = row else {
            return Err(PgIamError::NotFound { entity: "account" });
        };
        decode_account_row(row)
    }

    async fn lock_account_for_share(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        principal_id: &PrincipalId,
    ) -> Result<AccountRecord, PgIamError> {
        self.lock_account_with_clause(tx, principal_id, "FOR SHARE")
            .await
    }

    async fn lock_account_for_update(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        principal_id: &PrincipalId,
    ) -> Result<AccountRecord, PgIamError> {
        self.lock_account_with_clause(tx, principal_id, "FOR UPDATE")
            .await
    }

    async fn apply_account_transition(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        current: &AccountRecord,
        transition: &AccountTransition,
        expected_version: u64,
        now: EpochMs,
    ) -> Result<(), PgIamError> {
        let acct = &transition.account;
        let next_version = u64_to_pg_bigint(acct.version)?;
        let next_auth_version = u64_to_pg_bigint(acct.auth_version)?;
        let expected_version_i64 = u64_to_pg_bigint(expected_version)?;

        let accounts = quoted_table(&self.accounts_table);
        let sql = format!(
            "UPDATE {accounts} \
             SET status = $1, \
                 version = $2, \
                 auth_version = $3, \
                 revocation_watermark_ms = $4, \
                 updated_at_ms = $5 \
             WHERE principal_id = $6 AND version = $7"
        );
        let rows = sqlx::query(&sql)
            .bind(acct.status.as_str())
            .bind(next_version)
            .bind(next_auth_version)
            .bind(acct.revocation_watermark.map(EpochMs::as_millis))
            .bind(acct.updated_at.as_millis())
            .bind(acct.principal_id.as_str())
            .bind(expected_version_i64)
            .execute(&mut **tx)
            .await?
            .rows_affected();

        if rows == 0 {
            return Err(PgIamError::Account(AccountError::VersionConflict {
                expected: expected_version,
                actual: current.version,
            }));
        }
        if rows != 1 {
            return Err(PgIamError::Corrupt(DataIntegrityError::row_count(
                ACCOUNTS_TABLE_NAME,
                1,
                rows,
            )));
        }

        if transition.invalidate_sessions {
            let _ = self
                .revoke_all_account_sessions(tx, &acct.principal_id, now)
                .await?;
        }

        Ok(())
    }
}

fn reject_unrecognized_refresh(
    now: EpochMs,
    policy: &RefreshRotationPolicy,
) -> Result<PgRefreshOutcome, PgIamError> {
    match decide_refresh_rotation(None, "", now.as_millis(), policy) {
        RefreshDecision::RejectUnauthorized { reason } => Err(PgIamError::Session(reason)),
        RefreshDecision::Rotated { .. } | RefreshDecision::RevokeFamilyAndReject { .. } => {
            Err(PgIamError::Session(SessionRejectReason::Unrecognized))
        }
    }
}

pub(super) fn validate_new_session(session: &NewPgSession<'_>) -> Result<(), PgIamError> {
    if !is_valid_token(session.session_id) {
        return Err(PgIamError::InvalidInput {
            field: "session_id",
        });
    }
    if !session.binding.is_valid() {
        return Err(PgIamError::InvalidInput { field: "binding" });
    }
    if session.auth_version == 0 || i64::try_from(session.auth_version).is_err() {
        return Err(PgIamError::InvalidInput {
            field: "auth_version",
        });
    }
    if !is_valid_token(session.access_token_hash) {
        return Err(PgIamError::InvalidInput {
            field: "access_token_hash",
        });
    }
    if session.access_expires_at <= session.issued_at {
        return Err(PgIamError::InvalidInput {
            field: "access_expires_at",
        });
    }
    if session
        .absolute_expires_at
        .is_some_and(|abs| abs <= session.issued_at)
    {
        return Err(PgIamError::InvalidInput {
            field: "absolute_expires_at",
        });
    }
    match (session.refresh_token_hash, session.refresh_expires_at) {
        (Some(hash), Some(refresh_exp)) => {
            if !is_valid_token(hash) {
                return Err(PgIamError::InvalidInput {
                    field: "refresh_token_hash",
                });
            }
            if refresh_exp <= session.issued_at {
                return Err(PgIamError::InvalidInput {
                    field: "refresh_expires_at",
                });
            }
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(PgIamError::InvalidInput {
                field: "refresh_expires_at",
            });
        }
        (None, None) => {}
    }
    Ok(())
}
