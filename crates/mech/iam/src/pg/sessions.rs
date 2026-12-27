//! Native PostgreSQL session persistence and RFC 9700 generation-counter refresh rotation.
//!
//! When a presented refresh credential has `generation != current_generation` (for example ANY
//! historical generation `0..current_generation` even after 2, 5, or 20+ rotations) OR a
//! mismatched token hash for `family_id`, [`PgIamRepo::rotate_refresh_token`] atomically revokes
//! the entire `family_id` session family inside the active transaction and returns
//! `Err(IamPgError::RefreshReplayDetected { .. })`. Callers **MUST** commit the transaction upon
//! receiving `RefreshReplayDetected` so the RFC 9700 family revocation persists!

use std::fmt;

use svrkit_core::{DataIntegrityError, EpochMs};
use svrkit_pg::{PgError, PgSqlState, PgTimestamptz, PgTxEnv, extract_sqlstate};
use uuid::Uuid;

use crate::identity::account::AccountStatus;
use crate::identity::{
    AccessSessionRecord, IdentityBinding, IdentityFact, OwnedIdentityBinding,
    PresentedRefreshCredential, RefreshDecision, RefreshRotationPolicy, RefreshSessionRecord,
    SessionRejectReason, VerifiedIdentity, decide_refresh_rotation, evaluate_identity,
};
use crate::pg::accounts::to_pg_i64;
use crate::pg::ddl::{IAM_ACCOUNTS_TABLE, IAM_SESSIONS_TABLE};
use crate::pg::{IamPgError, PgIamRepo};
use crate::principal::{PrincipalId, PrincipalKind, PrincipalSource};

/// Validated parameters for persisting a newly issued session at `generation = 0`.
#[derive(Clone, PartialEq, Eq)]
pub struct NewPgSession {
    session_id: Uuid,
    family_id: Uuid,
    principal_id: PrincipalId,
    binding: OwnedIdentityBinding,
    auth_version: u64,
    access_token_hash: String,
    current_refresh_hash: Option<String>,
    issued_at: EpochMs,
    access_expires_at: EpochMs,
    refresh_expires_at: Option<EpochMs>,
    absolute_expires_at: Option<EpochMs>,
}

impl fmt::Debug for NewPgSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewPgSession")
            .field("session_id", &self.session_id)
            .field("family_id", &self.family_id)
            .field("principal_id", &self.principal_id)
            .field("binding", &self.binding)
            .field("auth_version", &self.auth_version)
            .field("access_token_hash", &"<redacted>")
            .field(
                "current_refresh_hash",
                &self.current_refresh_hash.as_ref().map(|_| "<redacted>"),
            )
            .field("issued_at", &self.issued_at)
            .field("access_expires_at", &self.access_expires_at)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .field("absolute_expires_at", &self.absolute_expires_at)
            .finish()
    }
}

impl NewPgSession {
    /// Validates and constructs a [`NewPgSession`] at initial `generation = 0`.
    #[expect(
        clippy::too_many_arguments,
        reason = "authoritative session creation parameters"
    )]
    pub fn try_new(
        session_id: Uuid,
        family_id: Uuid,
        principal_id: PrincipalId,
        binding: OwnedIdentityBinding,
        auth_version: u64,
        access_token_hash: impl Into<String>,
        issued_at: EpochMs,
        access_expires_at: EpochMs,
    ) -> Result<Self, IamPgError> {
        let access_token_hash = access_token_hash.into();
        if !binding.as_binding().is_valid() {
            return Err(IamPgError::InvalidInput {
                field: "binding",
                reason: "issuer and audience must be valid non-blank tokens".to_owned(),
            });
        }
        if auth_version == 0 {
            return Err(IamPgError::InvalidInput {
                field: "auth_version",
                reason: "auth_version must be >= 1".to_owned(),
            });
        }
        if access_token_hash.is_empty() {
            return Err(IamPgError::InvalidInput {
                field: "access_token_hash",
                reason: "access_token_hash must not be empty".to_owned(),
            });
        }
        if access_expires_at < issued_at {
            return Err(IamPgError::InvalidInput {
                field: "access_expires_at",
                reason: "access_expires_at must be >= issued_at".to_owned(),
            });
        }
        Ok(Self {
            session_id,
            family_id,
            principal_id,
            binding,
            auth_version,
            access_token_hash,
            current_refresh_hash: None,
            issued_at,
            access_expires_at,
            refresh_expires_at: None,
            absolute_expires_at: None,
        })
    }

    /// Attaches an initial refresh token hash (for `generation = 0`) and sliding refresh expiry.
    pub fn with_refresh(
        mut self,
        current_refresh_hash: impl Into<String>,
        refresh_expires_at: EpochMs,
    ) -> Result<Self, IamPgError> {
        let hash = current_refresh_hash.into();
        if hash.is_empty() {
            return Err(IamPgError::InvalidInput {
                field: "current_refresh_hash",
                reason: "refresh hash must not be empty".to_owned(),
            });
        }
        if refresh_expires_at < self.issued_at {
            return Err(IamPgError::InvalidInput {
                field: "refresh_expires_at",
                reason: "refresh_expires_at must be >= issued_at".to_owned(),
            });
        }
        self.current_refresh_hash = Some(hash);
        self.refresh_expires_at = Some(refresh_expires_at);
        Ok(self)
    }

    /// Attaches an optional hard absolute session family expiration timestamp.
    pub fn with_absolute_expires_at(
        mut self,
        absolute_expires_at: Option<EpochMs>,
    ) -> Result<Self, IamPgError> {
        if absolute_expires_at.is_some_and(|abs| abs < self.issued_at) {
            return Err(IamPgError::InvalidInput {
                field: "absolute_expires_at",
                reason: "absolute_expires_at must be >= issued_at".to_owned(),
            });
        }
        self.absolute_expires_at = absolute_expires_at;
        Ok(self)
    }

    /// Returns the session UUID.
    #[must_use]
    pub const fn session_id(&self) -> Uuid {
        self.session_id
    }

    /// Returns the refresh family UUID.
    #[must_use]
    pub const fn family_id(&self) -> Uuid {
        self.family_id
    }

    /// Returns the owning [`PrincipalId`].
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }
}

/// Successful RFC 9700 refresh token rotation result returned by
/// [`PgIamRepo::rotate_refresh_token`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotatedPgSession {
    session_id: Uuid,
    family_id: Uuid,
    subject_id: String,
    generation: u64,
    access_expires_at: EpochMs,
    refresh_expires_at: EpochMs,
}

impl RotatedPgSession {
    /// Returns the rotated session UUID.
    #[must_use]
    pub const fn session_id(&self) -> Uuid {
        self.session_id
    }

    /// Returns the refresh family UUID.
    #[must_use]
    pub const fn family_id(&self) -> Uuid {
        self.family_id
    }

    /// Returns the owning subject identifier.
    #[must_use]
    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }

    /// Returns the newly persisted generation counter (`previous_generation + 1`).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the new access token expiration timestamp.
    #[must_use]
    pub const fn access_expires_at(&self) -> EpochMs {
        self.access_expires_at
    }

    /// Returns the new sliding refresh token expiration timestamp.
    #[must_use]
    pub const fn refresh_expires_at(&self) -> EpochMs {
        self.refresh_expires_at
    }
}

/// Raw access session snapshot loaded from PostgreSQL before pure [`evaluate_identity`] runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedAccessSession {
    session: AccessSessionRecord,
    binding: OwnedIdentityBinding,
    principal_kind: PrincipalKind,
    revocation_watermark: Option<EpochMs>,
}

impl LoadedAccessSession {
    /// Borrows this loaded snapshot as an [`IdentityFact`] with the given [`PrincipalSource`].
    #[must_use]
    pub fn as_identity_fact(&self, source: PrincipalSource) -> IdentityFact<'_> {
        IdentityFact::new(
            Some(&self.session),
            self.binding.as_binding(),
            self.principal_kind,
            source,
        )
        .with_revocation_watermark(self.revocation_watermark)
    }

    /// Converts into [`crate::tower::OwnedIdentityFact`] when `feature = "tower"` is enabled.
    #[cfg(feature = "tower")]
    #[must_use]
    pub fn into_owned_fact(self, source: PrincipalSource) -> crate::tower::OwnedIdentityFact {
        crate::tower::OwnedIdentityFact::new(
            Some(self.session),
            self.binding,
            self.principal_kind,
            source,
        )
        .with_revocation_watermark(self.revocation_watermark)
    }
}

type AccessLookupRow = (
    Uuid,
    String,
    String,
    String,
    i64,
    PgTimestamptz,
    PgTimestamptz,
    Option<PgTimestamptz>,
    bool,
    String,
    String,
    i64,
    Option<PgTimestamptz>,
);

type RefreshLookupRow = (
    Uuid,
    Uuid,
    i64,
    String,
    String,
    String,
    i64,
    Option<String>,
    PgTimestamptz,
    Option<PgTimestamptz>,
    Option<PgTimestamptz>,
    bool,
    String,
    i64,
    Option<PgTimestamptz>,
);

impl<E: PgTxEnv + ?Sized> PgIamRepo<'_, E> {
    /// Persists a newly issued session at `generation = 0` inside the active transaction.
    pub async fn issue_session(&mut self, session: &NewPgSession) -> Result<(), IamPgError> {
        let sessions_tbl = self
            .env
            .default_schema()
            .qualify_table(IAM_SESSIONS_TABLE)?;
        let sql = format!(
            "INSERT INTO {sessions_tbl} (\
                session_id, family_id, generation, principal_id, issuer, audience, \
                auth_version, access_token_hash, current_refresh_hash, issued_at, \
                access_expires_at, refresh_expires_at, absolute_expires_at, revoked, revoked_at\
            ) VALUES ($1, $2, 0, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, FALSE, NULL)"
        );
        let res = sqlx::query(&sql)
            .bind(session.session_id)
            .bind(session.family_id)
            .bind(session.principal_id.as_str())
            .bind(session.binding.issuer())
            .bind(session.binding.audience())
            .bind(to_pg_i64(session.auth_version, "auth_version")?)
            .bind(&session.access_token_hash)
            .bind(session.current_refresh_hash.as_deref())
            .bind(PgTimestamptz::from_epoch_ms(session.issued_at))
            .bind(PgTimestamptz::from_epoch_ms(session.access_expires_at))
            .bind(session.refresh_expires_at.map(PgTimestamptz::from_epoch_ms))
            .bind(
                session
                    .absolute_expires_at
                    .map(PgTimestamptz::from_epoch_ms),
            )
            .execute(self.env.conn())
            .await;

        match res {
            Ok(_) => Ok(()),
            Err(err) => match extract_sqlstate(&err) {
                Some(PgSqlState::UniqueViolation) => {
                    Err(IamPgError::AlreadyExists { entity: "session" })
                }
                Some(PgSqlState::ForeignKeyViolation) => {
                    Err(IamPgError::NotFound { entity: "account" })
                }
                _ => Err(IamPgError::Pg(PgError::Database(err))),
            },
        }
    }

    /// Loads the authoritative [`LoadedAccessSession`] for `access_token_hash` without running
    /// [`evaluate_identity`], enabling middleware to evaluate identity exactly once.
    pub async fn load_access_session(
        &mut self,
        access_token_hash: &str,
    ) -> Result<Option<LoadedAccessSession>, IamPgError> {
        if access_token_hash.is_empty() {
            return Ok(None);
        }
        let schema = self.env.default_schema().clone();
        let sessions_tbl = schema.qualify_table(IAM_SESSIONS_TABLE)?;
        let accounts_tbl = schema.qualify_table(IAM_ACCOUNTS_TABLE)?;
        let sql = format!(
            "SELECT s.session_id, s.principal_id, s.issuer, s.audience, s.auth_version, \
                    s.issued_at, s.access_expires_at, s.absolute_expires_at, s.revoked, \
                    a.principal_kind, a.status, a.auth_version, a.revocation_watermark \
             FROM {sessions_tbl} AS s \
             INNER JOIN {accounts_tbl} AS a ON a.principal_id = s.principal_id \
             WHERE s.access_token_hash = $1"
        );
        let row: Option<AccessLookupRow> = sqlx::query_as(&sql)
            .bind(access_token_hash)
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        let Some((
            session_id,
            principal_id,
            issuer,
            audience,
            sess_auth_ver,
            issued_at,
            access_expires_at,
            absolute_expires_at,
            revoked,
            kind_raw,
            status_raw,
            acct_auth_ver,
            revocation_watermark,
        )) = row
        else {
            return Ok(None);
        };

        let kind = PrincipalKind::parse(&kind_raw).ok_or_else(|| {
            IamPgError::Corrupt(DataIntegrityError::new(
                IAM_ACCOUNTS_TABLE,
                "principal_kind",
                format!("unrecognized principal_kind `{kind_raw}`"),
            ))
        })?;
        let status = AccountStatus::parse(&status_raw).ok_or_else(|| {
            IamPgError::Corrupt(DataIntegrityError::new(
                IAM_ACCOUNTS_TABLE,
                "status",
                format!("unrecognized account status `{status_raw}`"),
            ))
        })?;

        let effective_revoked = revoked || sess_auth_ver != acct_auth_ver;
        let record = AccessSessionRecord::try_new(
            session_id.to_string(),
            principal_id,
            issued_at.as_epoch_ms(),
            access_expires_at.as_epoch_ms(),
        )?
        .with_subject_active(status.is_active())
        .with_revoked(effective_revoked)
        .with_absolute_expires_at(absolute_expires_at.map(PgTimestamptz::as_epoch_ms))?;

        Ok(Some(LoadedAccessSession {
            session: record,
            binding: OwnedIdentityBinding::new(issuer, audience),
            principal_kind: kind,
            revocation_watermark: revocation_watermark.map(PgTimestamptz::as_epoch_ms),
        }))
    }

    /// Loads and verifies an opaque access token hash against `expected_binding` at the
    /// transaction clock timestamp.
    pub async fn verify_access_token_hash(
        &mut self,
        access_token_hash: &str,
        expected_binding: IdentityBinding<'_>,
        source: PrincipalSource,
    ) -> Result<VerifiedIdentity, IamPgError> {
        let now = self.env.clock().now_ms();
        let Some(loaded) = self.load_access_session(access_token_hash).await? else {
            return Err(IamPgError::Session(SessionRejectReason::Unrecognized));
        };
        let fact = loaded.as_identity_fact(source);
        evaluate_identity(&fact, expected_binding, now).map_err(IamPgError::Identity)
    }

    /// Atomically executes RFC 9700 generation-counter refresh rotation inside the active
    /// transaction:
    /// - Locks the session family row (`WHERE family_id = $1 FOR UPDATE`).
    /// - Validates `(issuer, audience)` binding.
    /// - On valid current-generation token: atomically increments `generation`, updates
    ///   `access_token_hash`, `current_refresh_hash`, and expiry timestamps, returning
    ///   `Ok(RotatedPgSession)`.
    /// - On ANY stale generation (`presented.generation() < current_generation`), tampered
    ///   generation, or mismatched hash for `family_id`: atomically revokes the ENTIRE
    ///   `family_id` session family AND returns `Err(IamPgError::RefreshReplayDetected { .. })`!
    pub async fn rotate_refresh_token(
        &mut self,
        presented: &PresentedRefreshCredential,
        next_access_hash: &str,
        next_refresh_hash: &str,
        expected_binding: IdentityBinding<'_>,
        policy: &RefreshRotationPolicy,
    ) -> Result<RotatedPgSession, IamPgError> {
        if next_access_hash.is_empty() {
            return Err(IamPgError::InvalidInput {
                field: "next_access_hash",
                reason: "next_access_hash must not be empty".to_owned(),
            });
        }
        if next_refresh_hash.is_empty() {
            return Err(IamPgError::InvalidInput {
                field: "next_refresh_hash",
                reason: "next_refresh_hash must not be empty".to_owned(),
            });
        }

        let now = self.env.clock().now_ms();
        let schema = self.env.default_schema().clone();
        let sessions_tbl = schema.qualify_table(IAM_SESSIONS_TABLE)?;
        let accounts_tbl = schema.qualify_table(IAM_ACCOUNTS_TABLE)?;

        let sql = format!(
            "SELECT s.session_id, s.family_id, s.generation, s.principal_id, s.issuer, \
                    s.audience, s.auth_version, s.current_refresh_hash, s.issued_at, \
                    s.refresh_expires_at, s.absolute_expires_at, s.revoked, \
                    a.status, a.auth_version, a.revocation_watermark \
             FROM {sessions_tbl} AS s \
             INNER JOIN {accounts_tbl} AS a ON a.principal_id = s.principal_id \
             WHERE s.family_id = $1 \
             FOR UPDATE OF s"
        );
        let row: Option<RefreshLookupRow> = sqlx::query_as(&sql)
            .bind(presented.family_id())
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        let Some((
            session_id,
            family_id,
            generation_raw,
            principal_id,
            issuer,
            audience,
            sess_auth_ver,
            current_refresh_hash,
            issued_at,
            refresh_expires_at,
            absolute_expires_at,
            revoked,
            status_raw,
            acct_auth_ver,
            revocation_watermark,
        )) = row
        else {
            return Err(IamPgError::Session(SessionRejectReason::Unrecognized));
        };

        IdentityBinding::new(&issuer, &audience).verify_against(expected_binding)?;

        let generation = u64::try_from(generation_raw).map_err(|_| {
            IamPgError::Corrupt(DataIntegrityError::new(
                IAM_SESSIONS_TABLE,
                "generation",
                "negative persisted generation",
            ))
        })?;
        let status = AccountStatus::parse(&status_raw).ok_or_else(|| {
            IamPgError::Corrupt(DataIntegrityError::new(
                IAM_ACCOUNTS_TABLE,
                "status",
                format!("unrecognized account status `{status_raw}`"),
            ))
        })?;
        let (Some(current_refresh_hash), Some(refresh_expires_at)) =
            (current_refresh_hash, refresh_expires_at)
        else {
            return Err(IamPgError::Session(SessionRejectReason::Unrecognized));
        };

        let effective_revoked = revoked || sess_auth_ver != acct_auth_ver;
        let record = RefreshSessionRecord::try_new(
            session_id.to_string(),
            family_id,
            generation,
            principal_id,
            current_refresh_hash,
            issued_at.as_epoch_ms(),
            refresh_expires_at.as_epoch_ms(),
        )?
        .with_subject_active(status.is_active())
        .with_revoked(effective_revoked)
        .with_min_issued_at(revocation_watermark.map(PgTimestamptz::as_epoch_ms))
        .with_absolute_expires_at(absolute_expires_at.map(PgTimestamptz::as_epoch_ms))?;

        match decide_refresh_rotation(Some(&record), presented, now, policy) {
            RefreshDecision::Rotated {
                subject_id,
                next_generation,
                next_access_expires_at,
                next_refresh_expires_at,
                ..
            } => {
                let update_sql = format!(
                    "UPDATE {sessions_tbl} \
                     SET generation = $1, \
                         access_token_hash = $2, \
                         current_refresh_hash = $3, \
                         access_expires_at = $4, \
                         refresh_expires_at = $5 \
                     WHERE session_id = $6 AND family_id = $7 AND generation = $8"
                );
                let res = sqlx::query(&update_sql)
                    .bind(to_pg_i64(next_generation, "next_generation")?)
                    .bind(next_access_hash)
                    .bind(next_refresh_hash)
                    .bind(PgTimestamptz::from_epoch_ms(next_access_expires_at))
                    .bind(PgTimestamptz::from_epoch_ms(next_refresh_expires_at))
                    .bind(session_id)
                    .bind(family_id)
                    .bind(generation_raw)
                    .execute(self.env.conn())
                    .await
                    .map_err(PgError::Database)?;
                if res.rows_affected() != 1 {
                    return Err(IamPgError::Corrupt(DataIntegrityError::new(
                        IAM_SESSIONS_TABLE,
                        "generation",
                        "locked session family row disappeared during rotation",
                    )));
                }
                Ok(RotatedPgSession {
                    session_id,
                    family_id,
                    subject_id,
                    generation: next_generation,
                    access_expires_at: next_access_expires_at,
                    refresh_expires_at: next_refresh_expires_at,
                })
            }
            RefreshDecision::RevokeFamilyAndReject {
                subject_id,
                revoked_at,
                ..
            } => {
                let revoke_sql = format!(
                    "UPDATE {sessions_tbl} \
                     SET revoked = TRUE, \
                         revoked_at = COALESCE(revoked_at, $1) \
                     WHERE family_id = $2"
                );
                sqlx::query(&revoke_sql)
                    .bind(PgTimestamptz::from_epoch_ms(revoked_at))
                    .bind(family_id)
                    .execute(self.env.conn())
                    .await
                    .map_err(PgError::Database)?;

                Err(IamPgError::RefreshReplayDetected {
                    session_id,
                    family_id,
                    subject_id,
                    revoked_at,
                })
            }
            RefreshDecision::RejectUnauthorized { reason } => Err(IamPgError::Session(reason)),
        }
    }

    /// Revokes a single session by `session_id`, returning `true` if a row was newly revoked.
    pub async fn revoke_session(&mut self, session_id: Uuid) -> Result<bool, IamPgError> {
        let now = self.env.clock().now_ms();
        let sessions_tbl = self
            .env
            .default_schema()
            .qualify_table(IAM_SESSIONS_TABLE)?;
        let sql = format!(
            "UPDATE {sessions_tbl} \
             SET revoked = TRUE, revoked_at = COALESCE(revoked_at, $1) \
             WHERE session_id = $2 AND NOT revoked"
        );
        let res = sqlx::query(&sql)
            .bind(PgTimestamptz::from_epoch_ms(now))
            .bind(session_id)
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        Ok(res.rows_affected() == 1)
    }

    /// Revokes all sessions belonging to `family_id`, returning the count of newly revoked rows.
    pub async fn revoke_session_family(&mut self, family_id: Uuid) -> Result<u64, IamPgError> {
        let now = self.env.clock().now_ms();
        let sessions_tbl = self
            .env
            .default_schema()
            .qualify_table(IAM_SESSIONS_TABLE)?;
        let sql = format!(
            "UPDATE {sessions_tbl} \
             SET revoked = TRUE, revoked_at = COALESCE(revoked_at, $1) \
             WHERE family_id = $2 AND NOT revoked"
        );
        let res = sqlx::query(&sql)
            .bind(PgTimestamptz::from_epoch_ms(now))
            .bind(family_id)
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        Ok(res.rows_affected())
    }

    /// Revokes all active sessions belonging to `principal_id`, returning the revoked row count.
    pub async fn revoke_principal_sessions(
        &mut self,
        principal_id: &PrincipalId,
    ) -> Result<u64, IamPgError> {
        let now = self.env.clock().now_ms();
        let sessions_tbl = self
            .env
            .default_schema()
            .qualify_table(IAM_SESSIONS_TABLE)?;
        let sql = format!(
            "UPDATE {sessions_tbl} \
             SET revoked = TRUE, revoked_at = COALESCE(revoked_at, $1) \
             WHERE principal_id = $2 AND NOT revoked"
        );
        let res = sqlx::query(&sql)
            .bind(PgTimestamptz::from_epoch_ms(now))
            .bind(principal_id.as_str())
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        Ok(res.rows_affected())
    }
}
