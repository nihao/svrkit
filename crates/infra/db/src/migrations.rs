//! Strictly ordered, SHA-256-verified transactional schema migrations backed by
//! `_schema_migrations` across both SQLite and PostgreSQL.

use svrkit_core::DataIntegrityError;
use svrkit_core::crypto::{constant_time_eq, sha256_hex};

use crate::backend::DbBackend;
use crate::db::{Db, DbTx};
use crate::error::DbError;
use crate::types::query;

/// Internal metadata table name tracking applied migrations and their SHA-256 checksums.
pub const SCHEMA_MIGRATIONS_TABLE: &str = "_schema_migrations";

const CREATE_SCHEMA_MIGRATIONS_DDL: &str = "\
CREATE TABLE IF NOT EXISTS _schema_migrations (
    version BIGINT PRIMARY KEY,
    name TEXT NOT NULL,
    checksum_sha256 TEXT NOT NULL,
    applied_at_ms BIGINT NOT NULL
);";

/// Static SQL migration definition executed in strict ascending `version` order across SQLite and
/// PostgreSQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Migration {
    pub version: i64,
    pub name: &'static str,
    pub sqlite_sql: &'static str,
    pub postgres_sql: &'static str,
}

impl Migration {
    /// Constructs a portable [`Migration`] whose SQL runs identically on SQLite and PostgreSQL.
    #[must_use]
    pub const fn new(version: i64, name: &'static str, sql: &'static str) -> Self {
        Self {
            version,
            name,
            sqlite_sql: sql,
            postgres_sql: sql,
        }
    }

    /// Constructs a [`Migration`] with distinct SQLite and PostgreSQL DDL scripts (for example
    /// `BLOB` vs `BYTEA` binary columns).
    #[must_use]
    pub const fn dual(
        version: i64,
        name: &'static str,
        sqlite_sql: &'static str,
        postgres_sql: &'static str,
    ) -> Self {
        Self {
            version,
            name,
            sqlite_sql,
            postgres_sql,
        }
    }

    /// Returns the SQL script for `backend`.
    #[must_use]
    pub const fn sql_for(&self, backend: DbBackend) -> &'static str {
        match backend {
            DbBackend::Sqlite => self.sqlite_sql,
            DbBackend::Postgres => self.postgres_sql,
        }
    }

    /// Computes the canonical lowercase SHA-256 hex digest of this migration for `backend`.
    #[must_use]
    pub fn checksum_sha256_for(&self, backend: DbBackend) -> String {
        migration_checksum_sha256(self.sql_for(backend))
    }
}

/// Persisted row loaded from `_schema_migrations`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedMigration {
    pub version: i64,
    pub name: String,
    pub checksum_sha256: String,
    pub applied_at_ms: i64,
}

/// Summary returned after running a migration batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrationReport {
    pub already_applied: usize,
    pub newly_applied: usize,
    pub current_version: Option<i64>,
}

/// Computes the canonical lowercase SHA-256 hex digest of a migration SQL script.
#[must_use]
pub fn migration_checksum_sha256(sql: &str) -> String {
    sha256_hex(sql.as_bytes())
}

/// Convenience migrator grouping a slice of [`Migration`] definitions for execution against [`Db`].
#[derive(Debug, Clone, Copy)]
pub struct DbMigrator<'a> {
    migrations: &'a [Migration],
}

impl<'a> DbMigrator<'a> {
    /// Creates a [`DbMigrator`] over `migrations`.
    #[must_use]
    pub const fn new(migrations: &'a [Migration]) -> Self {
        Self { migrations }
    }

    /// Runs all pending migrations atomically against `db`.
    pub async fn run(&self, db: &Db) -> Result<MigrationReport, DbError> {
        db.migrate(self.migrations).await
    }
}

/// Verifies `planned` migrations against already `applied` `_schema_migrations` rows and returns
/// the strictly ordered slice of pending migrations to execute.
pub fn plan_migrations<'a>(
    planned: &'a [Migration],
    applied: &[AppliedMigration],
    backend: DbBackend,
) -> Result<&'a [Migration], DataIntegrityError> {
    validate_planned_migrations(planned, backend)?;
    validate_applied_history(applied)?;

    if applied.len() > planned.len() {
        return Err(DataIntegrityError::new(
            SCHEMA_MIGRATIONS_TABLE,
            "history",
            format!(
                "database has {} applied migration(s) but only {} defined",
                applied.len(),
                planned.len()
            ),
        ));
    }

    for (record, expected) in applied.iter().zip(planned.iter()) {
        if record.version != expected.version {
            return Err(DataIntegrityError::new(
                SCHEMA_MIGRATIONS_TABLE,
                "version",
                format!(
                    "migration history mismatch: database has version {}, expected {}",
                    record.version, expected.version
                ),
            ));
        }
        if record.name != expected.name {
            return Err(DataIntegrityError::new(
                SCHEMA_MIGRATIONS_TABLE,
                "name",
                format!(
                    "migration version {} name mismatch: database has `{}`, expected `{}`",
                    expected.version, record.name, expected.name
                ),
            ));
        }
        let expected_checksum = expected.checksum_sha256_for(backend);
        if !constant_time_eq(
            record.checksum_sha256.as_bytes(),
            expected_checksum.as_bytes(),
        ) {
            return Err(DataIntegrityError::new(
                SCHEMA_MIGRATIONS_TABLE,
                "checksum_sha256",
                format!(
                    "migration version {} (`{}`) checksum mismatch",
                    expected.version, expected.name
                ),
            ));
        }
    }

    Ok(planned.get(applied.len()..).unwrap_or_default())
}

fn validate_planned_migrations(
    planned: &[Migration],
    backend: DbBackend,
) -> Result<(), DataIntegrityError> {
    let mut prev_version: Option<i64> = None;
    for migration in planned {
        if migration.version <= 0 {
            return Err(DataIntegrityError::new(
                SCHEMA_MIGRATIONS_TABLE,
                "version",
                format!("migration version {} must be positive", migration.version),
            ));
        }
        if migration.name.trim().is_empty() {
            return Err(DataIntegrityError::new(
                SCHEMA_MIGRATIONS_TABLE,
                "name",
                format!("migration version {} has blank name", migration.version),
            ));
        }
        if migration.sql_for(backend).trim().is_empty() {
            return Err(DataIntegrityError::new(
                SCHEMA_MIGRATIONS_TABLE,
                "sql",
                format!("migration version {} has blank SQL", migration.version),
            ));
        }
        if let Some(prev) = prev_version
            && migration.version <= prev
        {
            return Err(DataIntegrityError::new(
                SCHEMA_MIGRATIONS_TABLE,
                "version",
                format!(
                    "planned migrations must be strictly ascending: {} followed by {}",
                    prev, migration.version
                ),
            ));
        }
        prev_version = Some(migration.version);
    }
    Ok(())
}

fn validate_applied_history(applied: &[AppliedMigration]) -> Result<(), DataIntegrityError> {
    let mut prev_version: Option<i64> = None;
    for row in applied {
        if row.version <= 0 {
            return Err(DataIntegrityError::new(
                SCHEMA_MIGRATIONS_TABLE,
                "version",
                format!("applied migration version {} must be positive", row.version),
            ));
        }
        if row.name.trim().is_empty() {
            return Err(DataIntegrityError::new(
                SCHEMA_MIGRATIONS_TABLE,
                "name",
                format!("applied migration version {} has blank name", row.version),
            ));
        }
        if !is_valid_sha256_hex(&row.checksum_sha256) {
            return Err(DataIntegrityError::new(
                SCHEMA_MIGRATIONS_TABLE,
                "checksum_sha256",
                format!(
                    "applied migration version {} has invalid sha256 checksum",
                    row.version
                ),
            ));
        }
        if let Some(prev) = prev_version
            && row.version <= prev
        {
            return Err(DataIntegrityError::new(
                SCHEMA_MIGRATIONS_TABLE,
                "version",
                format!(
                    "applied migration history is not strictly ascending: {} followed by {}",
                    prev, row.version
                ),
            ));
        }
        prev_version = Some(row.version);
    }
    Ok(())
}

fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Applies `migrations` inside an active write transaction `tx`.
pub async fn apply_migrations_in_tx(
    tx: &mut DbTx<'_>,
    migrations: &[Migration],
    applied_at_ms: i64,
) -> Result<MigrationReport, DbError> {
    let backend = tx.backend();
    tx.execute_batch(CREATE_SCHEMA_MIGRATIONS_DDL).await?;

    let applied = load_applied_migrations_rows(tx).await?;
    let pending = plan_migrations(migrations, &applied, backend)?;

    for migration in pending {
        let sql = migration.sql_for(backend);
        tx.execute_batch(sql).await?;
        let checksum = migration.checksum_sha256_for(backend);
        query(
            "INSERT INTO _schema_migrations (version, name, checksum_sha256, applied_at_ms) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(migration.version)
        .bind(migration.name)
        .bind(checksum)
        .bind(applied_at_ms)
        .execute(tx)
        .await?;
    }

    Ok(MigrationReport {
        already_applied: applied.len(),
        newly_applied: pending.len(),
        current_version: migrations.last().map(|m| m.version),
    })
}

/// Loads all rows from `_schema_migrations` ordered by `version ASC`, returning an empty `Vec`
/// when `_schema_migrations` does not yet exist.
pub async fn load_applied_migrations(tx: &mut DbTx<'_>) -> Result<Vec<AppliedMigration>, DbError> {
    let exists = match tx.backend() {
        DbBackend::Sqlite => {
            let count: i64 =
                query("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = $1")
                    .bind(SCHEMA_MIGRATIONS_TABLE)
                    .fetch_scalar(tx)
                    .await?;
            count > 0
        }
        DbBackend::Postgres => {
            query("SELECT pg_catalog.to_regclass($1) IS NOT NULL")
                .bind(SCHEMA_MIGRATIONS_TABLE)
                .fetch_scalar::<bool>(tx)
                .await?
        }
    };
    if !exists {
        return Ok(Vec::new());
    }
    load_applied_migrations_rows(tx).await
}

async fn load_applied_migrations_rows(tx: &mut DbTx<'_>) -> Result<Vec<AppliedMigration>, DbError> {
    let rows = query(
        "SELECT version, name, checksum_sha256, applied_at_ms \
         FROM _schema_migrations \
         ORDER BY version ASC",
    )
    .fetch_all(tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(AppliedMigration {
            version: row.try_get("version")?,
            name: row.try_get("name")?,
            checksum_sha256: row.try_get("checksum_sha256")?,
            applied_at_ms: row.try_get("applied_at_ms")?,
        });
    }
    Ok(out)
}
