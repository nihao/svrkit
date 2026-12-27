//! Native SQLite schema migration runner (`_schema_migrations`) verified via
//! [`svrkit_core::verify_applied_migrations`].

use sqlx::{Executor as _, SqliteConnection};
use svrkit_core::{
    AppliedMigrationRecord, Clock as _, EpochMs, MigrationRecord, migration_checksum_sha256,
    verify_applied_migrations,
};

use crate::error::SqliteError;
use crate::pool::SqlitePoolHandle;
use crate::tx::SqliteTxEnv as _;

/// Canonical migration history table name.
pub const SCHEMA_MIGRATIONS_TABLE: &str = "_schema_migrations";

/// Declarative SQLite schema migration with normalized SHA-256 checksum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteMigration {
    version: i64,
    description: String,
    sql: String,
    checksum_sha256: String,
}

impl SqliteMigration {
    /// Creates a [`SqliteMigration`] and computes its normalized SHA-256 checksum.
    #[must_use]
    pub fn new(version: i64, description: impl Into<String>, sql: impl Into<String>) -> Self {
        let sql_str = sql.into();
        let checksum_sha256 = migration_checksum_sha256(&sql_str);
        Self {
            version,
            description: description.into(),
            sql: sql_str,
            checksum_sha256,
        }
    }

    #[must_use]
    pub const fn version(&self) -> i64 {
        self.version
    }

    #[must_use]
    pub fn description(&self) -> &str {
        &self.description
    }

    #[must_use]
    pub fn sql(&self) -> &str {
        &self.sql
    }

    #[must_use]
    pub fn checksum_sha256(&self) -> &str {
        &self.checksum_sha256
    }

    fn to_core_record(&self) -> MigrationRecord {
        MigrationRecord {
            version: self.version,
            name: self.description.clone(),
            checksum_sha256: self.checksum_sha256.clone(),
        }
    }
}

/// Persisted migration history row loaded from `_schema_migrations`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedSqliteMigration {
    pub version: i64,
    pub description: String,
    pub checksum_sha256: String,
    pub applied_at: EpochMs,
}

/// Summary returned after running [`apply_migrations`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MigrationReport {
    pub previously_applied: usize,
    pub newly_applied: Vec<i64>,
}

/// Ensures `_schema_migrations` exists.
pub async fn ensure_migrations_table(conn: &mut SqliteConnection) -> Result<(), SqliteError> {
    conn.execute(
        "CREATE TABLE IF NOT EXISTS _schema_migrations (\
            version INTEGER PRIMARY KEY, \
            description TEXT NOT NULL, \
            checksum_sha256 TEXT NOT NULL, \
            applied_at_ms INTEGER NOT NULL\
        )",
    )
    .await?;
    Ok(())
}

/// Loads all applied migrations from `_schema_migrations` ordered by `version ASC`.
pub async fn load_applied_migrations(
    conn: &mut SqliteConnection,
) -> Result<Vec<AppliedSqliteMigration>, SqliteError> {
    let rows: Vec<(i64, String, String, i64)> = sqlx::query_as(
        "SELECT version, description, checksum_sha256, applied_at_ms \
         FROM _schema_migrations \
         ORDER BY version ASC",
    )
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(version, description, checksum_sha256, applied_at_ms)| AppliedSqliteMigration {
                version,
                description,
                checksum_sha256,
                applied_at: EpochMs::from_millis(applied_at_ms),
            },
        )
        .collect())
}

/// Applies strictly ordered, SHA-256-verified migrations atomically inside a single
/// `BEGIN IMMEDIATE` write transaction.
pub async fn apply_migrations(
    pool: &SqlitePoolHandle,
    migrations: &[SqliteMigration],
) -> Result<MigrationReport, SqliteError> {
    let now = pool.clock().now_ms();
    let mut tx = pool.begin().await?;
    let report = apply_migrations_in_conn(tx.conn(), migrations, now).await?;
    tx.commit().await?;
    Ok(report)
}

/// Applies migrations using an existing open SQLite transaction connection.
pub async fn apply_migrations_in_conn(
    conn: &mut SqliteConnection,
    migrations: &[SqliteMigration],
    now: EpochMs,
) -> Result<MigrationReport, SqliteError> {
    ensure_migrations_table(&mut *conn).await?;
    let applied_rows = load_applied_migrations(&mut *conn).await?;

    let expected_records: Vec<MigrationRecord> = migrations
        .iter()
        .map(SqliteMigration::to_core_record)
        .collect();
    let applied_records: Vec<AppliedMigrationRecord> = applied_rows
        .iter()
        .map(|row| AppliedMigrationRecord {
            version: row.version,
            name: row.description.clone(),
            checksum_sha256: row.checksum_sha256.clone(),
        })
        .collect();

    let pending_records = verify_applied_migrations(&expected_records, &applied_records)?;
    let applied_at_ms = now.as_millis();

    let mut newly_applied = Vec::with_capacity(pending_records.len());
    for pending in &pending_records {
        let Some(mig) = migrations.iter().find(|m| m.version == pending.version) else {
            continue;
        };
        sqlx::raw_sql(mig.sql()).execute(&mut *conn).await?;
        sqlx::query(
            "INSERT INTO _schema_migrations (version, description, checksum_sha256, applied_at_ms) \
             VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(mig.version())
        .bind(mig.description())
        .bind(mig.checksum_sha256())
        .bind(applied_at_ms)
        .execute(&mut *conn)
        .await?;
        newly_applied.push(mig.version());
    }

    Ok(MigrationReport {
        previously_applied: applied_rows.len(),
        newly_applied,
    })
}
