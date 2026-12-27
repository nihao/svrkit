//! Native SQLite schema migration runner (`_schema_migrations`) supporting orthogonal
//! `(namespace, version)` tracks verified via [`svrkit_core::verify_namespaced_migrations`].

use sqlx::{Executor as _, SqliteConnection};
use svrkit_core::{
    AppliedNamespacedMigration, Clock as _, EpochMs, MigrationReport, NamespacedMigration,
    verify_namespaced_migrations,
};

use crate::sqlite::error::SqliteError;
use crate::sqlite::pool::SqlitePoolHandle;
use crate::sqlite::tx::SqliteTxEnv as _;

/// Canonical migration history table name.
pub const SCHEMA_MIGRATIONS_TABLE: &str = "_schema_migrations";

const CREATE_SCHEMA_MIGRATIONS_SQL: &str = "\
CREATE TABLE IF NOT EXISTS _schema_migrations (\
    namespace TEXT NOT NULL DEFAULT 'app', \
    version INTEGER NOT NULL, \
    description TEXT NOT NULL, \
    checksum_sha256 TEXT NOT NULL, \
    applied_at_ms INTEGER NOT NULL, \
    PRIMARY KEY (namespace, version)\
)";

/// Ensures `_schema_migrations` exists with composite `(namespace, version)` primary key,
/// transparently upgrading legacy single-column `(version)` tables atomically in place.
pub async fn ensure_migrations_table(conn: &mut SqliteConnection) -> Result<(), SqliteError> {
    conn.execute(CREATE_SCHEMA_MIGRATIONS_SQL).await?;

    let cols: Vec<(i64, String, String, i64, Option<String>, i64)> =
        sqlx::query_as("PRAGMA table_info(_schema_migrations)")
            .fetch_all(&mut *conn)
            .await?;
    let has_namespace = cols.iter().any(|(_, name, _, _, _, _)| name == "namespace");

    if !has_namespace {
        conn.execute("ALTER TABLE _schema_migrations RENAME TO _schema_migrations_legacy")
            .await?;
        conn.execute(CREATE_SCHEMA_MIGRATIONS_SQL).await?;
        conn.execute(
            "INSERT INTO _schema_migrations (namespace, version, description, checksum_sha256, applied_at_ms) \
             SELECT 'app', version, description, checksum_sha256, applied_at_ms \
             FROM _schema_migrations_legacy",
        )
        .await?;
        conn.execute("DROP TABLE _schema_migrations_legacy").await?;
    }

    Ok(())
}

/// Loads all applied migrations from `_schema_migrations` ordered by `(namespace ASC, version ASC)`.
pub async fn load_applied_migrations(
    conn: &mut SqliteConnection,
) -> Result<Vec<AppliedNamespacedMigration>, SqliteError> {
    let rows: Vec<(String, i64, String, String, i64)> = sqlx::query_as(
        "SELECT namespace, version, description, checksum_sha256, applied_at_ms \
         FROM _schema_migrations \
         ORDER BY namespace ASC, version ASC",
    )
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(namespace, version, description, checksum_sha256, applied_at_ms)| {
                AppliedNamespacedMigration {
                    namespace,
                    version,
                    description,
                    checksum_sha256,
                    applied_at: EpochMs::from_millis(applied_at_ms),
                }
            },
        )
        .collect())
}

/// Applies strictly ordered, SHA-256-verified migrations per namespace atomically inside a single
/// `BEGIN IMMEDIATE` write transaction.
pub async fn apply_migrations(
    pool: &SqlitePoolHandle,
    migrations: &[NamespacedMigration],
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
    migrations: &[NamespacedMigration],
    now: EpochMs,
) -> Result<MigrationReport, SqliteError> {
    ensure_migrations_table(&mut *conn).await?;
    let applied_rows = load_applied_migrations(&mut *conn).await?;
    let pending_to_run = verify_namespaced_migrations(migrations, &applied_rows)?;

    let applied_at_ms = now.as_millis();
    let mut newly_applied = Vec::with_capacity(pending_to_run.len());
    for mig in pending_to_run {
        sqlx::raw_sql(mig.sql()).execute(&mut *conn).await?;
        sqlx::query(
            "INSERT INTO _schema_migrations (namespace, version, description, checksum_sha256, applied_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(mig.namespace())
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
