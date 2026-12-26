//! Strictly ordered, SHA-256-verified transactional schema migrations backed by
//! `_schema_migrations`.

use rusqlite::{Connection, Transaction, params};

use crate::error::{SqliteError, corrupt_column};
use crate::pure::{Migration, MigrationReport, SqliteAppliedMigration, plan_migrations};

/// Internal metadata table name tracking applied migrations and their SHA-256 checksums.
pub const SCHEMA_MIGRATIONS_TABLE: &str = "_schema_migrations";

const CREATE_SCHEMA_MIGRATIONS_DDL: &str = "\
CREATE TABLE IF NOT EXISTS _schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    checksum_sha256 TEXT NOT NULL,
    applied_at_ms INTEGER NOT NULL
);";

/// Executes `migrations` inside an active `IMMEDIATE` write transaction `tx`.
///
/// - Creates `_schema_migrations` if it does not yet exist.
/// - Verifies all previously applied rows against `migrations` (version order, name, and SHA-256
///   SQL digest), returning [`SqliteError::DataIntegrityError`] on tampering, missing history, gaps, or
///   duplicates.
/// - Applies all pending migrations in strict ascending order within `tx`. Any failure causes the
///   enclosing transaction to roll back atomically.
pub fn apply_migrations_in_tx(
    tx: &Transaction<'_>,
    migrations: &[Migration],
    applied_at_ms: i64,
) -> Result<MigrationReport, SqliteError> {
    tx.execute_batch(CREATE_SCHEMA_MIGRATIONS_DDL)?;

    let applied = load_applied_migrations_from_conn(tx)?;
    let pending = plan_migrations(migrations, &applied)?;

    for migration in pending {
        tx.execute_batch(migration.sql)?;
        let checksum = migration.checksum_sha256();
        tx.execute(
            "INSERT INTO _schema_migrations (version, name, checksum_sha256, applied_at_ms) \
             VALUES (?1, ?2, ?3, ?4)",
            params![migration.version, migration.name, checksum, applied_at_ms],
        )?;
    }

    Ok(MigrationReport {
        already_applied: applied.len(),
        newly_applied: pending.len(),
        current_version: migrations.last().map(|m| m.version),
    })
}

/// Loads all rows from `_schema_migrations` ordered by `version ASC`.
///
/// Returns an empty vector if `_schema_migrations` has not been created yet.
pub fn load_applied_migrations(
    conn: &Connection,
) -> Result<Vec<SqliteAppliedMigration>, SqliteError> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        params![SCHEMA_MIGRATIONS_TABLE],
        |row| row.get(0),
    )?;
    if !exists {
        return Ok(Vec::new());
    }
    load_applied_migrations_from_conn(conn)
}

fn load_applied_migrations_from_conn(
    conn: &Connection,
) -> Result<Vec<SqliteAppliedMigration>, SqliteError> {
    let mut stmt = conn.prepare(
        "SELECT version, name, checksum_sha256, applied_at_ms \
         FROM _schema_migrations \
         ORDER BY version ASC",
    )?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let version: i64 = row
            .get(0)
            .map_err(|err| corrupt_column(SCHEMA_MIGRATIONS_TABLE, "version", err))?;
        let name: String = row
            .get(1)
            .map_err(|err| corrupt_column(SCHEMA_MIGRATIONS_TABLE, "name", err))?;
        let checksum_sha256: String = row
            .get(2)
            .map_err(|err| corrupt_column(SCHEMA_MIGRATIONS_TABLE, "checksum_sha256", err))?;
        let applied_at_ms: i64 = row
            .get(3)
            .map_err(|err| corrupt_column(SCHEMA_MIGRATIONS_TABLE, "applied_at_ms", err))?;
        out.push(SqliteAppliedMigration {
            version,
            name,
            checksum_sha256,
            applied_at_ms,
        });
    }
    Ok(out)
}
