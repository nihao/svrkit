//! Strictly ordered, SHA-256-verified transactional schema migrations backed by
//! `_schema_migrations`.

use rusqlite::{Connection, Transaction, params};
use svrkit_core::DataIntegrityError;
use svrkit_core::crypto::{constant_time_eq, sha256_hex};

use crate::error::{SqliteError, corrupt_column};

/// Static SQL migration definition executed in strict ascending `version` order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Migration {
    pub version: i64,
    pub name: &'static str,
    pub sql: &'static str,
}

impl Migration {
    /// Constructs a [`Migration`] entry with a positive monotonic `version`, non-empty `name`,
    /// and SQL DDL/DML script.
    #[must_use]
    pub const fn new(version: i64, name: &'static str, sql: &'static str) -> Self {
        Self { version, name, sql }
    }

    /// Computes the canonical lowercase SHA-256 hex digest of `self.sql`.
    #[must_use]
    pub fn checksum_sha256(&self) -> String {
        migration_checksum_sha256(self.sql)
    }
}

/// Persisted row loaded from `_schema_migrations`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteAppliedMigration {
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

/// Verifies `planned` migrations against already `applied` `_schema_migrations` rows and returns
/// the strictly ordered slice of pending migrations to execute.
pub fn plan_migrations<'a>(
    planned: &'a [Migration],
    applied: &[SqliteAppliedMigration],
) -> Result<&'a [Migration], DataIntegrityError> {
    validate_planned_migrations(planned)?;
    validate_applied_history(applied)?;

    if applied.len() > planned.len() {
        return Err(DataIntegrityError::new(
            "_schema_migrations",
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
                "_schema_migrations",
                "version",
                format!(
                    "migration history mismatch: database has version {}, expected {}",
                    record.version, expected.version
                ),
            ));
        }

        if record.name != expected.name {
            return Err(DataIntegrityError::new(
                "_schema_migrations",
                "name",
                format!(
                    "migration version {} name mismatch: database has `{}`, expected `{}`",
                    expected.version, record.name, expected.name
                ),
            ));
        }

        let expected_checksum = migration_checksum_sha256(expected.sql);
        if !constant_time_eq(
            record.checksum_sha256.as_bytes(),
            expected_checksum.as_bytes(),
        ) {
            return Err(DataIntegrityError::new(
                "_schema_migrations",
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

fn validate_planned_migrations(planned: &[Migration]) -> Result<(), DataIntegrityError> {
    let mut prev_version: Option<i64> = None;
    for migration in planned {
        if migration.version <= 0 {
            return Err(DataIntegrityError::new(
                "_schema_migrations",
                "version",
                format!("migration version {} must be positive", migration.version),
            ));
        }
        if migration.name.trim().is_empty() {
            return Err(DataIntegrityError::new(
                "_schema_migrations",
                "name",
                format!("migration version {} has blank name", migration.version),
            ));
        }
        if migration.sql.trim().is_empty() {
            return Err(DataIntegrityError::new(
                "_schema_migrations",
                "sql",
                format!("migration version {} has blank SQL", migration.version),
            ));
        }
        if let Some(prev) = prev_version
            && migration.version <= prev
        {
            return Err(DataIntegrityError::new(
                "_schema_migrations",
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

fn validate_applied_history(applied: &[SqliteAppliedMigration]) -> Result<(), DataIntegrityError> {
    let mut prev_version: Option<i64> = None;
    for row in applied {
        if row.version <= 0 {
            return Err(DataIntegrityError::new(
                "_schema_migrations",
                "version",
                format!("applied migration version {} must be positive", row.version),
            ));
        }
        if row.name.trim().is_empty() {
            return Err(DataIntegrityError::new(
                "_schema_migrations",
                "name",
                format!("applied migration version {} has blank name", row.version),
            ));
        }
        if !is_valid_sha256_hex(&row.checksum_sha256) {
            return Err(DataIntegrityError::new(
                "_schema_migrations",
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
                "_schema_migrations",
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

#[cfg(test)]
mod tests {
    use super::*;

    const M1: Migration = Migration::new(1, "init", "CREATE TABLE items (id INTEGER PRIMARY KEY);");
    const M2: Migration = Migration::new(2, "add_name", "ALTER TABLE items ADD COLUMN name TEXT;");
    const M3: Migration = Migration::new(3, "add_idx", "CREATE INDEX idx_items ON items(name);");

    fn applied(m: Migration) -> SqliteAppliedMigration {
        SqliteAppliedMigration {
            version: m.version,
            name: m.name.to_owned(),
            checksum_sha256: m.checksum_sha256(),
            applied_at_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn plan_migrations_returns_pending_suffix_for_valid_prefix() {
        let planned = [M1, M2, M3];
        assert_eq!(plan_migrations(&planned, &[]).unwrap(), &planned[..]);
        assert_eq!(
            plan_migrations(&planned, &[applied(M1)]).unwrap(),
            &planned[1..]
        );
        assert_eq!(
            plan_migrations(&planned, &[applied(M1), applied(M2), applied(M3)]).unwrap(),
            &[]
        );
    }

    #[test]
    fn plan_migrations_rejects_tampered_missing_gap_duplicate_and_unsorted_history() {
        let m1_tampered = Migration::new(1, "init", "CREATE TABLE items (id TEXT PRIMARY KEY);");
        let err = plan_migrations(&[m1_tampered], &[applied(M1)]).unwrap_err();
        assert_eq!(err.entity, "_schema_migrations");
        assert_eq!(err.field, "checksum_sha256");

        let m1_renamed = Migration::new(1, "init_v2", M1.sql);
        assert_eq!(
            plan_migrations(&[m1_renamed], &[applied(M1)])
                .unwrap_err()
                .field,
            "name"
        );
        assert_eq!(
            plan_migrations(&[M1], &[applied(M1), applied(M2)])
                .unwrap_err()
                .field,
            "history"
        );
        assert_eq!(
            plan_migrations(&[M1, M2, M3], &[applied(M1), applied(M3)])
                .unwrap_err()
                .field,
            "version"
        );
        assert_eq!(
            plan_migrations(&[M1, M1], &[]).unwrap_err().field,
            "version"
        );
        assert_eq!(
            plan_migrations(&[M2, M1], &[]).unwrap_err().field,
            "version"
        );
        assert_eq!(
            plan_migrations(&[M1, M2], &[applied(M1), applied(M1)])
                .unwrap_err()
                .field,
            "version"
        );

        let bad_hash = SqliteAppliedMigration {
            checksum_sha256: "not-a-sha256".to_owned(),
            ..applied(M1)
        };
        assert_eq!(
            plan_migrations(&[M1], &[bad_hash]).unwrap_err().field,
            "checksum_sha256"
        );
    }
}
