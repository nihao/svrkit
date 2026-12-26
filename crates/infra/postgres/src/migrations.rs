//! PostgreSQL migration ledger inventory loading and readiness verification.

use std::collections::BTreeMap;

use sqlx::PgConnection;
use sqlx::migrate::Migrator;
use thiserror::Error;

use crate::error::PgError;
use crate::identifier::QualifiedTable;

/// Expected migration entry in the application's compiled migration inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedMigration {
    pub version: i64,
    pub checksum: Vec<u8>,
}

/// Applied migration row loaded from the database migration ledger table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgAppliedMigration {
    pub version: i64,
    pub success: bool,
    pub checksum: Vec<u8>,
}

/// Structured mismatch detected while auditing applied migrations against expected inventory.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MigrationDrift {
    #[error("migration ledger table `{table}` does not exist")]
    LedgerMissing { table: String },
    #[error("applied migration version {version} is marked unsuccessful")]
    FailedMigration { version: i64 },
    #[error("duplicate applied migration version {version} in ledger")]
    DuplicateAppliedVersion { version: i64 },
    #[error("duplicate expected migration version {version} in inventory")]
    DuplicateExpectedVersion { version: i64 },
    #[error("expected migration version {version} has not been applied")]
    MissingMigration { version: i64 },
    #[error("unexpected applied migration version {version} not present in process inventory")]
    UnexpectedMigration { version: i64 },
    #[error("checksum mismatch for applied migration version {version}")]
    ChecksumMismatch { version: i64 },
}

/// Pure comparator verifying that `applied` migrations exactly match `expected` (all successful,
/// exact version set, exact checksums).
pub fn evaluate_migration_inventory(
    applied: &[PgAppliedMigration],
    expected: &[ExpectedMigration],
) -> Result<(), MigrationDrift> {
    let mut applied_map = BTreeMap::new();
    for row in applied {
        if !row.success {
            return Err(MigrationDrift::FailedMigration {
                version: row.version,
            });
        }
        if applied_map
            .insert(row.version, row.checksum.as_slice())
            .is_some()
        {
            return Err(MigrationDrift::DuplicateAppliedVersion {
                version: row.version,
            });
        }
    }

    let mut expected_map = BTreeMap::new();
    for exp in expected {
        if expected_map
            .insert(exp.version, exp.checksum.as_slice())
            .is_some()
        {
            return Err(MigrationDrift::DuplicateExpectedVersion {
                version: exp.version,
            });
        }
    }

    for (&version, &expected_checksum) in &expected_map {
        let Some(&applied_checksum) = applied_map.get(&version) else {
            return Err(MigrationDrift::MissingMigration { version });
        };
        if applied_checksum != expected_checksum {
            return Err(MigrationDrift::ChecksumMismatch { version });
        }
    }

    for &version in applied_map.keys() {
        if !expected_map.contains_key(&version) {
            return Err(MigrationDrift::UnexpectedMigration { version });
        }
    }

    Ok(())
}

/// Extracts the compiled [`ExpectedMigration`] inventory from a `sqlx::migrate::Migrator`.
#[must_use]
pub fn expected_migrations_from_migrator(migrator: &Migrator) -> Vec<ExpectedMigration> {
    migrator
        .iter()
        .map(|migration| ExpectedMigration {
            version: migration.version,
            checksum: migration.checksum.to_vec(),
        })
        .collect()
}

/// Loads all rows from a schema-qualified `_sqlx_migrations`-compatible ledger table ordered by
/// `version ASC`.
///
/// Returns [`PgError::SchemaMismatch`] with [`MigrationDrift::LedgerMissing`] when the ledger table
/// does not exist.
pub async fn load_applied_migrations(
    conn: &mut PgConnection,
    ledger_table: &QualifiedTable,
) -> Result<Vec<PgAppliedMigration>, PgError> {
    let qualified = ledger_table.qualified_name();
    let exists: bool = sqlx::query_scalar("SELECT pg_catalog.to_regclass($1) IS NOT NULL")
        .bind(&qualified)
        .fetch_one(&mut *conn)
        .await?;
    if !exists {
        return Err(PgError::SchemaMismatch(MigrationDrift::LedgerMissing {
            table: qualified,
        }));
    }

    // Safe: `QualifiedTable` strictly validates both identifiers against `^[a-z_][a-z0-9_]{0,62}$`.
    let sql = format!("SELECT version, success, checksum FROM {qualified} ORDER BY version ASC");
    let rows: Vec<(i64, bool, Vec<u8>)> = sqlx::query_as(&sql).fetch_all(conn).await?;
    Ok(rows
        .into_iter()
        .map(|(version, success, checksum)| PgAppliedMigration {
            version,
            success,
            checksum,
        })
        .collect())
}

/// Verifies that the database's applied migration ledger exactly matches `expected` (all marked
/// `success = true`, exact version set, exact checksums).
pub async fn verify_migration_inventory(
    conn: &mut PgConnection,
    ledger_table: &QualifiedTable,
    expected: &[ExpectedMigration],
) -> Result<(), PgError> {
    let applied = load_applied_migrations(conn, ledger_table).await?;
    evaluate_migration_inventory(&applied, expected)?;
    Ok(())
}
