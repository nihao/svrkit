//! PostgreSQL migration ledger inventory loading and readiness verification.

use sqlx::PgConnection;
use sqlx::migrate::Migrator;

use crate::error::PgError;
use crate::pure::{
    ExpectedMigration, MigrationDrift, PgAppliedMigration, QualifiedTable,
    evaluate_migration_inventory,
};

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
