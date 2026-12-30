//! Schema-qualified native PostgreSQL migration runner (`"{schema}"._schema_migrations`)
//! supporting orthogonal `(namespace, version)` migration tracks verified via
//! [`svrkit_core::verify_namespaced_migrations`].

use sqlx::{Executor as _, PgConnection};
use svrkit_core::{
    AppliedNamespacedMigration, Clock as _, EpochMs, MigrationReport, NamespacedMigration,
    verify_namespaced_migrations,
};

use crate::pg::error::PgError;
use crate::pg::pool::PgPoolHandle;
use crate::pg::schema::PgSchema;
use crate::pg::timestamp::PgTimestamptz;
use crate::pg::tx::PgTxEnv as _;

/// Canonical migration history table name (always schema-qualified in SQL).
pub const SCHEMA_MIGRATIONS_TABLE: &str = "_schema_migrations";

fn migration_lock_key(schema: &PgSchema) -> i64 {
    // Wire-protocol advisory lock domain separator: never rename across releases, or rolling
    // upgrades sharing a PostgreSQL database will acquire disjoint advisory locks.
    let digest =
        svrkit_core::crypto::sha256_slices(&[b"svrkit-pg:migrations:", schema.as_str().as_bytes()]);
    let mut buf = [0_u8; 8];
    if let Some(prefix) = digest.get(..8) {
        buf.copy_from_slice(prefix);
    }
    i64::from_be_bytes(buf)
}

/// Ensures `"{schema}"._schema_migrations` exists in `schema` with `(namespace, version)` primary
/// key.
pub async fn ensure_migrations_table(
    conn: &mut PgConnection,
    schema: &PgSchema,
) -> Result<(), PgError> {
    let qualified = schema.qualify_table(SCHEMA_MIGRATIONS_TABLE)?;
    let ddl = format!(
        "CREATE TABLE IF NOT EXISTS {qualified} (\
            namespace TEXT NOT NULL DEFAULT 'app', \
            version BIGINT NOT NULL, \
            description TEXT NOT NULL, \
            checksum_sha256 TEXT NOT NULL, \
            applied_at TIMESTAMPTZ NOT NULL, \
            PRIMARY KEY (namespace, version)\
        )"
    );
    conn.execute(ddl.as_str()).await?;
    Ok(())
}

/// Loads all applied migrations from `"{schema}"._schema_migrations` ordered by
/// `(namespace ASC, version ASC)`.
pub async fn load_applied_migrations(
    conn: &mut PgConnection,
    schema: &PgSchema,
) -> Result<Vec<AppliedNamespacedMigration>, PgError> {
    let qualified = schema.qualify_table(SCHEMA_MIGRATIONS_TABLE)?;
    let query = format!(
        "SELECT namespace, version, description, checksum_sha256, applied_at \
         FROM {qualified} \
         ORDER BY namespace ASC, version ASC"
    );
    let rows: Vec<(String, i64, String, String, PgTimestamptz)> =
        sqlx::query_as(&query).fetch_all(conn).await?;
    Ok(rows
        .into_iter()
        .map(
            |(namespace, version, description, checksum_sha256, applied_at)| {
                AppliedNamespacedMigration {
                    namespace,
                    version,
                    description,
                    checksum_sha256,
                    applied_at: applied_at.as_epoch_ms(),
                }
            },
        )
        .collect())
}

/// Applies strictly ordered, SHA-256-verified migrations per namespace atomically inside a single
/// transaction serialized by a schema-scoped PostgreSQL advisory lock.
pub async fn apply_migrations(
    pool: &PgPoolHandle,
    schema: &PgSchema,
    migrations: &[NamespacedMigration],
) -> Result<MigrationReport, PgError> {
    let now = pool.clock().now_ms();
    let mut tx = pool.begin().await?;
    let report = apply_migrations_in_conn(tx.conn(), schema, migrations, now).await?;
    tx.commit().await?;
    Ok(report)
}

/// Applies migrations using an existing open transaction connection.
pub async fn apply_migrations_in_conn(
    conn: &mut PgConnection,
    schema: &PgSchema,
    migrations: &[NamespacedMigration],
    now: EpochMs,
) -> Result<MigrationReport, PgError> {
    let lock_key = migration_lock_key(schema);
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(lock_key)
        .execute(&mut *conn)
        .await?;

    ensure_migrations_table(&mut *conn, schema).await?;
    let applied_rows = load_applied_migrations(&mut *conn, schema).await?;
    let pending_to_run = verify_namespaced_migrations(migrations, &applied_rows)?;

    let qualified = schema.qualify_table(SCHEMA_MIGRATIONS_TABLE)?;
    let insert_sql = format!(
        "INSERT INTO {qualified} (namespace, version, description, checksum_sha256, applied_at) \
         VALUES ($1, $2, $3, $4, $5)"
    );
    let applied_at = PgTimestamptz::from_epoch_ms(now);

    let mut newly_applied = Vec::with_capacity(pending_to_run.len());
    let mut newly_applied_entries = Vec::with_capacity(pending_to_run.len());
    for mig in pending_to_run {
        sqlx::raw_sql(mig.sql()).execute(&mut *conn).await?;
        sqlx::query(&insert_sql)
            .bind(mig.namespace())
            .bind(mig.version())
            .bind(mig.description())
            .bind(mig.checksum_sha256())
            .bind(applied_at)
            .execute(&mut *conn)
            .await?;
        newly_applied.push(mig.version());
        newly_applied_entries.push((mig.namespace().to_owned(), mig.version()));
    }

    Ok(MigrationReport {
        previously_applied: applied_rows.len(),
        newly_applied,
        newly_applied_entries,
    })
}

#[cfg(test)]
mod tests {
    use svrkit_core::migration_checksum_sha256;

    use super::*;

    #[test]
    fn migration_lock_key_is_deterministic_and_schema_distinct()
    -> Result<(), Box<dyn std::error::Error>> {
        let s1 = PgSchema::parse("app_a")?;
        let s2 = PgSchema::parse("app_b")?;
        assert_eq!(migration_lock_key(&s1), 2_549_926_594_900_853_155);
        assert_ne!(migration_lock_key(&s1), migration_lock_key(&s2));

        let m = NamespacedMigration::new(1, "init", "SELECT 1;\r\n");
        assert_eq!(
            m.checksum_sha256(),
            migration_checksum_sha256("SELECT 1;\n")
        );
        Ok(())
    }
}
