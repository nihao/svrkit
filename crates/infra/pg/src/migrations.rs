//! Schema-qualified native PostgreSQL migration runner (`"{schema}"._schema_migrations`)
//! verified with [`svrkit_core::migration::verify_applied_migrations`].

use sqlx::{Executor as _, PgConnection};
use svrkit_core::{
    AppliedMigrationRecord, Clock as _, EpochMs, MigrationRecord, migration_checksum_sha256,
    verify_applied_migrations,
};

use crate::error::PgError;
use crate::pool::PgPoolHandle;
use crate::schema::PgSchema;
use crate::timestamp::PgTimestamptz;
use crate::tx::PgTxEnv as _;

/// Canonical migration history table name (always schema-qualified in SQL).
pub const SCHEMA_MIGRATIONS_TABLE: &str = "_schema_migrations";

/// Declarative PostgreSQL schema migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgMigration {
    version: i64,
    description: String,
    sql: String,
    checksum_sha256: String,
}

impl PgMigration {
    /// Creates a [`PgMigration`] and computes its normalized SHA-256 checksum.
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

/// Persisted migration history row loaded from `"{schema}"._schema_migrations`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedPgMigration {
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

fn migration_lock_key(schema: &PgSchema) -> i64 {
    let digest =
        svrkit_core::crypto::sha256_slices(&[b"svrkit-pg:migrations:", schema.as_str().as_bytes()]);
    let mut buf = [0_u8; 8];
    if let Some(prefix) = digest.get(..8) {
        buf.copy_from_slice(prefix);
    }
    i64::from_be_bytes(buf)
}

/// Ensures `"{schema}"._schema_migrations` exists in `schema`.
pub async fn ensure_migrations_table(
    conn: &mut PgConnection,
    schema: &PgSchema,
) -> Result<(), PgError> {
    let qualified = schema.qualify_table(SCHEMA_MIGRATIONS_TABLE)?;
    let ddl = format!(
        "CREATE TABLE IF NOT EXISTS {qualified} (\
            version BIGINT PRIMARY KEY, \
            description TEXT NOT NULL, \
            checksum_sha256 TEXT NOT NULL, \
            applied_at TIMESTAMPTZ NOT NULL\
        )"
    );
    conn.execute(ddl.as_str()).await?;
    Ok(())
}

/// Loads all applied migrations from `"{schema}"._schema_migrations` ordered by `version ASC`.
pub async fn load_applied_migrations(
    conn: &mut PgConnection,
    schema: &PgSchema,
) -> Result<Vec<AppliedPgMigration>, PgError> {
    let qualified = schema.qualify_table(SCHEMA_MIGRATIONS_TABLE)?;
    let query = format!(
        "SELECT version, description, checksum_sha256, applied_at \
         FROM {qualified} \
         ORDER BY version ASC"
    );
    let rows: Vec<(i64, String, String, PgTimestamptz)> =
        sqlx::query_as(&query).fetch_all(conn).await?;
    Ok(rows
        .into_iter()
        .map(
            |(version, description, checksum_sha256, applied_at)| AppliedPgMigration {
                version,
                description,
                checksum_sha256,
                applied_at: applied_at.as_epoch_ms(),
            },
        )
        .collect())
}

/// Applies strictly ordered, SHA-256-verified migrations atomically inside a single transaction
/// serialized by a schema-scoped PostgreSQL advisory lock.
pub async fn apply_migrations(
    pool: &PgPoolHandle,
    schema: &PgSchema,
    migrations: &[PgMigration],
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
    migrations: &[PgMigration],
    now: EpochMs,
) -> Result<MigrationReport, PgError> {
    let lock_key = migration_lock_key(schema);
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(lock_key)
        .execute(&mut *conn)
        .await?;

    ensure_migrations_table(&mut *conn, schema).await?;
    let applied_rows = load_applied_migrations(&mut *conn, schema).await?;

    let expected_records: Vec<MigrationRecord> =
        migrations.iter().map(PgMigration::to_core_record).collect();
    let applied_records: Vec<AppliedMigrationRecord> = applied_rows
        .iter()
        .map(|row| AppliedMigrationRecord {
            version: row.version,
            name: row.description.clone(),
            checksum_sha256: row.checksum_sha256.clone(),
        })
        .collect();

    let pending_records = verify_applied_migrations(&expected_records, &applied_records)?;
    let qualified = schema.qualify_table(SCHEMA_MIGRATIONS_TABLE)?;
    let insert_sql = format!(
        "INSERT INTO {qualified} (version, description, checksum_sha256, applied_at) \
         VALUES ($1, $2, $3, $4)"
    );
    let applied_at = PgTimestamptz::from_epoch_ms(now);

    let mut newly_applied = Vec::with_capacity(pending_records.len());
    for pending in &pending_records {
        let Some(mig) = migrations.iter().find(|m| m.version == pending.version) else {
            continue;
        };
        sqlx::raw_sql(mig.sql()).execute(&mut *conn).await?;
        sqlx::query(&insert_sql)
            .bind(mig.version())
            .bind(mig.description())
            .bind(mig.checksum_sha256())
            .bind(applied_at)
            .execute(&mut *conn)
            .await?;
        newly_applied.push(mig.version());
    }

    Ok(MigrationReport {
        previously_applied: applied_rows.len(),
        newly_applied,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_lock_key_is_deterministic_and_schema_distinct()
    -> Result<(), Box<dyn std::error::Error>> {
        let s1 = PgSchema::parse("app_a")?;
        let s2 = PgSchema::parse("app_b")?;
        assert_eq!(migration_lock_key(&s1), migration_lock_key(&s1));
        assert_ne!(migration_lock_key(&s1), migration_lock_key(&s2));

        let m = PgMigration::new(1, "init", "SELECT 1;\r\n");
        assert_eq!(
            m.checksum_sha256(),
            migration_checksum_sha256("SELECT 1;\n")
        );
        Ok(())
    }
}
