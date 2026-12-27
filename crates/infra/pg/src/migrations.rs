//! Schema-qualified native PostgreSQL migration runner (`"{schema}"._schema_migrations`)
//! supporting orthogonal `(namespace, version)` migration tracks verified with
//! [`svrkit_core::migration::verify_applied_migrations`].

use std::collections::HashMap;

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

/// Default migration namespace assigned by [`PgMigration::new`].
pub const DEFAULT_MIGRATION_NAMESPACE: &str = "app";

/// Declarative PostgreSQL schema migration scoped to a `(namespace, version)` track.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgMigration {
    namespace: String,
    version: i64,
    description: String,
    sql: String,
    checksum_sha256: String,
}

impl PgMigration {
    /// Creates a [`PgMigration`] in the default `"app"` namespace and computes its normalized
    /// SHA-256 checksum.
    #[must_use]
    pub fn new(version: i64, description: impl Into<String>, sql: impl Into<String>) -> Self {
        Self::namespaced(DEFAULT_MIGRATION_NAMESPACE, version, description, sql)
    }

    /// Creates a [`PgMigration`] in an explicit `namespace` (for example `"svrkit_pg"`,
    /// `"svrkit_outbox"`, or an external domain namespace) so framework/mechanism version tracks never collide
    /// with application migrations.
    #[must_use]
    pub fn namespaced(
        namespace: impl Into<String>,
        version: i64,
        description: impl Into<String>,
        sql: impl Into<String>,
    ) -> Self {
        let ns = namespace.into();
        let effective_ns = if ns.trim().is_empty() {
            DEFAULT_MIGRATION_NAMESPACE.to_owned()
        } else {
            ns
        };
        let sql_str = sql.into();
        let checksum_sha256 = migration_checksum_sha256(&sql_str);
        Self {
            namespace: effective_ns,
            version,
            description: description.into(),
            sql: sql_str,
            checksum_sha256,
        }
    }

    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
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
    pub namespace: String,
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

/// Ensures `"{schema}"._schema_migrations` exists in `schema` with `(namespace, version)` primary
/// key, transparently upgrading legacy single-column `(version)` tables in place.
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

    let has_namespace: bool = sqlx::query_scalar(
        "SELECT EXISTS(\
             SELECT 1 \
             FROM pg_catalog.pg_attribute a \
             JOIN pg_catalog.pg_class c ON c.oid = a.attrelid \
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = $1 AND c.relname = $2 AND a.attname = 'namespace' \
               AND NOT a.attisdropped\
         )",
    )
    .bind(schema.as_str())
    .bind(SCHEMA_MIGRATIONS_TABLE)
    .fetch_one(&mut *conn)
    .await?;

    if !has_namespace {
        let add_col =
            format!("ALTER TABLE {qualified} ADD COLUMN namespace TEXT NOT NULL DEFAULT 'app'");
        conn.execute(add_col.as_str()).await?;

        let old_pk: Option<String> = sqlx::query_scalar(
            "SELECT con.conname \
             FROM pg_catalog.pg_constraint con \
             JOIN pg_catalog.pg_class c ON c.oid = con.conrelid \
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = $1 AND c.relname = $2 AND con.contype = 'p'",
        )
        .bind(schema.as_str())
        .bind(SCHEMA_MIGRATIONS_TABLE)
        .fetch_optional(&mut *conn)
        .await?;

        if let Some(pk_name) = old_pk {
            let escaped_pk = pk_name.replace('"', "\"\"");
            let drop_pk = format!("ALTER TABLE {qualified} DROP CONSTRAINT \"{escaped_pk}\"");
            conn.execute(drop_pk.as_str()).await?;
        }
        let add_pk = format!("ALTER TABLE {qualified} ADD PRIMARY KEY (namespace, version)");
        conn.execute(add_pk.as_str()).await?;
    }

    Ok(())
}

/// Loads all applied migrations from `"{schema}"._schema_migrations` ordered by
/// `(namespace ASC, version ASC)`.
pub async fn load_applied_migrations(
    conn: &mut PgConnection,
    schema: &PgSchema,
) -> Result<Vec<AppliedPgMigration>, PgError> {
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
            |(namespace, version, description, checksum_sha256, applied_at)| AppliedPgMigration {
                namespace,
                version,
                description,
                checksum_sha256,
                applied_at: applied_at.as_epoch_ms(),
            },
        )
        .collect())
}

/// Applies strictly ordered, SHA-256-verified migrations per namespace atomically inside a single
/// transaction serialized by a schema-scoped PostgreSQL advisory lock.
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

    let mut namespace_order: Vec<&str> = Vec::new();
    let mut expected_by_ns: HashMap<&str, Vec<&PgMigration>> = HashMap::new();
    for mig in migrations {
        let ns = mig.namespace();
        if !expected_by_ns.contains_key(ns) {
            namespace_order.push(ns);
        }
        expected_by_ns.entry(ns).or_default().push(mig);
    }

    let mut applied_by_ns: HashMap<&str, Vec<&AppliedPgMigration>> = HashMap::new();
    for row in &applied_rows {
        let ns = row.namespace.as_str();
        if !expected_by_ns.contains_key(ns) && !applied_by_ns.contains_key(ns) {
            namespace_order.push(ns);
        }
        applied_by_ns.entry(ns).or_default().push(row);
    }

    let qualified = schema.qualify_table(SCHEMA_MIGRATIONS_TABLE)?;
    let insert_sql = format!(
        "INSERT INTO {qualified} (namespace, version, description, checksum_sha256, applied_at) \
         VALUES ($1, $2, $3, $4, $5)"
    );
    let applied_at = PgTimestamptz::from_epoch_ms(now);

    let mut pending_to_run: Vec<&PgMigration> = Vec::new();
    for ns in namespace_order {
        let expected_list = expected_by_ns.get(ns).map(Vec::as_slice).unwrap_or(&[]);
        let applied_list = applied_by_ns.get(ns).map(Vec::as_slice).unwrap_or(&[]);
        let expected_records: Vec<MigrationRecord> =
            expected_list.iter().map(|m| m.to_core_record()).collect();
        let applied_records: Vec<AppliedMigrationRecord> = applied_list
            .iter()
            .map(|row| AppliedMigrationRecord {
                version: row.version,
                name: row.description.clone(),
                checksum_sha256: row.checksum_sha256.clone(),
            })
            .collect();

        let pending_records = verify_applied_migrations(&expected_records, &applied_records)?;
        for pending in &pending_records {
            if let Some(&mig) = expected_list.iter().find(|m| m.version == pending.version) {
                pending_to_run.push(mig);
            }
        }
    }

    let mut newly_applied = Vec::with_capacity(pending_to_run.len());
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
