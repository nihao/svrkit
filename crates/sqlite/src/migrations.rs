//! Native SQLite schema migration runner (`_schema_migrations`) supporting orthogonal
//! `(namespace, version)` tracks verified via [`svrkit_core::verify_applied_migrations`].

use std::collections::HashMap;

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

/// Default migration namespace assigned by [`SqliteMigration::new`].
pub const DEFAULT_MIGRATION_NAMESPACE: &str = "app";

/// Declarative SQLite schema migration scoped to a `(namespace, version)` track with normalized
/// SHA-256 checksum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteMigration {
    namespace: String,
    version: i64,
    description: String,
    sql: String,
    checksum_sha256: String,
}

impl SqliteMigration {
    /// Creates a [`SqliteMigration`] in the default `"app"` namespace and computes its normalized
    /// SHA-256 checksum.
    #[must_use]
    pub fn new(version: i64, description: impl Into<String>, sql: impl Into<String>) -> Self {
        Self::namespaced(DEFAULT_MIGRATION_NAMESPACE, version, description, sql)
    }

    /// Creates a [`SqliteMigration`] in an explicit `namespace` (for example `"svrkit_sqlite"` or
    /// `"svrkit_outbox"`) so framework/extension tracks never collide with application versions.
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

/// Persisted migration history row loaded from `_schema_migrations`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedSqliteMigration {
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
) -> Result<Vec<AppliedSqliteMigration>, SqliteError> {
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
                AppliedSqliteMigration {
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

    let mut namespace_order: Vec<&str> = Vec::new();
    let mut expected_by_ns: HashMap<&str, Vec<&SqliteMigration>> = HashMap::new();
    for mig in migrations {
        let ns = mig.namespace();
        if !expected_by_ns.contains_key(ns) {
            namespace_order.push(ns);
        }
        expected_by_ns.entry(ns).or_default().push(mig);
    }

    let mut applied_by_ns: HashMap<&str, Vec<&AppliedSqliteMigration>> = HashMap::new();
    for row in &applied_rows {
        let ns = row.namespace.as_str();
        if !expected_by_ns.contains_key(ns) && !applied_by_ns.contains_key(ns) {
            namespace_order.push(ns);
        }
        applied_by_ns.entry(ns).or_default().push(row);
    }

    let mut pending_to_run: Vec<&SqliteMigration> = Vec::new();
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
