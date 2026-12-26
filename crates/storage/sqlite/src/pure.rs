//! Pure, zero-I/O migration planning, checksum calculation, and scope-key formatting.

use svrkit_core::crypto::{constant_time_eq, sha256_hex};
use svrkit_core::{DataIntegrityError, IdempotencyScope};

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

/// Deprecated alias for [`SqliteAppliedMigration`].
#[deprecated(since = "0.4.0", note = "use `SqliteAppliedMigration` instead")]
pub type AppliedMigration = SqliteAppliedMigration;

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

/// Formats a validated [`IdempotencyScope`] into a deterministic `scope_key` string
/// for two-column `(scope_key, idempotency_key)` SQLite primary keys.
#[must_use]
pub fn scope_key_from_scope(scope: &IdempotencyScope) -> String {
    if scope.is_global() {
        "GLOBAL".to_owned()
    } else {
        format!("{}:{}", scope.scope_kind(), scope.scope_key())
    }
}

/// Verifies `planned` migrations against already `applied` `_schema_migrations` rows and returns
/// the strictly ordered slice of pending migrations to execute.
///
/// Rejects as [`DataIntegrityError`]:
/// - Non-positive versions, blank names/SQL, duplicate or out-of-order planned versions
/// - Malformed, duplicate, or out-of-order rows in `_schema_migrations`
/// - Missing migration definitions (`applied.len() > planned.len()`)
/// - History gaps or out-of-order insertions (`applied[i].version != planned[i].version`)
/// - Renamed migration history (`applied[i].name != planned[i].name`)
/// - Tampered SQL (`applied[i].checksum_sha256 != sha256_hex(planned[i].sql)`)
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
        // Tampered SQL
        let m1_tampered = Migration::new(1, "init", "CREATE TABLE items (id TEXT PRIMARY KEY);");
        let err = plan_migrations(&[m1_tampered], &[applied(M1)]).unwrap_err();
        assert_eq!(err.entity, "_schema_migrations");
        assert_eq!(err.field, "checksum_sha256");

        // Renamed migration
        let m1_renamed = Migration::new(1, "init_v2", M1.sql);
        let err = plan_migrations(&[m1_renamed], &[applied(M1)]).unwrap_err();
        assert_eq!(err.field, "name");

        // Missing migration definition (applied has v1, v2; planned only has v1)
        let err = plan_migrations(&[M1], &[applied(M1), applied(M2)]).unwrap_err();
        assert_eq!(err.field, "history");

        // History gap / inserted earlier migration (applied has v1, v3; planned has v1, v2, v3)
        let err = plan_migrations(&[M1, M2, M3], &[applied(M1), applied(M3)]).unwrap_err();
        assert_eq!(err.field, "version");

        // Duplicate planned version
        let err = plan_migrations(&[M1, M1], &[]).unwrap_err();
        assert_eq!(err.field, "version");

        // Unsorted planned versions
        let err = plan_migrations(&[M2, M1], &[]).unwrap_err();
        assert_eq!(err.field, "version");

        // Duplicate applied history rows
        let err = plan_migrations(&[M1, M2], &[applied(M1), applied(M1)]).unwrap_err();
        assert_eq!(err.field, "version");

        // Invalid checksum stored in history
        let bad_hash = SqliteAppliedMigration {
            checksum_sha256: "not-a-sha256".to_owned(),
            ..applied(M1)
        };
        let err = plan_migrations(&[M1], &[bad_hash]).unwrap_err();
        assert_eq!(err.field, "checksum_sha256");
    }

    #[test]
    fn scope_key_from_scope_formats_global_and_scoped_deterministically() {
        assert_eq!(scope_key_from_scope(&IdempotencyScope::GLOBAL), "GLOBAL");
        let tenant = IdempotencyScope::new("TENANT", "acme-42").unwrap();
        assert_eq!(scope_key_from_scope(&tenant), "TENANT:acme-42");
    }
}
