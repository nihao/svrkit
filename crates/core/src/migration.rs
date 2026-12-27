//! Pure SHA-256 schema migration checksum computation and applied-history verification (`SK-AR-02`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::crypto::{constant_time_eq, sha256_hex};

/// Computes the deterministic lowercase SHA-256 hex digest of a SQL migration script.
///
/// Normalizes `\r\n` line endings to `\n` so cross-platform checkouts produce identical checksums.
#[must_use]
pub fn migration_checksum_sha256(sql: &str) -> String {
    if sql.contains('\r') {
        let normalized = sql.replace("\r\n", "\n");
        sha256_hex(normalized.as_bytes())
    } else {
        sha256_hex(sql.as_bytes())
    }
}

/// Expected schema migration descriptor declared by the application or crate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationRecord {
    pub version: i64,
    pub name: String,
    pub checksum_sha256: String,
}

impl MigrationRecord {
    /// Constructs a [`MigrationRecord`] computing [`migration_checksum_sha256`] from `sql`.
    #[must_use]
    pub fn from_sql(version: i64, name: impl Into<String>, sql: &str) -> Self {
        Self {
            version,
            name: name.into(),
            checksum_sha256: migration_checksum_sha256(sql),
        }
    }
}

/// Historical migration row previously recorded in `_schema_migrations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedMigrationRecord {
    pub version: i64,
    pub name: String,
    pub checksum_sha256: String,
}

/// Errors returned when verifying applied schema migration history against expected definitions.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MigrationVerificationError {
    #[error("expected migration list contains non-strictly-increasing version {version}")]
    UnsortedOrDuplicateExpectedVersion { version: i64 },
    #[error("applied migration history contains duplicate version {version}")]
    DuplicateAppliedVersion { version: i64 },
    #[error("applied migration version {version} (`{name}`) is missing from expected migrations")]
    UnknownAppliedMigration { version: i64, name: String },
    #[error("applied migration version {version} has name `{applied}`, expected `{expected}`")]
    NameMismatch {
        version: i64,
        expected: String,
        applied: String,
    },
    #[error(
        "applied migration version {version} (`{name}`) checksum mismatch (expected {expected}, applied {applied})"
    )]
    ChecksumMismatch {
        version: i64,
        name: String,
        expected: String,
        applied: String,
    },
    #[error(
        "pending migration version {version} (`{name}`) precedes already-applied version {applied_version}"
    )]
    OutOfOrderPendingMigration {
        version: i64,
        name: String,
        applied_version: i64,
    },
}

/// Verifies `applied` migration history against strictly ascending `expected` migrations and
/// returns the ordered list of pending [`MigrationRecord`]s yet to be applied.
pub fn verify_applied_migrations(
    expected: &[MigrationRecord],
    applied: &[AppliedMigrationRecord],
) -> Result<Vec<MigrationRecord>, MigrationVerificationError> {
    let mut prev_version: Option<i64> = None;
    let mut expected_by_version = BTreeMap::new();
    for mig in expected {
        if prev_version.is_some_and(|prev| mig.version <= prev) {
            return Err(
                MigrationVerificationError::UnsortedOrDuplicateExpectedVersion {
                    version: mig.version,
                },
            );
        }
        prev_version = Some(mig.version);
        expected_by_version.insert(mig.version, mig);
    }

    let mut applied_by_version = BTreeMap::new();
    for row in applied {
        if applied_by_version.insert(row.version, row).is_some() {
            return Err(MigrationVerificationError::DuplicateAppliedVersion {
                version: row.version,
            });
        }
        let Some(exp) = expected_by_version.get(&row.version) else {
            return Err(MigrationVerificationError::UnknownAppliedMigration {
                version: row.version,
                name: row.name.clone(),
            });
        };
        if exp.name != row.name {
            return Err(MigrationVerificationError::NameMismatch {
                version: row.version,
                expected: exp.name.clone(),
                applied: row.name.clone(),
            });
        }
        if !constant_time_eq(
            exp.checksum_sha256.as_bytes(),
            row.checksum_sha256.as_bytes(),
        ) {
            return Err(MigrationVerificationError::ChecksumMismatch {
                version: row.version,
                name: exp.name.clone(),
                expected: exp.checksum_sha256.clone(),
                applied: row.checksum_sha256.clone(),
            });
        }
    }

    let highest_applied = applied_by_version.keys().next_back().copied();
    let mut pending = Vec::new();
    for mig in expected {
        if !applied_by_version.contains_key(&mig.version) {
            if let Some(applied_version) = highest_applied
                && mig.version < applied_version
            {
                return Err(MigrationVerificationError::OutOfOrderPendingMigration {
                    version: mig.version,
                    name: mig.name.clone(),
                    applied_version,
                });
            }
            pending.push(mig.clone());
        }
    }

    Ok(pending)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_normalizes_crlf_and_verify_detects_drift_and_pending() {
        let lf = "CREATE TABLE foo (id INT);\n";
        let crlf = "CREATE TABLE foo (id INT);\r\n";
        assert_eq!(
            migration_checksum_sha256(lf),
            migration_checksum_sha256(crlf)
        );

        let m1 = MigrationRecord::from_sql(1, "init", lf);
        let m2 = MigrationRecord::from_sql(2, "add_idx", "CREATE INDEX i ON foo(id);");
        let applied = vec![AppliedMigrationRecord {
            version: 1,
            name: "init".into(),
            checksum_sha256: m1.checksum_sha256.clone(),
        }];

        let pending = verify_applied_migrations(&[m1.clone(), m2.clone()], &applied).unwrap();
        assert_eq!(pending, vec![m2.clone()]);

        // Tampered checksum fails closed.
        let tampered = vec![AppliedMigrationRecord {
            version: 1,
            name: "init".into(),
            checksum_sha256: "0000".into(),
        }];
        assert!(matches!(
            verify_applied_migrations(&[m1.clone(), m2.clone()], &tampered),
            Err(MigrationVerificationError::ChecksumMismatch { version: 1, .. })
        ));

        // Unknown applied version fails closed.
        let extra = vec![AppliedMigrationRecord {
            version: 99,
            name: "rogue".into(),
            checksum_sha256: m1.checksum_sha256.clone(),
        }];
        assert!(matches!(
            verify_applied_migrations(std::slice::from_ref(&m1), &extra),
            Err(MigrationVerificationError::UnknownAppliedMigration { version: 99, .. })
        ));

        // Out-of-order pending migration before highest applied fails closed.
        let skipped = vec![AppliedMigrationRecord {
            version: 2,
            name: "add_idx".into(),
            checksum_sha256: m2.checksum_sha256.clone(),
        }];
        assert!(matches!(
            verify_applied_migrations(&[m1, m2], &skipped),
            Err(MigrationVerificationError::OutOfOrderPendingMigration {
                version: 1,
                applied_version: 2,
                ..
            })
        ));
    }
}
