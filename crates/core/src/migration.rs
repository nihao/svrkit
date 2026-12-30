//! Pure SHA-256 schema migration checksum computation and applied-history verification (`SK-AR-02`).

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::crypto::{constant_time_eq, sha256_hex};
use crate::time::EpochMs;

/// Default migration namespace assigned by [`NamespacedMigration::new`].
pub const DEFAULT_MIGRATION_NAMESPACE: &str = "app";

/// Declarative database schema migration scoped to an orthogonal `(namespace, version)` track.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespacedMigration {
    namespace: String,
    version: i64,
    description: String,
    sql: String,
    checksum_sha256: String,
}

impl NamespacedMigration {
    /// Creates a [`NamespacedMigration`] in the default `"app"` namespace and computes its
    /// normalized SHA-256 checksum.
    #[must_use]
    pub fn new(version: i64, description: impl Into<String>, sql: impl Into<String>) -> Self {
        Self::namespaced(DEFAULT_MIGRATION_NAMESPACE, version, description, sql)
    }

    /// Creates a [`NamespacedMigration`] in an explicit `namespace` (e.g. `"svrkit_pg"`,
    /// `"svrkit_outbox"`, or an external domain namespace) so version tracks never collide.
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
}

/// Persisted migration history row loaded from `_schema_migrations`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedNamespacedMigration {
    pub namespace: String,
    pub version: i64,
    pub description: String,
    pub checksum_sha256: String,
    pub applied_at: EpochMs,
}

/// Summary returned after executing schema migrations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MigrationReport {
    pub previously_applied: usize,
    pub newly_applied: Vec<i64>,
    /// Newly applied `(namespace, version)` entries in execution order.
    pub newly_applied_entries: Vec<(String, i64)>,
}

/// Verifies applied migration history across orthogonal `(namespace, version)` tracks and returns
/// the deterministic list of pending [`NamespacedMigration`]s to execute (preserving input order
/// across namespaces while verifying each namespace's strictly ascending version order).
pub fn verify_namespaced_migrations(
    expected: &[NamespacedMigration],
    applied: &[AppliedNamespacedMigration],
) -> Result<Vec<NamespacedMigration>, MigrationVerificationError> {
    let mut expected_by_ns: BTreeMap<&str, Vec<&NamespacedMigration>> = BTreeMap::new();
    for mig in expected {
        expected_by_ns.entry(mig.namespace()).or_default().push(mig);
    }

    let mut applied_by_ns: BTreeMap<&str, Vec<&AppliedNamespacedMigration>> = BTreeMap::new();
    for row in applied {
        applied_by_ns
            .entry(row.namespace.as_str())
            .or_default()
            .push(row);
    }

    // Fail closed if any applied row belongs to an unknown namespace not present in expected.
    for (ns, rows) in &applied_by_ns {
        if !expected_by_ns.contains_key(ns)
            && let Some(first) = rows.first()
        {
            return Err(MigrationVerificationError::UnknownAppliedMigration {
                namespace: (*ns).to_owned(),
                version: first.version,
                name: first.description.clone(),
            });
        }
    }

    let mut pending_keys: BTreeSet<(&str, i64)> = BTreeSet::new();
    for (ns, migs) in expected_by_ns {
        let applied_rows = applied_by_ns.get(ns).map_or(&[][..], Vec::as_slice);
        for version in verify_namespace_track(ns, &migs, applied_rows)? {
            pending_keys.insert((ns, version));
        }
    }
    let pending = expected
        .iter()
        .filter(|m| pending_keys.contains(&(m.namespace(), m.version())))
        .cloned()
        .collect();
    Ok(pending)
}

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

/// Errors returned when verifying applied schema migration history against expected definitions.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MigrationVerificationError {
    #[error(
        "expected migration list for namespace `{namespace}` contains non-strictly-increasing version {version}"
    )]
    UnsortedOrDuplicateExpectedVersion { namespace: String, version: i64 },
    #[error(
        "applied migration history for namespace `{namespace}` contains duplicate version {version}"
    )]
    DuplicateAppliedVersion { namespace: String, version: i64 },
    #[error(
        "applied migration `{namespace}` version {version} (`{name}`) is missing from expected migrations"
    )]
    UnknownAppliedMigration {
        namespace: String,
        version: i64,
        name: String,
    },
    #[error(
        "applied migration `{namespace}` version {version} has name `{applied}`, expected `{expected}`"
    )]
    NameMismatch {
        namespace: String,
        version: i64,
        expected: String,
        applied: String,
    },
    #[error(
        "applied migration `{namespace}` version {version} (`{name}`) checksum mismatch (expected {expected}, applied {applied})"
    )]
    ChecksumMismatch {
        namespace: String,
        version: i64,
        name: String,
        expected: String,
        applied: String,
    },
    #[error(
        "pending migration `{namespace}` version {version} (`{name}`) precedes already-applied version {applied_version}"
    )]
    OutOfOrderPendingMigration {
        namespace: String,
        version: i64,
        name: String,
        applied_version: i64,
    },
}

fn verify_namespace_track(
    namespace: &str,
    expected: &[&NamespacedMigration],
    applied: &[&AppliedNamespacedMigration],
) -> Result<Vec<i64>, MigrationVerificationError> {
    let mut prev_version: Option<i64> = None;
    let mut expected_by_version = BTreeMap::new();
    for &mig in expected {
        if prev_version.is_some_and(|prev| mig.version() <= prev) {
            return Err(
                MigrationVerificationError::UnsortedOrDuplicateExpectedVersion {
                    namespace: namespace.to_owned(),
                    version: mig.version(),
                },
            );
        }
        prev_version = Some(mig.version());
        expected_by_version.insert(mig.version(), mig);
    }

    let mut applied_by_version = BTreeMap::new();
    for &row in applied {
        if applied_by_version.insert(row.version, row).is_some() {
            return Err(MigrationVerificationError::DuplicateAppliedVersion {
                namespace: namespace.to_owned(),
                version: row.version,
            });
        }
        let Some(&exp) = expected_by_version.get(&row.version) else {
            return Err(MigrationVerificationError::UnknownAppliedMigration {
                namespace: namespace.to_owned(),
                version: row.version,
                name: row.description.clone(),
            });
        };
        if exp.description() != row.description {
            return Err(MigrationVerificationError::NameMismatch {
                namespace: namespace.to_owned(),
                version: row.version,
                expected: exp.description().to_owned(),
                applied: row.description.clone(),
            });
        }
        if !constant_time_eq(
            exp.checksum_sha256().as_bytes(),
            row.checksum_sha256.as_bytes(),
        ) {
            return Err(MigrationVerificationError::ChecksumMismatch {
                namespace: namespace.to_owned(),
                version: row.version,
                name: exp.description().to_owned(),
                expected: exp.checksum_sha256().to_owned(),
                applied: row.checksum_sha256.clone(),
            });
        }
    }

    let highest_applied = applied_by_version.keys().next_back().copied();
    let mut pending = Vec::new();
    for &mig in expected {
        if !applied_by_version.contains_key(&mig.version()) {
            if let Some(applied_version) = highest_applied
                && mig.version() < applied_version
            {
                return Err(MigrationVerificationError::OutOfOrderPendingMigration {
                    namespace: namespace.to_owned(),
                    version: mig.version(),
                    name: mig.description().to_owned(),
                    applied_version,
                });
            }
            pending.push(mig.version());
        }
    }

    Ok(pending)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn applied_row(
        namespace: &str,
        version: i64,
        description: &str,
        checksum_sha256: &str,
    ) -> AppliedNamespacedMigration {
        AppliedNamespacedMigration {
            namespace: namespace.to_owned(),
            version,
            description: description.to_owned(),
            checksum_sha256: checksum_sha256.to_owned(),
            applied_at: EpochMs::from_millis(100),
        }
    }

    #[test]
    fn checksum_normalizes_crlf_and_verify_detects_drift_and_pending() {
        let lf = "CREATE TABLE foo (id INT);\n";
        let crlf = "CREATE TABLE foo (id INT);\r\n";
        assert_eq!(
            migration_checksum_sha256(lf),
            migration_checksum_sha256(crlf)
        );

        let m1 = NamespacedMigration::new(1, "init", lf);
        let m2 = NamespacedMigration::new(2, "add_idx", "CREATE INDEX i ON foo(id);");
        let applied = vec![applied_row("app", 1, "init", m1.checksum_sha256())];

        let pending = verify_namespaced_migrations(&[m1.clone(), m2.clone()], &applied).unwrap();
        assert_eq!(pending, vec![m2.clone()]);

        // Tampered checksum fails closed.
        let tampered = vec![applied_row("app", 1, "init", "0000")];
        assert!(matches!(
            verify_namespaced_migrations(&[m1.clone(), m2.clone()], &tampered),
            Err(MigrationVerificationError::ChecksumMismatch { version: 1, .. })
        ));

        // Unknown applied version fails closed.
        let extra = vec![applied_row("app", 99, "rogue", m1.checksum_sha256())];
        assert!(matches!(
            verify_namespaced_migrations(std::slice::from_ref(&m1), &extra),
            Err(MigrationVerificationError::UnknownAppliedMigration { version: 99, .. })
        ));

        // Out-of-order pending migration before highest applied fails closed.
        let skipped = vec![applied_row("app", 2, "add_idx", m2.checksum_sha256())];
        assert!(matches!(
            verify_namespaced_migrations(&[m1, m2], &skipped),
            Err(MigrationVerificationError::OutOfOrderPendingMigration {
                version: 1,
                applied_version: 2,
                ..
            })
        ));
    }

    #[test]
    fn namespaced_migrations_verify_orthogonal_tracks_and_reject_unknown_namespace() {
        let app1 = NamespacedMigration::new(1, "init_orders", "CREATE TABLE orders(id INT);");
        let app2 = NamespacedMigration::new(2, "add_idx", "CREATE INDEX idx ON orders(id);");
        let outbox1 = NamespacedMigration::namespaced(
            "svrkit_outbox",
            1,
            "outbox_jobs",
            "CREATE TABLE outbox_jobs(id TEXT);",
        );
        let applied = vec![AppliedNamespacedMigration {
            namespace: "app".to_owned(),
            version: 1,
            description: "init_orders".to_owned(),
            checksum_sha256: app1.checksum_sha256().to_owned(),
            applied_at: EpochMs::from_millis(100),
        }];

        let pending =
            verify_namespaced_migrations(&[app1.clone(), app2.clone(), outbox1.clone()], &applied)
                .unwrap();
        assert_eq!(pending, vec![app2, outbox1.clone()]);

        let rogue = vec![AppliedNamespacedMigration {
            namespace: "rogue_ns".to_owned(),
            version: 1,
            description: "rogue".to_owned(),
            checksum_sha256: "abcd".to_owned(),
            applied_at: EpochMs::from_millis(100),
        }];
        assert!(matches!(
            verify_namespaced_migrations(std::slice::from_ref(&app1), &rogue),
            Err(MigrationVerificationError::UnknownAppliedMigration {
                ref namespace,
                version: 1,
                ..
            }) if namespace == "rogue_ns"
        ));

        let drifted_outbox = vec![applied_row("svrkit_outbox", 1, "wrong_name", "abcd")];
        assert!(matches!(
            verify_namespaced_migrations(&[app1.clone(), outbox1.clone()], &drifted_outbox),
            Err(MigrationVerificationError::NameMismatch {
                ref namespace,
                version: 1,
                ..
            }) if namespace == "svrkit_outbox"
        ));

        let tampered_outbox = vec![applied_row("svrkit_outbox", 1, "outbox_jobs", "bad_hash")];
        let err = verify_namespaced_migrations(&[app1, outbox1.clone()], &tampered_outbox)
            .expect_err("tampered outbox checksum");
        assert!(matches!(
            err,
            MigrationVerificationError::ChecksumMismatch {
                ref namespace,
                version: 1,
                ..
            } if namespace == "svrkit_outbox"
        ));
        assert!(err.to_string().contains("svrkit_outbox"));

        let dup_expected = vec![outbox1.clone(), outbox1];
        assert!(matches!(
            verify_namespaced_migrations(&dup_expected, &[]),
            Err(MigrationVerificationError::UnsortedOrDuplicateExpectedVersion {
                ref namespace,
                version: 1,
            }) if namespace == "svrkit_outbox"
        ));
    }
}
