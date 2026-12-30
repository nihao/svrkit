//! Validated PostgreSQL schema & table identifiers (`<= 63` bytes, `[a-z_][a-z0-9_]*`) and
//! hardened [`PgSearchPath`] posture (`pg_catalog` pinned first).

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use svrkit_core::{ApplicationError, CommitPhase, RetryClass, SafeDiagnosticError};

/// Maximum byte length of a PostgreSQL identifier (`NAMEDATALEN - 1`).
pub const MAX_PG_IDENTIFIER_LEN: usize = 63;

/// Error returned when parsing an invalid PostgreSQL schema or table identifier.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PgIdentifierError {
    #[error("PostgreSQL identifier must not be empty")]
    Empty,
    #[error("PostgreSQL identifier length {len} exceeds maximum {max} bytes")]
    TooLong { len: usize, max: usize },
    #[error("PostgreSQL identifier must match `[a-z_][a-z0-9_]*`")]
    InvalidCharacters,
    #[error("qualified PostgreSQL table must have exact form `schema.table`")]
    InvalidQualifiedTable,
}

impl SafeDiagnosticError for PgIdentifierError {
    fn retry_class(&self, _phase: CommitPhase) -> RetryClass {
        RetryClass::Permanent
    }
}

impl From<PgIdentifierError> for ApplicationError {
    fn from(err: PgIdentifierError) -> Self {
        Self::internal_with_diagnostic(err)
    }
}

/// Validates a strict lowercase PostgreSQL identifier (`1..=63` bytes, `[a-z_][a-z0-9_]*`).
pub fn validate_pg_identifier(raw: &str) -> Result<(), PgIdentifierError> {
    if raw.is_empty() {
        return Err(PgIdentifierError::Empty);
    }
    if raw.len() > MAX_PG_IDENTIFIER_LEN {
        return Err(PgIdentifierError::TooLong {
            len: raw.len(),
            max: MAX_PG_IDENTIFIER_LEN,
        });
    }
    let mut bytes = raw.bytes();
    let Some(first) = bytes.next() else {
        return Err(PgIdentifierError::Empty);
    };
    if !(first.is_ascii_lowercase() || first == b'_') {
        return Err(PgIdentifierError::InvalidCharacters);
    }
    if !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
        return Err(PgIdentifierError::InvalidCharacters);
    }
    Ok(())
}

/// Validated PostgreSQL schema identifier (`1..=63` bytes, `[a-z_][a-z0-9_]*`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PgSchema(String);

impl PgSchema {
    /// Parses and validates `raw` as a strict PostgreSQL schema identifier.
    pub fn parse(raw: &str) -> Result<Self, PgIdentifierError> {
        validate_pg_identifier(raw)?;
        Ok(Self(raw.to_owned()))
    }

    /// Returns the default `"app"` PostgreSQL schema identifier.
    #[must_use]
    pub(crate) fn default_app() -> Self {
        Self("app".to_owned())
    }

    /// Returns the unquoted schema identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the safely double-quoted SQL schema identifier (`"<schema>"`).
    #[must_use]
    pub fn quoted(&self) -> String {
        format!("\"{}\"", self.0)
    }

    /// Formats a validated schema-qualified table reference (`"<schema>"."<table>"`).
    pub fn qualify_table(&self, table: &str) -> Result<String, PgIdentifierError> {
        validate_pg_identifier(table)?;
        Ok(format!("\"{}\".\"{table}\"", self.0))
    }

    /// Consumes the wrapper and returns the inner `String`.
    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Display for PgSchema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for PgSchema {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for PgSchema {
    type Err = PgIdentifierError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for PgSchema {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for PgSchema {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Validated `schema.table` reference used in privilege policies and DDL assertions.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QualifiedTable {
    schema: PgSchema,
    table: String,
}

impl QualifiedTable {
    /// Parses a `schema.table` string with strict PostgreSQL identifier validation on both parts.
    pub fn parse(raw: &str) -> Result<Self, PgIdentifierError> {
        let Some((schema_raw, table_raw)) = raw.split_once('.') else {
            return Err(PgIdentifierError::InvalidQualifiedTable);
        };
        if table_raw.contains('.') {
            return Err(PgIdentifierError::InvalidQualifiedTable);
        }
        let schema = PgSchema::parse(schema_raw)?;
        validate_pg_identifier(table_raw)?;
        Ok(Self {
            schema,
            table: table_raw.to_owned(),
        })
    }

    #[must_use]
    pub const fn schema(&self) -> &PgSchema {
        &self.schema
    }

    #[must_use]
    pub fn table(&self) -> &str {
        &self.table
    }

    /// Formats the canonical unquoted `schema.table` string for `to_regclass($1)` binding.
    #[must_use]
    pub fn as_regclass_name(&self) -> String {
        format!("{}.{}", self.schema.as_str(), self.table)
    }

    /// Formats the quoted SQL reference `"<schema>"."<table>"`.
    #[must_use]
    pub fn quoted(&self) -> String {
        format!("\"{}\".\"{}\"", self.schema.as_str(), self.table)
    }
}

/// Hardened PostgreSQL `search_path` posture (`pg_catalog` is ALWAYS pinned first).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PgSearchPath {
    /// Strict `SET search_path = pg_catalog` (default: forces explicit `"<schema>".<table>`).
    #[default]
    CatalogOnly,
    /// Controlled `SET search_path = pg_catalog, "<schema>"` keeping `pg_catalog` first.
    CatalogThenSchema(PgSchema),
}

impl PgSearchPath {
    /// Returns the exact SQL `SET search_path = ...` clause (without trailing semicolon).
    #[must_use]
    pub fn set_sql(&self) -> String {
        match self {
            Self::CatalogOnly => "SET search_path = pg_catalog".to_owned(),
            Self::CatalogThenSchema(schema) => {
                format!("SET search_path = pg_catalog, {}", schema.quoted())
            }
        }
    }

    /// Returns the exact setting reported by `pg_catalog.current_setting('search_path')`.
    #[must_use]
    pub fn expected_setting(&self) -> String {
        match self {
            Self::CatalogOnly => "pg_catalog".to_owned(),
            Self::CatalogThenSchema(schema) => format!("pg_catalog, {}", schema.quoted()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pg_schema_validates_strict_postgres_identifiers() -> Result<(), Box<dyn std::error::Error>> {
        let s = PgSchema::parse("app_v1")?;
        assert_eq!(s.as_str(), "app_v1");
        assert_eq!(s.quoted(), "\"app_v1\"");
        assert_eq!(
            s.qualify_table("_schema_migrations")?,
            "\"app_v1\".\"_schema_migrations\""
        );

        assert!(PgSchema::parse("").is_err());
        assert!(PgSchema::parse("1bad").is_err());
        assert!(PgSchema::parse("UpperCase").is_err());
        assert!(PgSchema::parse("bad-hyphen").is_err());
        assert!(PgSchema::parse("bad\"quote").is_err());
        assert!(PgSchema::parse(&"a".repeat(MAX_PG_IDENTIFIER_LEN + 1)).is_err());

        let qt = QualifiedTable::parse("app.idempotency_receipts")?;
        assert_eq!(qt.as_regclass_name(), "app.idempotency_receipts");
        assert_eq!(qt.quoted(), "\"app\".\"idempotency_receipts\"");
        assert!(QualifiedTable::parse("unqualified").is_err());
        assert!(QualifiedTable::parse("a.b.c").is_err());

        assert_eq!(
            PgSearchPath::CatalogOnly.set_sql(),
            "SET search_path = pg_catalog"
        );
        assert_eq!(
            PgSearchPath::CatalogThenSchema(s).set_sql(),
            "SET search_path = pg_catalog, \"app_v1\""
        );

        let ident_err = PgSchema::parse("BadSchema").expect_err("invalid schema");
        let app = ApplicationError::from(ident_err);
        assert_eq!(app.kind(), svrkit_core::ErrorKind::Internal);
        assert!(app.is_internal());
        assert_eq!(
            app.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
        Ok(())
    }
}
