//! Pure, zero-I/O PostgreSQL identifier, role name, and schema-qualified table validators
//! (`SK-AR-02`).

use std::fmt;

use thiserror::Error;

/// Maximum byte length of a PostgreSQL unquoted identifier (`NAMEDATALEN - 1`).
pub const MAX_PG_IDENTIFIER_LEN: usize = 63;

/// Validation error for PostgreSQL identifiers, qualified table names, or role names.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IdentifierError {
    #[error(
        "invalid PostgreSQL identifier `{value}`: must match ^[a-z_][a-z0-9_]{{0,62}}$ (1..=63 bytes)"
    )]
    InvalidIdentifier { value: String },
    #[error("qualified PostgreSQL table name `{value}` must have the form `<schema>.<table>`")]
    InvalidQualifiedTable { value: String },
    #[error("invalid PostgreSQL role name: must be 1..=63 trimmed non-control characters")]
    InvalidRoleName,
}

/// Validates a strict unquoted lowercase PostgreSQL identifier (`^[a-z_][a-z0-9_]{0,62}$`).
pub fn validate_pg_identifier(value: &str) -> Result<(), IdentifierError> {
    let bytes = value.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return Err(IdentifierError::InvalidIdentifier {
            value: value.to_owned(),
        });
    };
    if bytes.len() > MAX_PG_IDENTIFIER_LEN {
        return Err(IdentifierError::InvalidIdentifier {
            value: value.to_owned(),
        });
    }
    let first_ok = first.is_ascii_lowercase() || first == b'_';
    let rest_ok = rest
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_');
    if !first_ok || !rest_ok {
        return Err(IdentifierError::InvalidIdentifier {
            value: value.to_owned(),
        });
    }
    Ok(())
}

/// Validates a PostgreSQL role name (`1..=63` bytes, no surrounding whitespace or control chars).
pub fn validate_role_name(role_name: &str) -> Result<(), IdentifierError> {
    if role_name.is_empty()
        || role_name.trim() != role_name
        || role_name.len() > MAX_PG_IDENTIFIER_LEN
        || role_name.chars().any(char::is_control)
    {
        return Err(IdentifierError::InvalidRoleName);
    }
    Ok(())
}

/// Validated schema-qualified PostgreSQL table name (`<schema>.<table>`).
///
/// Both parts are guaranteed to match `^[a-z_][a-z0-9_]{0,62}$`, making formatted schema-qualified
/// SQL safe under `search_path = pg_catalog`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QualifiedTable {
    schema: String,
    table: String,
}

impl QualifiedTable {
    /// Constructs a validated [`QualifiedTable`] from separate `schema` and `table` identifiers.
    pub fn new(schema: &str, table: &str) -> Result<Self, IdentifierError> {
        validate_pg_identifier(schema)?;
        validate_pg_identifier(table)?;
        Ok(Self {
            schema: schema.to_owned(),
            table: table.to_owned(),
        })
    }

    /// Parses a `<schema>.<table>` string into a validated [`QualifiedTable`].
    pub fn parse(raw: &str) -> Result<Self, IdentifierError> {
        let mut parts = raw.split('.');
        let (Some(schema), Some(table), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(IdentifierError::InvalidQualifiedTable {
                value: raw.to_owned(),
            });
        };
        Self::new(schema, table)
    }

    #[must_use]
    pub fn schema(&self) -> &str {
        &self.schema
    }

    #[must_use]
    pub fn table(&self) -> &str {
        &self.table
    }

    #[must_use]
    pub fn qualified_name(&self) -> String {
        format!("{}.{}", self.schema, self.table)
    }
}

impl fmt::Display for QualifiedTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.schema, self.table)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualified_table_and_role_validation_rejects_injection_and_invalid_names() {
        let tbl = QualifiedTable::parse("database.idempotency_receipts").unwrap();
        assert_eq!(tbl.schema(), "database");
        assert_eq!(tbl.table(), "idempotency_receipts");
        assert_eq!(tbl.qualified_name(), "database.idempotency_receipts");
        assert!(QualifiedTable::new("database", "_sqlx_migrations").is_ok());

        for bad in [
            "",
            "idempotency_receipts",
            "a.b.c",
            "Public.users",
            "1abc.users",
            "public.users; DROP TABLE x",
            "public.users--",
            "public.\"users\"",
        ] {
            assert!(
                QualifiedTable::parse(bad).is_err(),
                "expected error for `{bad}`"
            );
        }

        let max_ident = "a".repeat(MAX_PG_IDENTIFIER_LEN);
        let over_ident = "a".repeat(MAX_PG_IDENTIFIER_LEN + 1);
        assert!(validate_pg_identifier(&max_ident).is_ok());
        assert!(validate_pg_identifier(&over_ident).is_err());

        assert!(validate_role_name("app_runtime").is_ok());
        for bad_role in ["", " app", "app ", "app\nrole", &over_ident] {
            assert!(validate_role_name(bad_role).is_err());
        }
    }
}
