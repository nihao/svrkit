//! Schema-qualified native PostgreSQL DDL for `svrkit-ledger` (`UUID`, `NUMERIC`,
//! `TIMESTAMPTZ`, `JSONB`, domain `CHECK` constraints, FK index, and active-expiry partial index).

use svrkit_pg::{PgError, PgMigration, PgSchema};

use crate::hold::LEDGER_HOLDS_TABLE;
use crate::journal::{LEDGER_ACCOUNTS_TABLE, LEDGER_ENTRIES_TABLE, LEDGER_JOURNALS_TABLE};

/// Generates the schema-qualified native PostgreSQL DDL for `svrkit-ledger`:
/// - `"{schema}".ledger_accounts` (`UUID`, `NUMERIC`, `TIMESTAMPTZ`, non-negative available check)
/// - `"{schema}".ledger_journals` (`UUID`, `JSONB`, `TIMESTAMPTZ`, self-reversal check)
/// - `"{schema}".ledger_entries` (`UUID`, `NUMERIC`, `CHECK (amount > 0)`)
/// - `"{schema}".ledger_holds` (`UUID`, `NUMERIC`, `TIMESTAMPTZ`, conservation `CHECK`,
///   FK index `idx_ledger_holds_account_id`, partial index `idx_ledger_holds_active_expires`)
pub fn ledger_schema_ddl(schema: &PgSchema) -> Result<String, PgError> {
    let accounts = schema.qualify_table(LEDGER_ACCOUNTS_TABLE)?;
    let journals = schema.qualify_table(LEDGER_JOURNALS_TABLE)?;
    let entries = schema.qualify_table(LEDGER_ENTRIES_TABLE)?;
    let holds = schema.qualify_table(LEDGER_HOLDS_TABLE)?;
    Ok(format!(
        "CREATE TABLE IF NOT EXISTS {accounts} (\
            account_id UUID PRIMARY KEY, \
            currency TEXT NOT NULL CHECK (pg_catalog.char_length(currency) = 3), \
            normal_balance TEXT NOT NULL CHECK (normal_balance IN ('debit', 'credit')), \
            balance_policy TEXT NOT NULL CHECK (balance_policy IN ('unrestricted', 'non_negative_available')), \
            balance NUMERIC NOT NULL DEFAULT 0, \
            held NUMERIC NOT NULL DEFAULT 0 CHECK (held >= 0), \
            version BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1), \
            created_at TIMESTAMPTZ NOT NULL, \
            updated_at TIMESTAMPTZ NOT NULL, \
            CHECK (updated_at >= created_at), \
            CHECK (balance_policy <> 'non_negative_available' OR balance - held >= 0)\
        );\n\
        CREATE TABLE IF NOT EXISTS {journals} (\
            journal_id UUID PRIMARY KEY, \
            journal_key TEXT NOT NULL UNIQUE, \
            currency TEXT NOT NULL CHECK (pg_catalog.char_length(currency) = 3), \
            payload_sha256 TEXT NOT NULL CHECK (pg_catalog.char_length(payload_sha256) = 64), \
            reverses_journal_id UUID UNIQUE REFERENCES {journals}(journal_id), \
            metadata JSONB NOT NULL DEFAULT 'null'::jsonb, \
            occurred_at TIMESTAMPTZ NOT NULL, \
            CHECK (reverses_journal_id IS NULL OR reverses_journal_id <> journal_id)\
        );\n\
        CREATE TABLE IF NOT EXISTS {entries} (\
            journal_id UUID NOT NULL REFERENCES {journals}(journal_id), \
            line_index INTEGER NOT NULL CHECK (line_index >= 0), \
            account_id UUID NOT NULL REFERENCES {accounts}(account_id), \
            direction TEXT NOT NULL CHECK (direction IN ('debit', 'credit')), \
            amount NUMERIC NOT NULL CHECK (amount > 0), \
            memo TEXT, \
            PRIMARY KEY (journal_id, line_index)\
        );\n\
        CREATE INDEX IF NOT EXISTS idx_ledger_entries_account \
            ON {entries} (account_id, journal_id);\n\
        CREATE TABLE IF NOT EXISTS {holds} (\
            hold_id UUID PRIMARY KEY, \
            hold_key TEXT NOT NULL UNIQUE, \
            account_id UUID NOT NULL REFERENCES {accounts}(account_id), \
            currency TEXT NOT NULL CHECK (pg_catalog.char_length(currency) = 3), \
            amount NUMERIC NOT NULL CHECK (amount > 0), \
            captured_amount NUMERIC NOT NULL DEFAULT 0 CHECK (captured_amount >= 0), \
            released_amount NUMERIC NOT NULL DEFAULT 0 CHECK (released_amount >= 0), \
            status TEXT NOT NULL CHECK (status IN ('active', 'captured', 'released', 'expired')), \
            capture_journal_key TEXT, \
            expires_at TIMESTAMPTZ, \
            created_at TIMESTAMPTZ NOT NULL, \
            updated_at TIMESTAMPTZ NOT NULL, \
            CHECK (updated_at >= created_at), \
            CHECK (expires_at IS NULL OR expires_at > created_at), \
            CHECK (captured_amount + released_amount <= amount), \
            CHECK (\
                (status = 'active' AND captured_amount = 0 AND released_amount = 0 AND capture_journal_key IS NULL) \
                OR (status = 'captured' AND captured_amount > 0 AND captured_amount + released_amount = amount AND capture_journal_key IS NOT NULL) \
                OR (status IN ('released', 'expired') AND captured_amount = 0 AND released_amount = amount AND capture_journal_key IS NULL)\
            )\
        );\n\
        CREATE INDEX IF NOT EXISTS idx_ledger_holds_account_id \
            ON {holds} (account_id);\n\
        CREATE INDEX IF NOT EXISTS idx_ledger_holds_active_expires \
            ON {holds} (expires_at) \
            WHERE status = 'active' AND expires_at IS NOT NULL;"
    ))
}

/// Returns the schema-qualified [`PgMigration`] creating native PostgreSQL `svrkit-ledger` tables.
pub fn ledger_migration(schema: &PgSchema, version: i64) -> Result<PgMigration, PgError> {
    let ddl = ledger_schema_ddl(schema)?;
    Ok(PgMigration::namespaced(
        "svrkit_ledger",
        version,
        "svrkit_ledger_v1",
        ddl,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_ddl_uses_native_pg_types_schema_qualification_and_indexes()
    -> Result<(), Box<dyn std::error::Error>> {
        let schema = PgSchema::parse("fin")?;
        let ddl = ledger_schema_ddl(&schema)?;
        assert!(ddl.contains("\"fin\".\"ledger_accounts\""));
        assert!(ddl.contains("\"fin\".\"ledger_journals\""));
        assert!(ddl.contains("\"fin\".\"ledger_entries\""));
        assert!(ddl.contains("\"fin\".\"ledger_holds\""));
        assert!(ddl.contains("account_id UUID PRIMARY KEY"));
        assert!(ddl.contains("NUMERIC NOT NULL"));
        assert!(ddl.contains("TIMESTAMPTZ NOT NULL"));
        assert!(ddl.contains("idx_ledger_holds_account_id"));
        assert!(ddl.contains("idx_ledger_holds_active_expires"));
        assert!(ddl.contains("WHERE status = 'active' AND expires_at IS NOT NULL"));
        Ok(())
    }
}
