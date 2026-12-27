//! Schema-qualified native PostgreSQL DDL for `svrkit-payment` (`UUID`, `BIGINT`, `TIMESTAMPTZ`,
//! composite `(provider, provider_trade_no)` / `(provider, provider_refund_no)` uniqueness, and
//! domain `CHECK` constraints).

use svrkit_pg::{PgError, PgMigration, PgSchema};

use crate::intent::{PAYMENT_INTENTS_TABLE, PAYMENT_PROVIDER_EVENTS_TABLE, REFUND_INTENTS_TABLE};

/// Generates the schema-qualified native PostgreSQL DDL for `svrkit-payment`:
/// - `"{schema}".payment_intents`: `UUID`, `BIGINT`, `TIMESTAMPTZ`, composite
///   `UNIQUE (provider, provider_trade_no)`, capture/refund ceiling `CHECK` constraints
/// - `"{schema}".refund_intents`: `UUID`, `BIGINT`, `TIMESTAMPTZ`, composite
///   `UNIQUE (provider, provider_refund_no)`, FK index on `(payment_intent_id, created_at)`
/// - `"{schema}".payment_provider_events`: composite PK `(provider, provider_event_id)` with
///   64-char `payload_sha256` verification column
pub fn payment_schema_ddl(schema: &PgSchema) -> Result<String, PgError> {
    let payments = schema.qualify_table(PAYMENT_INTENTS_TABLE)?;
    let refunds = schema.qualify_table(REFUND_INTENTS_TABLE)?;
    let events = schema.qualify_table(PAYMENT_PROVIDER_EVENTS_TABLE)?;
    Ok(format!(
        "CREATE TABLE IF NOT EXISTS {payments} (\
            intent_id UUID PRIMARY KEY, \
            merchant_trade_no TEXT NOT NULL UNIQUE, \
            provider TEXT NOT NULL, \
            provider_trade_no TEXT, \
            currency TEXT NOT NULL CHECK (pg_catalog.char_length(currency) = 3), \
            amount_minor BIGINT NOT NULL CHECK (amount_minor > 0), \
            captured_minor BIGINT NOT NULL DEFAULT 0 CHECK (captured_minor >= 0 AND captured_minor <= amount_minor), \
            refunded_minor BIGINT NOT NULL DEFAULT 0 CHECK (refunded_minor >= 0), \
            pending_refund_minor BIGINT NOT NULL DEFAULT 0 CHECK (pending_refund_minor >= 0), \
            status TEXT NOT NULL CHECK (status IN (\
                'pending_submission', 'awaiting_action', 'outcome_unknown', 'succeeded', 'failed', 'closed'\
            )), \
            version BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1), \
            created_at TIMESTAMPTZ NOT NULL, \
            updated_at TIMESTAMPTZ NOT NULL, \
            UNIQUE (provider, provider_trade_no), \
            CHECK (updated_at >= created_at), \
            CHECK (refunded_minor + pending_refund_minor <= captured_minor), \
            CHECK ((status = 'succeeded' AND captured_minor = amount_minor) OR (status <> 'succeeded' AND captured_minor = 0))\
        );\n\
        CREATE TABLE IF NOT EXISTS {refunds} (\
            refund_id UUID PRIMARY KEY, \
            payment_intent_id UUID NOT NULL REFERENCES {payments}(intent_id), \
            merchant_trade_no TEXT NOT NULL, \
            merchant_refund_no TEXT NOT NULL UNIQUE, \
            provider TEXT NOT NULL, \
            provider_refund_no TEXT, \
            currency TEXT NOT NULL CHECK (pg_catalog.char_length(currency) = 3), \
            amount_minor BIGINT NOT NULL CHECK (amount_minor > 0), \
            status TEXT NOT NULL CHECK (status IN (\
                'pending_submission', 'processing', 'outcome_unknown', 'succeeded', 'failed', 'closed'\
            )), \
            version BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1), \
            created_at TIMESTAMPTZ NOT NULL, \
            updated_at TIMESTAMPTZ NOT NULL, \
            UNIQUE (provider, provider_refund_no), \
            CHECK (updated_at >= created_at)\
        );\n\
        CREATE INDEX IF NOT EXISTS idx_refund_intents_payment \
            ON {refunds} (payment_intent_id, created_at);\n\
        CREATE TABLE IF NOT EXISTS {events} (\
            provider TEXT NOT NULL, \
            provider_event_id TEXT NOT NULL, \
            payload_sha256 TEXT NOT NULL CHECK (pg_catalog.char_length(payload_sha256) = 64), \
            received_at TIMESTAMPTZ NOT NULL, \
            PRIMARY KEY (provider, provider_event_id)\
        );"
    ))
}

/// Returns the schema-qualified [`PgMigration`] creating native PostgreSQL `svrkit-payment` tables.
pub fn payment_migration(schema: &PgSchema, version: i64) -> Result<PgMigration, PgError> {
    let ddl = payment_schema_ddl(schema)?;
    Ok(PgMigration::namespaced(
        "svrkit_payment",
        version,
        "svrkit_payment_v1",
        ddl,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payment_ddl_uses_native_pg_types_composite_provider_uniques_and_schema_qualification()
    -> Result<(), Box<dyn std::error::Error>> {
        let schema = PgSchema::parse("pay")?;
        let ddl = payment_schema_ddl(&schema)?;
        assert!(ddl.contains("\"pay\".\"payment_intents\""));
        assert!(ddl.contains("\"pay\".\"refund_intents\""));
        assert!(ddl.contains("\"pay\".\"payment_provider_events\""));
        assert!(ddl.contains("intent_id UUID PRIMARY KEY"));
        assert!(ddl.contains("refund_id UUID PRIMARY KEY"));
        assert!(ddl.contains("TIMESTAMPTZ NOT NULL"));
        assert!(ddl.contains("UNIQUE (provider, provider_trade_no)"));
        assert!(ddl.contains("UNIQUE (provider, provider_refund_no)"));
        assert!(!ddl.contains("provider_trade_no TEXT UNIQUE"));
        assert!(!ddl.contains("provider_refund_no TEXT UNIQUE"));
        Ok(())
    }
}
