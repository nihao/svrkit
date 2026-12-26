//! Explicit schema-qualified PostgreSQL DDL builder for double-entry ledger tables.

pub(super) fn build_ledger_schema_ddl(
    schema: &str,
    qa: &str,
    qj: &str,
    qe: &str,
    qh: &str,
) -> String {
    format!(
        "CREATE TABLE IF NOT EXISTS {qa} (\n\
    account_id TEXT PRIMARY KEY,\n\
    currency TEXT NOT NULL,\n\
    normal_balance TEXT NOT NULL CHECK (normal_balance IN ('debit', 'credit')),\n\
    balance_policy TEXT NOT NULL CHECK (balance_policy IN ('unrestricted', 'non_negative_available')),\n\
    balance_minor BIGINT NOT NULL DEFAULT 0,\n\
    held_minor BIGINT NOT NULL DEFAULT 0 CHECK (held_minor >= 0),\n\
    version BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1),\n\
    created_at TIMESTAMPTZ NOT NULL,\n\
    updated_at TIMESTAMPTZ NOT NULL,\n\
    CHECK (balance_policy <> 'non_negative_available' OR balance_minor - held_minor >= 0)\n\
);\n\
CREATE TABLE IF NOT EXISTS {qj} (\n\
    journal_id TEXT PRIMARY KEY,\n\
    journal_key TEXT NOT NULL UNIQUE,\n\
    currency TEXT NOT NULL,\n\
    payload_sha256 TEXT NOT NULL,\n\
    reverses_journal_id TEXT UNIQUE REFERENCES {qj}(journal_id),\n\
    metadata_json JSONB NOT NULL,\n\
    occurred_at TIMESTAMPTZ NOT NULL\n\
);\n\
CREATE TABLE IF NOT EXISTS {qe} (\n\
    journal_id TEXT NOT NULL REFERENCES {qj}(journal_id),\n\
    line_index INTEGER NOT NULL CHECK (line_index >= 0),\n\
    account_id TEXT NOT NULL REFERENCES {qa}(account_id),\n\
    direction TEXT NOT NULL CHECK (direction IN ('debit', 'credit')),\n\
    amount_minor BIGINT NOT NULL CHECK (amount_minor > 0),\n\
    memo TEXT,\n\
    PRIMARY KEY (journal_id, line_index)\n\
);\n\
CREATE INDEX IF NOT EXISTS \"idx_{schema}_ledger_entries_account\"\n\
    ON {qe} (account_id, journal_id);\n\
CREATE TABLE IF NOT EXISTS {qh} (\n\
    hold_id TEXT PRIMARY KEY,\n\
    hold_key TEXT NOT NULL UNIQUE,\n\
    account_id TEXT NOT NULL REFERENCES {qa}(account_id),\n\
    currency TEXT NOT NULL,\n\
    amount_minor BIGINT NOT NULL CHECK (amount_minor > 0),\n\
    captured_minor BIGINT NOT NULL DEFAULT 0 CHECK (captured_minor >= 0),\n\
    released_minor BIGINT NOT NULL DEFAULT 0 CHECK (released_minor >= 0),\n\
    status TEXT NOT NULL CHECK (status IN ('active', 'captured', 'released', 'expired')),\n\
    expires_at TIMESTAMPTZ,\n\
    created_at TIMESTAMPTZ NOT NULL,\n\
    updated_at TIMESTAMPTZ NOT NULL,\n\
    CHECK (captured_minor + released_minor <= amount_minor)\n\
);"
    )
}
