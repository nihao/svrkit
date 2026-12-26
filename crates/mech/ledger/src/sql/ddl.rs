//! Portable SQLite + PostgreSQL DDL for double-entry ledger tables.

/// Explicit idempotent DDL creating `ledger_accounts`, `ledger_journals`, `ledger_entries`, and
/// `ledger_holds` across both SQLite and PostgreSQL.
pub const LEDGER_SCHEMA_DDL: &str = "\
CREATE TABLE IF NOT EXISTS ledger_accounts (
    account_id TEXT PRIMARY KEY,
    currency TEXT NOT NULL,
    normal_balance TEXT NOT NULL CHECK (normal_balance IN ('debit', 'credit')),
    balance_policy TEXT NOT NULL CHECK (balance_policy IN ('unrestricted', 'non_negative_available')),
    balance_minor BIGINT NOT NULL DEFAULT 0,
    held_minor BIGINT NOT NULL DEFAULT 0 CHECK (held_minor >= 0),
    version BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    CHECK (balance_policy <> 'non_negative_available' OR balance_minor - held_minor >= 0)
);
CREATE TABLE IF NOT EXISTS ledger_journals (
    journal_id TEXT PRIMARY KEY,
    journal_key TEXT NOT NULL UNIQUE,
    currency TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    reverses_journal_id TEXT UNIQUE,
    metadata_json TEXT NOT NULL,
    occurred_at_ms BIGINT NOT NULL,
    FOREIGN KEY (reverses_journal_id) REFERENCES ledger_journals(journal_id)
);
CREATE TABLE IF NOT EXISTS ledger_entries (
    journal_id TEXT NOT NULL,
    line_index BIGINT NOT NULL CHECK (line_index >= 0),
    account_id TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('debit', 'credit')),
    amount_minor BIGINT NOT NULL CHECK (amount_minor > 0),
    memo TEXT,
    PRIMARY KEY (journal_id, line_index),
    FOREIGN KEY (journal_id) REFERENCES ledger_journals(journal_id),
    FOREIGN KEY (account_id) REFERENCES ledger_accounts(account_id)
);
CREATE INDEX IF NOT EXISTS idx_ledger_entries_account
    ON ledger_entries (account_id, journal_id);
CREATE TABLE IF NOT EXISTS ledger_holds (
    hold_id TEXT PRIMARY KEY,
    hold_key TEXT NOT NULL UNIQUE,
    account_id TEXT NOT NULL,
    currency TEXT NOT NULL,
    amount_minor BIGINT NOT NULL CHECK (amount_minor > 0),
    captured_minor BIGINT NOT NULL DEFAULT 0 CHECK (captured_minor >= 0),
    released_minor BIGINT NOT NULL DEFAULT 0 CHECK (released_minor >= 0),
    status TEXT NOT NULL CHECK (status IN ('active', 'captured', 'released', 'expired')),
    expires_at_ms BIGINT,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    CHECK (captured_minor + released_minor <= amount_minor),
    FOREIGN KEY (account_id) REFERENCES ledger_accounts(account_id)
);";
