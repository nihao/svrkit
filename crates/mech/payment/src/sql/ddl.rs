//! Portable SQLite + PostgreSQL DDL for payment intents, refund intents, and deduplicated
//! provider events.

/// Explicit idempotent DDL creating `payment_intents`, `refund_intents`, and
/// `payment_provider_events` across both SQLite and PostgreSQL.
pub const PAYMENT_SCHEMA_DDL: &str = "\
CREATE TABLE IF NOT EXISTS payment_intents (
    intent_id TEXT PRIMARY KEY,
    merchant_trade_no TEXT NOT NULL UNIQUE,
    provider TEXT NOT NULL,
    provider_trade_no TEXT UNIQUE,
    currency TEXT NOT NULL,
    amount_minor BIGINT NOT NULL CHECK (amount_minor > 0),
    captured_minor BIGINT NOT NULL DEFAULT 0 CHECK (captured_minor >= 0 AND captured_minor <= amount_minor),
    refunded_minor BIGINT NOT NULL DEFAULT 0 CHECK (refunded_minor >= 0),
    pending_refund_minor BIGINT NOT NULL DEFAULT 0 CHECK (pending_refund_minor >= 0),
    status TEXT NOT NULL CHECK (status IN (
        'pending_submission', 'awaiting_action', 'outcome_unknown', 'succeeded', 'failed', 'closed'
    )),
    version BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    CHECK (refunded_minor + pending_refund_minor <= captured_minor)
);
CREATE TABLE IF NOT EXISTS refund_intents (
    refund_id TEXT PRIMARY KEY,
    payment_intent_id TEXT NOT NULL,
    merchant_trade_no TEXT NOT NULL,
    merchant_refund_no TEXT NOT NULL UNIQUE,
    provider TEXT NOT NULL,
    provider_refund_no TEXT UNIQUE,
    currency TEXT NOT NULL,
    amount_minor BIGINT NOT NULL CHECK (amount_minor > 0),
    status TEXT NOT NULL CHECK (status IN (
        'pending_submission', 'processing', 'outcome_unknown', 'succeeded', 'failed', 'closed'
    )),
    version BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    FOREIGN KEY (payment_intent_id) REFERENCES payment_intents(intent_id)
);
CREATE INDEX IF NOT EXISTS idx_refund_intents_payment
    ON refund_intents (payment_intent_id, created_at_ms);
CREATE TABLE IF NOT EXISTS payment_provider_events (
    provider TEXT NOT NULL,
    provider_event_id TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    received_at_ms BIGINT NOT NULL,
    PRIMARY KEY (provider, provider_event_id)
);";
