//! Explicit schema-qualified PostgreSQL DDL builder for payment and refund tables.

pub(super) fn build_payment_schema_ddl(schema: &str, pay: &str, refnd: &str, ev: &str) -> String {
    format!(
        "\
CREATE TABLE IF NOT EXISTS {pay} (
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
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CHECK (refunded_minor + pending_refund_minor <= captured_minor)
);
CREATE TABLE IF NOT EXISTS {refnd} (
    refund_id TEXT PRIMARY KEY,
    payment_intent_id TEXT NOT NULL REFERENCES {pay}(intent_id),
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
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS \"idx_{schema}_refund_intents_payment\"
    ON {refnd} (payment_intent_id, created_at);
CREATE TABLE IF NOT EXISTS {ev} (
    provider TEXT NOT NULL,
    provider_event_id TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (provider, provider_event_id)
);"
    )
}
