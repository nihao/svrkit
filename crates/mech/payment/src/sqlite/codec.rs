//! SQLite row decoding and checked domain hydration for payment and refund intents.

use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{DataIntegrityError, EpochMs};
use svrkit_sqlite::rusqlite;

use crate::intent::{
    PAYMENT_INTENTS_TABLE, PaymentIntent, PaymentStatus, REFUND_INTENTS_TABLE, RefundIntent,
    RefundStatus,
};

use super::store::SqlitePaymentError;

pub(super) struct PaymentRow {
    intent_id: String,
    merchant_trade_no: String,
    provider: String,
    provider_trade_no: Option<String>,
    currency: String,
    amount_minor: i64,
    captured_minor: i64,
    refunded_minor: i64,
    pending_refund_minor: i64,
    status: String,
    version: i64,
    created_at_ms: i64,
    updated_at_ms: i64,
}

pub(super) fn extract_payment_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<PaymentRow> {
    Ok(PaymentRow {
        intent_id: r.get("intent_id")?,
        merchant_trade_no: r.get("merchant_trade_no")?,
        provider: r.get("provider")?,
        provider_trade_no: r.get("provider_trade_no")?,
        currency: r.get("currency")?,
        amount_minor: r.get("amount_minor")?,
        captured_minor: r.get("captured_minor")?,
        refunded_minor: r.get("refunded_minor")?,
        pending_refund_minor: r.get("pending_refund_minor")?,
        status: r.get("status")?,
        version: r.get("version")?,
        created_at_ms: r.get("created_at_ms")?,
        updated_at_ms: r.get("updated_at_ms")?,
    })
}

pub(super) fn parse_payment_row(row: PaymentRow) -> Result<PaymentIntent, SqlitePaymentError> {
    let currency = CurrencyCode::parse(&row.currency).map_err(|_| {
        DataIntegrityError::new(PAYMENT_INTENTS_TABLE, "currency", "invalid currency code")
    })?;
    let amount = NonNegativeMinorAmount::new(row.amount_minor).map_err(|_| {
        DataIntegrityError::new(PAYMENT_INTENTS_TABLE, "amount_minor", "negative amount")
    })?;
    let status = PaymentStatus::parse(&row.status).ok_or_else(|| {
        DataIntegrityError::new(PAYMENT_INTENTS_TABLE, "status", "invalid payment status")
    })?;
    let version = u64::try_from(row.version).map_err(|_| {
        DataIntegrityError::new(PAYMENT_INTENTS_TABLE, "version", "negative version")
    })?;
    Ok(PaymentIntent::try_from_persisted(
        row.intent_id,
        row.merchant_trade_no,
        row.provider,
        row.provider_trade_no,
        currency,
        amount,
        row.captured_minor,
        row.refunded_minor,
        row.pending_refund_minor,
        status,
        version,
        EpochMs::from_millis(row.created_at_ms),
        EpochMs::from_millis(row.updated_at_ms),
    )?)
}

pub(super) struct RefundRow {
    refund_id: String,
    payment_intent_id: String,
    merchant_trade_no: String,
    merchant_refund_no: String,
    provider: String,
    provider_refund_no: Option<String>,
    currency: String,
    amount_minor: i64,
    status: String,
    version: i64,
    created_at_ms: i64,
    updated_at_ms: i64,
}

pub(super) fn extract_refund_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RefundRow> {
    Ok(RefundRow {
        refund_id: r.get("refund_id")?,
        payment_intent_id: r.get("payment_intent_id")?,
        merchant_trade_no: r.get("merchant_trade_no")?,
        merchant_refund_no: r.get("merchant_refund_no")?,
        provider: r.get("provider")?,
        provider_refund_no: r.get("provider_refund_no")?,
        currency: r.get("currency")?,
        amount_minor: r.get("amount_minor")?,
        status: r.get("status")?,
        version: r.get("version")?,
        created_at_ms: r.get("created_at_ms")?,
        updated_at_ms: r.get("updated_at_ms")?,
    })
}

pub(super) fn parse_refund_row(row: RefundRow) -> Result<RefundIntent, SqlitePaymentError> {
    let currency = CurrencyCode::parse(&row.currency).map_err(|_| {
        DataIntegrityError::new(REFUND_INTENTS_TABLE, "currency", "invalid currency code")
    })?;
    let amount = NonNegativeMinorAmount::new(row.amount_minor).map_err(|_| {
        DataIntegrityError::new(
            REFUND_INTENTS_TABLE,
            "amount_minor",
            "negative refund amount",
        )
    })?;
    let status = RefundStatus::parse(&row.status).ok_or_else(|| {
        DataIntegrityError::new(REFUND_INTENTS_TABLE, "status", "invalid refund status")
    })?;
    let version = u64::try_from(row.version).map_err(|_| {
        DataIntegrityError::new(REFUND_INTENTS_TABLE, "version", "negative version")
    })?;
    Ok(RefundIntent::try_from_persisted(
        row.refund_id,
        row.payment_intent_id,
        row.merchant_trade_no,
        row.merchant_refund_no,
        row.provider,
        row.provider_refund_no,
        currency,
        amount,
        status,
        version,
        EpochMs::from_millis(row.created_at_ms),
        EpochMs::from_millis(row.updated_at_ms),
    )?)
}
