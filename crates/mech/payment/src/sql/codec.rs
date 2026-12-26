//! Row decoding and checked domain hydration for SQL payment and refund intents.

use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{DataIntegrityError, EpochMs};
use svrkit_db::DbRow;

use crate::intent::{
    PAYMENT_INTENTS_TABLE, PaymentIntent, PaymentStatus, REFUND_INTENTS_TABLE, RefundIntent,
    RefundStatus,
};

use super::store::SqlPaymentError;

pub(super) fn decode_payment_row(row: &DbRow) -> Result<PaymentIntent, SqlPaymentError> {
    let intent_id: String = row.try_get("intent_id")?;
    let merchant_trade_no: String = row.try_get("merchant_trade_no")?;
    let provider: String = row.try_get("provider")?;
    let provider_trade_no: Option<String> = row.try_get("provider_trade_no")?;
    let currency_raw: String = row.try_get("currency")?;
    let amount_minor: i64 = row.try_get("amount_minor")?;
    let captured_minor: i64 = row.try_get("captured_minor")?;
    let refunded_minor: i64 = row.try_get("refunded_minor")?;
    let pending_refund_minor: i64 = row.try_get("pending_refund_minor")?;
    let status_raw: String = row.try_get("status")?;
    let version_raw: i64 = row.try_get("version")?;
    let created_at: EpochMs = row.try_get("created_at_ms")?;
    let updated_at: EpochMs = row.try_get("updated_at_ms")?;

    let currency = CurrencyCode::parse(&currency_raw).map_err(|_| {
        DataIntegrityError::new(PAYMENT_INTENTS_TABLE, "currency", "invalid currency code")
    })?;
    let amount = NonNegativeMinorAmount::new(amount_minor).map_err(|_| {
        DataIntegrityError::new(PAYMENT_INTENTS_TABLE, "amount_minor", "negative amount")
    })?;
    let status = PaymentStatus::parse(&status_raw).ok_or_else(|| {
        DataIntegrityError::new(PAYMENT_INTENTS_TABLE, "status", "invalid payment status")
    })?;
    let version = u64::try_from(version_raw).map_err(|_| {
        DataIntegrityError::new(PAYMENT_INTENTS_TABLE, "version", "negative version")
    })?;
    Ok(PaymentIntent::try_from_persisted(
        intent_id,
        merchant_trade_no,
        provider,
        provider_trade_no,
        currency,
        amount,
        captured_minor,
        refunded_minor,
        pending_refund_minor,
        status,
        version,
        created_at,
        updated_at,
    )?)
}

pub(super) fn decode_refund_row(row: &DbRow) -> Result<RefundIntent, SqlPaymentError> {
    let refund_id: String = row.try_get("refund_id")?;
    let payment_intent_id: String = row.try_get("payment_intent_id")?;
    let merchant_trade_no: String = row.try_get("merchant_trade_no")?;
    let merchant_refund_no: String = row.try_get("merchant_refund_no")?;
    let provider: String = row.try_get("provider")?;
    let provider_refund_no: Option<String> = row.try_get("provider_refund_no")?;
    let currency_raw: String = row.try_get("currency")?;
    let amount_minor: i64 = row.try_get("amount_minor")?;
    let status_raw: String = row.try_get("status")?;
    let version_raw: i64 = row.try_get("version")?;
    let created_at: EpochMs = row.try_get("created_at_ms")?;
    let updated_at: EpochMs = row.try_get("updated_at_ms")?;

    let currency = CurrencyCode::parse(&currency_raw).map_err(|_| {
        DataIntegrityError::new(REFUND_INTENTS_TABLE, "currency", "invalid currency code")
    })?;
    let amount = NonNegativeMinorAmount::new(amount_minor).map_err(|_| {
        DataIntegrityError::new(
            REFUND_INTENTS_TABLE,
            "amount_minor",
            "negative refund amount",
        )
    })?;
    let status = RefundStatus::parse(&status_raw).ok_or_else(|| {
        DataIntegrityError::new(REFUND_INTENTS_TABLE, "status", "invalid refund status")
    })?;
    let version = u64::try_from(version_raw).map_err(|_| {
        DataIntegrityError::new(REFUND_INTENTS_TABLE, "version", "negative version")
    })?;
    Ok(RefundIntent::try_from_persisted(
        refund_id,
        payment_intent_id,
        merchant_trade_no,
        merchant_refund_no,
        provider,
        provider_refund_no,
        currency,
        amount,
        status,
        version,
        created_at,
        updated_at,
    )?)
}
