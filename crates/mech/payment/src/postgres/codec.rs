//! PostgreSQL row decoding and checked domain hydration for payment and refund intents.

use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{DataIntegrityError, EpochMs};
use svrkit_postgres::PgTimestamp;

use crate::intent::{
    PAYMENT_INTENTS_TABLE, PaymentIntent, PaymentStatus, REFUND_INTENTS_TABLE, RefundIntent,
    RefundStatus,
};

use super::store::PgPaymentError;

pub(super) type PgPaymentRow = (
    String,
    String,
    String,
    Option<String>,
    String,
    i64,
    i64,
    i64,
    i64,
    String,
    i64,
    PgTimestamp,
    PgTimestamp,
);

pub(super) type PgRefundRow = (
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    i64,
    String,
    i64,
    PgTimestamp,
    PgTimestamp,
);

pub(super) fn parse_pg_payment_row(row: PgPaymentRow) -> Result<PaymentIntent, PgPaymentError> {
    let (
        intent_id,
        merchant_trade_no,
        provider,
        provider_trade_no,
        curr_raw,
        amt_raw,
        captured_minor,
        refunded_minor,
        pending_refund_minor,
        status_raw,
        ver_raw,
        created,
        updated,
    ) = row;
    let currency = CurrencyCode::parse(&curr_raw).map_err(|_| {
        DataIntegrityError::new(PAYMENT_INTENTS_TABLE, "currency", "invalid currency code")
    })?;
    let amount = NonNegativeMinorAmount::new(amt_raw).map_err(|_| {
        DataIntegrityError::new(PAYMENT_INTENTS_TABLE, "amount_minor", "negative amount")
    })?;
    let status = PaymentStatus::parse(&status_raw).ok_or_else(|| {
        DataIntegrityError::new(PAYMENT_INTENTS_TABLE, "status", "invalid payment status")
    })?;
    let version = u64::try_from(ver_raw).map_err(|_| {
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
        EpochMs::from_micros_trunc(created.into_inner()),
        EpochMs::from_micros_trunc(updated.into_inner()),
    )?)
}

pub(super) fn parse_pg_refund_row(row: PgRefundRow) -> Result<RefundIntent, PgPaymentError> {
    let (
        refund_id,
        payment_intent_id,
        merchant_trade_no,
        merchant_refund_no,
        provider,
        provider_refund_no,
        curr_raw,
        amt_raw,
        status_raw,
        ver_raw,
        created,
        updated,
    ) = row;
    let currency = CurrencyCode::parse(&curr_raw).map_err(|_| {
        DataIntegrityError::new(REFUND_INTENTS_TABLE, "currency", "invalid currency code")
    })?;
    let amount = NonNegativeMinorAmount::new(amt_raw).map_err(|_| {
        DataIntegrityError::new(
            REFUND_INTENTS_TABLE,
            "amount_minor",
            "negative refund amount",
        )
    })?;
    let status = RefundStatus::parse(&status_raw).ok_or_else(|| {
        DataIntegrityError::new(REFUND_INTENTS_TABLE, "status", "invalid refund status")
    })?;
    let version = u64::try_from(ver_raw).map_err(|_| {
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
        EpochMs::from_micros_trunc(created.into_inner()),
        EpochMs::from_micros_trunc(updated.into_inner()),
    )?)
}
