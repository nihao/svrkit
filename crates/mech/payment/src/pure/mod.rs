//! Zero-Tokio, zero-I/O pure payment & refund state machine and settlement reconciliation kernel.

pub mod intent;
pub mod reconcile;

/// Canonical SQL table name for payment intents.
pub const PAYMENT_INTENTS_TABLE: &str = "payment_intents";

/// Canonical SQL table name for refund intents.
pub const REFUND_INTENTS_TABLE: &str = "refund_intents";

/// Canonical SQL table name for deduplicated provider webhook events.
pub const PAYMENT_PROVIDER_EVENTS_TABLE: &str = "payment_provider_events";

pub use intent::{
    ConvergenceEffect, PaymentConvergence, PaymentDomainEvent, PaymentError, PaymentIntent,
    PaymentStatus, ProviderChargeSnapshot, ProviderChargeStatus, ProviderEventReceipt,
    ProviderRefundSnapshot, ProviderRefundStatus, RefundConvergence, RefundIntent, RefundStatus,
    converge_payment, converge_refund, plan_create_payment, plan_create_refund,
    record_charge_outcome, record_refund_outcome,
};
pub use reconcile::{
    LocalSettlementRecord, ProviderSettlementRecord, ReconciliationDiff, ReconciliationDiffKind,
    ReconciliationReport, reconcile_settlements,
};
