#![forbid(unsafe_code)]
//! Zero-Tokio, channel-neutral payment & refund intent state machine, reconciliation kernel,
//! minimal async gateway port, and optional SQLite/PostgreSQL persistence adapters:
//! - **Pure payment core**: exhaustive `PaymentIntent` / `RefundIntent` FSM, cumulative refund
//!   ceiling (`refunded_minor + pending_refund_minor <= captured_minor`), monotonic out-of-order
//!   notification convergence, and settlement reconciliation.
//! - [`gateway`]: 4-method RPITIT [`AsyncPaymentGateway`] + object-safe [`PaymentGateway`] with
//!   merchant trade/refund numbers as first-class query keys and protocol-neutral [`NextAction`].
//! - [`sqlite`] (`sqlite` feature): in-transaction SQLite persistence adapter with `CHECK` +
//!   conditional-update over-refund protection and atomic `provider_event_id` deduplication.
//! - [`postgres`] (`postgres` feature): schema-qualified PostgreSQL persistence adapter with
//!   `SELECT ... FOR UPDATE` + `CHECK` over-refund protection and atomic event deduplication.

pub mod gateway;
#[cfg(feature = "postgres")]
pub mod postgres;
mod pure;
#[cfg(feature = "sqlite")]
pub mod sqlite;

#[expect(
    deprecated,
    reason = "re-export deprecated BoxPaymentFuture alias until 0.5"
)]
pub use gateway::{
    AsyncPaymentGateway, BoxPaymentFuture, ChargeCreated, CreateChargeRequest, CreateRefundRequest,
    GatewayError, NextAction, PaymentGateway, QueryChargeRequest, QueryRefundRequest,
    RefundCreated,
};
pub use pure::{
    ConvergenceEffect, LocalSettlementRecord, PAYMENT_INTENTS_TABLE, PAYMENT_PROVIDER_EVENTS_TABLE,
    PaymentConvergence, PaymentDomainEvent, PaymentError, PaymentIntent, PaymentStatus,
    ProviderChargeSnapshot, ProviderChargeStatus, ProviderEventReceipt, ProviderRefundSnapshot,
    ProviderRefundStatus, ProviderSettlementRecord, REFUND_INTENTS_TABLE, ReconciliationDiff,
    ReconciliationDiffKind, ReconciliationReport, RefundConvergence, RefundIntent, RefundStatus,
    converge_payment, converge_refund, plan_create_payment, plan_create_refund,
    reconcile_settlements, record_charge_outcome, record_refund_outcome,
};

#[cfg(feature = "sqlite")]
#[expect(
    deprecated,
    reason = "re-export deprecated DDL/ensure helpers until 0.5"
)]
pub use sqlite::{
    PAYMENT_SCHEMA_DDL, SqlitePaymentError, SqlitePaymentStore, ensure_payment_tables,
    payment_schema_migration,
};

#[cfg(feature = "postgres")]
pub use postgres::{PgPaymentError, PgPaymentStore};
