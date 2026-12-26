#![forbid(unsafe_code)]
//! Zero-Tokio, channel-neutral payment & refund intent state machine, reconciliation kernel,
//! minimal async gateway port, and optional SQLite/PostgreSQL persistence adapters:
//! - [`intent`] & [`reconcile`]: exhaustive `PaymentIntent` / `RefundIntent` FSM with compile-time
//!   refund ceiling invariants (`refunded_minor + pending_refund_minor <= captured_minor`),
//!   monotonic out-of-order notification convergence, and settlement reconciliation.
//! - [`port`]: 4-method RPITIT [`PaymentGateway`] + object-safe [`DynPaymentGateway`] +
//!   [`PaymentStore`] with merchant trade/refund numbers as first-class query keys and
//!   protocol-neutral [`NextAction`].
//! - [`sqlite`] (`sqlite` feature): in-transaction SQLite persistence adapter with `CHECK` +
//!   conditional-update over-refund protection and atomic `provider_event_id` deduplication.
//! - [`postgres`] (`postgres` feature): schema-qualified PostgreSQL persistence adapter with
//!   `SELECT ... FOR UPDATE` + `CHECK` over-refund protection and atomic event deduplication.

pub mod intent;
pub mod port;
#[cfg(feature = "postgres")]
pub mod postgres;
pub mod reconcile;
#[cfg(feature = "sqlite")]
pub mod sqlite;
#[cfg(feature = "testing")]
pub mod testing;

pub use intent::{
    ConvergenceEffect, PAYMENT_INTENTS_TABLE, PAYMENT_PROVIDER_EVENTS_TABLE, PaymentConvergence,
    PaymentDomainEvent, PaymentError, PaymentIntent, PaymentStatus, ProviderChargeSnapshot,
    ProviderChargeStatus, ProviderEventReceipt, ProviderRefundSnapshot, ProviderRefundStatus,
    REFUND_INTENTS_TABLE, RefundConvergence, RefundIntent, RefundStatus, converge_payment,
    converge_refund, plan_create_payment, plan_create_refund, record_charge_outcome,
    record_refund_outcome,
};
pub use port::{
    ChargeCreated, CreateChargeRequest, CreateRefundRequest, DynPaymentGateway, GatewayError,
    NextAction, PaymentGateway, PaymentStore, PaymentStoreError, QueryChargeRequest,
    QueryRefundRequest, RefundCreated,
};
pub use reconcile::{
    LocalSettlementRecord, ProviderSettlementRecord, ReconciliationDiff, ReconciliationDiffKind,
    ReconciliationReport, reconcile_settlements,
};

#[cfg(feature = "sqlite")]
pub use sqlite::{SqlitePaymentError, SqlitePaymentPoolStore, SqlitePaymentStore};

#[cfg(feature = "postgres")]
pub use postgres::{PgPaymentError, PgPaymentPoolStore, PgPaymentStore};
