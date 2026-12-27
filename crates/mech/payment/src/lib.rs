#![forbid(unsafe_code)]
//! Zero-Tokio, channel-neutral payment & refund intent state machine, memory-bounded
//! [`SortedRecords`] reconciliation kernel, external async gateway port, and native PostgreSQL
//! [`svrkit_pg::PgTxEnv`] blanket extension:
//! - [`intent`]: exhaustive `PaymentIntent` / `RefundIntent` FSM with 100%-private fields,
//!   pure `*Transition` outputs, `Provider*Payload` external snapshots, compile-time refund
//!   ceiling invariants (`refunded_minor + pending_refund_minor <= captured_minor`), and
//!   monotonic out-of-order notification convergence.
//! - [`reconcile`]: memory-bounded [`SortedRecords`] merge-join supporting bidirectional
//!   payment and refund settlement reconciliation with zero `BTreeMap` input copies.
//! - [`port`]: 4-method RPITIT [`PaymentGateway`] + object-safe [`DynPaymentGateway`] for
//!   external network boundaries only.
//! - [`pg`] (`postgres` feature): capability-inverted [`PgPaymentTxExt`] (`tx.payment()`)
//!   using schema-qualified `"{schema}".payment_*` / `refund_intents` tables, composite
//!   `(provider, provider_trade_no)` / `(provider, provider_refund_no)` uniqueness, strict
//!   `payment_intents` -> `refund_intents` lock ordering, CAS `version` conflict distinction,
//!   and atomic single-TX `ingest_and_converge_webhook`.

pub mod intent;
#[cfg(feature = "postgres")]
pub mod pg;
pub mod port;
pub mod reconcile;

pub use intent::{
    ConvergenceEffect, PAYMENT_INTENTS_TABLE, PAYMENT_PROVIDER_EVENTS_TABLE, PaymentConflictError,
    PaymentDomainEvent, PaymentError, PaymentIntent, PaymentStatus, PaymentTransition,
    ProviderChargePayload, ProviderChargeStatus, ProviderEventReceipt, ProviderRefundPayload,
    ProviderRefundStatus, ProviderWebhookPayload, REFUND_INTENTS_TABLE, RefundIntent, RefundStatus,
    RefundTransition, ReserveRefundTransition, converge_payment, converge_refund,
    plan_create_payment, plan_create_refund, record_charge_outcome, record_refund_outcome,
};
#[cfg(feature = "postgres")]
pub use pg::{
    PgPaymentError, PgPaymentRepo, PgPaymentTxExt, WebhookIngestOutcome, payment_migration,
    payment_schema_ddl,
};
pub use port::{
    ChargeCreated, CreateChargeRequest, CreateRefundRequest, DynPaymentGateway, GatewayError,
    NextAction, PaymentGateway, QueryChargeRequest, QueryRefundRequest, RefundCreated,
};
pub use reconcile::{
    LocalPaymentRecord, LocalRefundRecord, ProviderPaymentRecord, ProviderRefundRecord,
    ReconciliationDiff, ReconciliationDiffKind, ReconciliationEntityKind, ReconciliationError,
    ReconciliationKey, ReconciliationReport, SortedRecords, reconcile_payments, reconcile_refunds,
};
