//! Channel-neutral payment gateway and atomic storage ports for `svrkit-payment`.
//!
//! - **Gateway port**: 4-method RPITIT [`PaymentGateway`] + object-safe [`DynPaymentGateway`].
//! - **Storage port**: atomic RPITIT [`PaymentStore`] encapsulating transaction boundaries,
//!   conditional refund-ceiling reservation, and `(provider, provider_event_id)` deduplication.

use core::fmt;
use core::future::Future;

use serde::{Deserialize, Serialize};
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{
    ApplicationError, BoxFuture, ClassifyRetry, DataIntegrityError, EpochMs, ErrorKind, RetryClass,
    contains_corrupt_fact,
};

use crate::intent::{
    PaymentConvergence, PaymentError, PaymentIntent, ProviderChargeSnapshot, ProviderEventReceipt,
    ProviderRefundSnapshot, ProviderRefundStatus, RefundConvergence, RefundIntent,
};

/// Channel-neutral client invocation instruction returned by [`PaymentGateway::create_charge`].
///
/// [`fmt::Debug`] is redacted so sensitive tokens (for example SDK pay signatures or client
/// secrets) are never leaked into structured logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum NextAction {
    None,
    RedirectUrl(String),
    QrCode(String),
    ClientSdkPayload(serde_json::Value),
}

impl fmt::Debug for NextAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("NextAction::None"),
            Self::RedirectUrl(_) => f.write_str("NextAction::RedirectUrl([REDACTED])"),
            Self::QrCode(_) => f.write_str("NextAction::QrCode([REDACTED])"),
            Self::ClientSdkPayload(_) => f.write_str("NextAction::ClientSdkPayload([REDACTED])"),
        }
    }
}

/// Request payload passed to [`PaymentGateway::create_charge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateChargeRequest {
    pub merchant_trade_no: String,
    pub currency: CurrencyCode,
    pub amount: NonNegativeMinorAmount,
    pub description: String,
    pub notify_url: Option<String>,
    pub expires_at: Option<EpochMs>,
    /// Optional opaque channel-specific parameters (kept outside core typed fields).
    #[serde(default)]
    pub channel_params: serde_json::Value,
}

/// Provider acknowledgement returned by [`PaymentGateway::create_charge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChargeCreated {
    pub provider_trade_no: Option<String>,
    pub next_action: NextAction,
    pub expires_at: Option<EpochMs>,
}

/// Lookup request for [`PaymentGateway::query_charge`].
///
/// `merchant_trade_no` is the mandatory first-class key so `OutcomeUnknown` recovery works even
/// when no `provider_trade_no` was ever received.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryChargeRequest {
    pub merchant_trade_no: String,
    pub provider_trade_no: Option<String>,
}

/// Request payload passed to [`PaymentGateway::create_refund`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRefundRequest {
    pub merchant_trade_no: String,
    pub merchant_refund_no: String,
    pub provider_trade_no: Option<String>,
    pub currency: CurrencyCode,
    pub total_amount: NonNegativeMinorAmount,
    pub refund_amount: NonNegativeMinorAmount,
    pub reason: Option<String>,
    pub notify_url: Option<String>,
}

/// Provider acknowledgement returned by [`PaymentGateway::create_refund`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefundCreated {
    pub provider_refund_no: Option<String>,
    pub status: ProviderRefundStatus,
}

/// Lookup request for [`PaymentGateway::query_refund`].
///
/// `merchant_refund_no` is the mandatory first-class key for `OutcomeUnknown` recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryRefundRequest {
    pub merchant_refund_no: String,
    pub merchant_trade_no: String,
    pub provider_refund_no: Option<String>,
}

/// Sanitized errors returned by external [`PaymentGateway`] implementations.
///
/// Network timeouts or connection drops during mutating calls (`create_charge`, `create_refund`)
/// MUST map to [`GatewayError::UnknownOutcome`] so callers never blindly issue a duplicate charge.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GatewayError {
    #[error("transient payment gateway error ({code}): {detail}")]
    Transient { code: &'static str, detail: String },
    #[error("payment gateway outcome unknown (must query before retrying): {detail}")]
    UnknownOutcome { detail: String },
    #[error("payment gateway rate limited")]
    RateLimited,
    #[error("permanent payment gateway rejection ({code}): {detail}")]
    Permanent { code: String, detail: String },
}

impl From<GatewayError> for ApplicationError {
    fn from(err: GatewayError) -> Self {
        use svrkit_core::UnknownOutcomeError;
        match err {
            GatewayError::Transient { .. } | GatewayError::RateLimited => Self::unavailable(
                "PAYMENT_GATEWAY_UNAVAILABLE",
                "Payment gateway temporarily unavailable",
            )
            .with_source(err),
            GatewayError::UnknownOutcome { .. } => Self::internal_with_source(
                UnknownOutcomeError::with_source("payment gateway outcome unknown", err),
            ),
            GatewayError::Permanent { .. } => Self::new(
                ErrorKind::BadGateway,
                "PAYMENT_GATEWAY_REJECTED",
                "Payment gateway rejected the request",
            )
            .with_source(err),
        }
    }
}

impl ClassifyRetry for GatewayError {
    fn retry_class(&self) -> RetryClass {
        match self {
            Self::Transient { .. } | Self::RateLimited => RetryClass::Transient,
            Self::UnknownOutcome { .. } => RetryClass::UnknownOutcome,
            Self::Permanent { .. } => RetryClass::Permanent,
        }
    }
}

/// Primary zero-allocation 4-method RPITIT payment gateway contract.
pub trait PaymentGateway: Send + Sync {
    /// Stable provider name (e.g. `"wechat_pay_v3"`, `"stripe"`).
    fn provider_name(&self) -> &str;

    fn create_charge(
        &self,
        request: &CreateChargeRequest,
    ) -> impl Future<Output = Result<ChargeCreated, GatewayError>> + Send;

    fn query_charge(
        &self,
        request: &QueryChargeRequest,
    ) -> impl Future<Output = Result<ProviderChargeSnapshot, GatewayError>> + Send;

    fn create_refund(
        &self,
        request: &CreateRefundRequest,
    ) -> impl Future<Output = Result<RefundCreated, GatewayError>> + Send;

    fn query_refund(
        &self,
        request: &QueryRefundRequest,
    ) -> impl Future<Output = Result<ProviderRefundSnapshot, GatewayError>> + Send;
}

/// Object-safe dynamic-dispatch wrapper for [`PaymentGateway`] (`Arc<dyn DynPaymentGateway>`).
pub trait DynPaymentGateway: Send + Sync {
    /// Stable provider name (e.g. `"wechat_pay_v3"`, `"stripe"`).
    fn provider_name(&self) -> &str;

    fn create_charge<'a>(
        &'a self,
        request: &'a CreateChargeRequest,
    ) -> BoxFuture<'a, Result<ChargeCreated, GatewayError>>;

    fn query_charge<'a>(
        &'a self,
        request: &'a QueryChargeRequest,
    ) -> BoxFuture<'a, Result<ProviderChargeSnapshot, GatewayError>>;

    fn create_refund<'a>(
        &'a self,
        request: &'a CreateRefundRequest,
    ) -> BoxFuture<'a, Result<RefundCreated, GatewayError>>;

    fn query_refund<'a>(
        &'a self,
        request: &'a QueryRefundRequest,
    ) -> BoxFuture<'a, Result<ProviderRefundSnapshot, GatewayError>>;
}

impl<T: PaymentGateway> DynPaymentGateway for T {
    fn provider_name(&self) -> &str {
        PaymentGateway::provider_name(self)
    }

    fn create_charge<'a>(
        &'a self,
        request: &'a CreateChargeRequest,
    ) -> BoxFuture<'a, Result<ChargeCreated, GatewayError>> {
        Box::pin(PaymentGateway::create_charge(self, request))
    }

    fn query_charge<'a>(
        &'a self,
        request: &'a QueryChargeRequest,
    ) -> BoxFuture<'a, Result<ProviderChargeSnapshot, GatewayError>> {
        Box::pin(PaymentGateway::query_charge(self, request))
    }

    fn create_refund<'a>(
        &'a self,
        request: &'a CreateRefundRequest,
    ) -> BoxFuture<'a, Result<RefundCreated, GatewayError>> {
        Box::pin(PaymentGateway::create_refund(self, request))
    }

    fn query_refund<'a>(
        &'a self,
        request: &'a QueryRefundRequest,
    ) -> BoxFuture<'a, Result<ProviderRefundSnapshot, GatewayError>> {
        Box::pin(PaymentGateway::query_refund(self, request))
    }
}

/// Protocol-agnostic error returned by [`PaymentStore`] implementations.
#[derive(Debug, thiserror::Error)]
pub enum PaymentStoreError {
    #[error("{0}")]
    Payment(#[from] PaymentError),
    #[error("corrupt payment persistence row: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("payment store temporarily unavailable: {message}")]
    Unavailable { message: String },
    #[error("payment store internal error: {message}")]
    Internal { message: String },
}

impl PaymentStoreError {
    /// Constructs a transient storage unavailability error.
    #[must_use]
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::Unavailable {
            message: message.into(),
        }
    }

    /// Constructs a permanent internal storage error.
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal {
            message: message.into(),
        }
    }
}

impl From<PaymentStoreError> for ApplicationError {
    fn from(err: PaymentStoreError) -> Self {
        match err {
            PaymentStoreError::Payment(err) => Self::from(err),
            PaymentStoreError::Corrupt(fact) => Self::corrupt_fact(fact),
            PaymentStoreError::Unavailable { .. } => Self::unavailable(
                "PAYMENT_STORE_UNAVAILABLE",
                "Payment store temporarily unavailable",
            )
            .with_source(err),
            PaymentStoreError::Internal { .. } => Self::new(
                ErrorKind::Internal,
                "PAYMENT_STORE_ERROR",
                "Payment store error",
            )
            .with_source(err),
        }
    }
}

impl ClassifyRetry for PaymentStoreError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Unavailable { .. } => RetryClass::Transient,
            Self::Payment(_) | Self::Corrupt(_) | Self::Internal { .. } => RetryClass::Permanent,
        }
    }
}

/// Atomic persistence port for payment intents, refund intents, and provider event deduplication.
pub trait PaymentStore: Send + Sync {
    /// Atomically and idempotently creates a [`PaymentIntent`] in `PendingSubmission`.
    fn create_payment_intent(
        &self,
        intent_id: &str,
        merchant_trade_no: &str,
        provider: &str,
        currency: CurrencyCode,
        amount: NonNegativeMinorAmount,
        now: EpochMs,
    ) -> impl Future<Output = Result<PaymentIntent, PaymentStoreError>> + Send;

    /// Loads a [`PaymentIntent`] by `intent_id`.
    fn load_payment(
        &self,
        intent_id: &str,
    ) -> impl Future<Output = Result<Option<PaymentIntent>, PaymentStoreError>> + Send;

    /// Loads a [`PaymentIntent`] by `merchant_trade_no`.
    fn load_payment_by_trade_no(
        &self,
        merchant_trade_no: &str,
    ) -> impl Future<Output = Result<Option<PaymentIntent>, PaymentStoreError>> + Send;

    /// Records the outcome of an outbound `create_charge` call.
    fn record_charge_submission(
        &self,
        merchant_trade_no: &str,
        provider_trade_no: Option<String>,
        unknown_outcome: bool,
        now: EpochMs,
    ) -> impl Future<Output = Result<PaymentConvergence, PaymentStoreError>> + Send;

    /// Atomically records an inbound `(provider, provider_event_id)` deduplication receipt.
    fn record_provider_event_once(
        &self,
        provider: &str,
        provider_event_id: &str,
        payload_sha256: &str,
        now: EpochMs,
    ) -> impl Future<Output = Result<ProviderEventReceipt, PaymentStoreError>> + Send;

    /// Monotonically converges a [`PaymentIntent`] against a [`ProviderChargeSnapshot`].
    fn converge_payment(
        &self,
        snapshot: &ProviderChargeSnapshot,
        now: EpochMs,
    ) -> impl Future<Output = Result<PaymentConvergence, PaymentStoreError>> + Send;

    /// Atomically reserves refund headroom and inserts a [`RefundIntent`].
    fn reserve_refund_intent(
        &self,
        payment_intent_id: &str,
        refund_id: &str,
        merchant_refund_no: &str,
        amount: NonNegativeMinorAmount,
        now: EpochMs,
    ) -> impl Future<Output = Result<(PaymentIntent, RefundIntent), PaymentStoreError>> + Send;

    /// Loads a [`RefundIntent`] by `merchant_refund_no`.
    fn load_refund_by_no(
        &self,
        merchant_refund_no: &str,
    ) -> impl Future<Output = Result<Option<RefundIntent>, PaymentStoreError>> + Send;

    /// Records the outcome of an outbound `create_refund` call.
    fn record_refund_submission(
        &self,
        merchant_refund_no: &str,
        provider_refund_no: Option<String>,
        outcome: Option<ProviderRefundStatus>,
        now: EpochMs,
    ) -> impl Future<Output = Result<RefundConvergence, PaymentStoreError>> + Send;

    /// Monotonically converges a [`RefundIntent`] and updates its parent [`PaymentIntent`].
    fn converge_refund(
        &self,
        snapshot: &ProviderRefundSnapshot,
        now: EpochMs,
    ) -> impl Future<Output = Result<RefundConvergence, PaymentStoreError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_action_debug_redacts_sensitive_payloads_and_gateway_errors_classify_retry() {
        let action = NextAction::ClientSdkPayload(serde_json::json!({
            "paySign": "super-secret-signature-value",
            "client_secret": "pi_secret_123"
        }));
        let dbg = format!("{action:?}");
        assert!(!dbg.contains("super-secret-signature-value"));
        assert!(!dbg.contains("pi_secret_123"));
        assert!(dbg.contains("REDACTED"));

        assert_eq!(
            GatewayError::UnknownOutcome {
                detail: "timeout".to_owned()
            }
            .retry_class(),
            RetryClass::UnknownOutcome
        );
        assert_eq!(
            GatewayError::RateLimited.retry_class(),
            RetryClass::Transient
        );
        assert_eq!(
            GatewayError::Permanent {
                code: "INVALID".to_owned(),
                detail: "bad".to_owned()
            }
            .retry_class(),
            RetryClass::Permanent
        );
    }
}
