//! Channel-neutral 4-method payment gateway port (`create_charge`, `query_charge`,
//! `create_refund`, `query_refund`) using Rust 2024 RPITIT [`AsyncPaymentGateway`] with a blanket
//! implementation to object-safe [`PaymentGateway`].

use core::fmt;
use core::future::Future;

use serde::{Deserialize, Serialize};
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{BoxFuture, ClassifyRetry, EpochMs, RetryClass};

use crate::pure::{ProviderChargeSnapshot, ProviderRefundSnapshot, ProviderRefundStatus};

/// Deprecated alias for [`svrkit_core::BoxFuture`].
#[deprecated(since = "0.4.0", note = "use `svrkit_core::BoxFuture` instead")]
pub type BoxPaymentFuture<'a, T> = BoxFuture<'a, T>;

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

impl From<GatewayError> for svrkit_core::ApplicationError {
    fn from(err: GatewayError) -> Self {
        use svrkit_core::{ErrorKind, UnknownOutcomeError};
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

/// Object-safe 4-method payment gateway contract (`Arc<dyn PaymentGateway>`).
pub trait PaymentGateway: Send + Sync {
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

/// Rust 2024 RPITIT extension trait for ergonomic async [`PaymentGateway`] implementations.
pub trait AsyncPaymentGateway: Send + Sync {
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

impl<T: AsyncPaymentGateway> PaymentGateway for T {
    fn provider_name(&self) -> &str {
        AsyncPaymentGateway::provider_name(self)
    }

    fn create_charge<'a>(
        &'a self,
        request: &'a CreateChargeRequest,
    ) -> BoxFuture<'a, Result<ChargeCreated, GatewayError>> {
        Box::pin(AsyncPaymentGateway::create_charge(self, request))
    }

    fn query_charge<'a>(
        &'a self,
        request: &'a QueryChargeRequest,
    ) -> BoxFuture<'a, Result<ProviderChargeSnapshot, GatewayError>> {
        Box::pin(AsyncPaymentGateway::query_charge(self, request))
    }

    fn create_refund<'a>(
        &'a self,
        request: &'a CreateRefundRequest,
    ) -> BoxFuture<'a, Result<RefundCreated, GatewayError>> {
        Box::pin(AsyncPaymentGateway::create_refund(self, request))
    }

    fn query_refund<'a>(
        &'a self,
        request: &'a QueryRefundRequest,
    ) -> BoxFuture<'a, Result<ProviderRefundSnapshot, GatewayError>> {
        Box::pin(AsyncPaymentGateway::query_refund(self, request))
    }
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
