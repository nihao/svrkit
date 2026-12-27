//! Channel-neutral external payment gateway port for `svrkit-payment`.
//!
//! External network boundary ONLY: 4-method RPITIT [`PaymentGateway`] + object-safe
//! [`DynPaymentGateway`] with 100%-private request/response structs and redacted [`NextAction`].

use core::fmt;
use core::future::Future;

use serde::{Deserialize, Serialize};
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{ApplicationError, BoxFuture, ClassifyRetry, EpochMs, ErrorKind, RetryClass};

use crate::intent::{
    PaymentError, ProviderChargePayload, ProviderRefundPayload, ProviderRefundStatus, validate_id,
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

/// Request payload passed to [`PaymentGateway::create_charge`] (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateChargeRequest {
    merchant_trade_no: String,
    currency: CurrencyCode,
    amount: NonNegativeMinorAmount,
    description: String,
    notify_url: Option<String>,
    expires_at: Option<EpochMs>,
    /// Optional opaque channel-specific parameters (kept outside core typed fields).
    #[serde(default)]
    channel_params: serde_json::Value,
}

impl CreateChargeRequest {
    pub fn new(
        merchant_trade_no: impl Into<String>,
        currency: CurrencyCode,
        amount: NonNegativeMinorAmount,
        description: impl Into<String>,
    ) -> Result<Self, PaymentError> {
        let merchant_trade_no = merchant_trade_no.into();
        validate_id(&merchant_trade_no, "merchant_trade_no")?;
        if amount.is_zero() {
            return Err(PaymentError::ZeroAmount);
        }
        Ok(Self {
            merchant_trade_no,
            currency,
            amount,
            description: description.into(),
            notify_url: None,
            expires_at: None,
            channel_params: serde_json::Value::Null,
        })
    }

    #[must_use]
    pub fn with_notify_url(mut self, notify_url: impl Into<String>) -> Self {
        self.notify_url = Some(notify_url.into());
        self
    }

    #[must_use]
    pub const fn with_expires_at(mut self, expires_at: EpochMs) -> Self {
        self.expires_at = Some(expires_at);
        self
    }

    #[must_use]
    pub fn with_channel_params(mut self, channel_params: serde_json::Value) -> Self {
        self.channel_params = channel_params;
        self
    }

    #[must_use]
    pub fn merchant_trade_no(&self) -> &str {
        &self.merchant_trade_no
    }

    #[must_use]
    pub const fn currency(&self) -> CurrencyCode {
        self.currency
    }

    #[must_use]
    pub const fn amount(&self) -> NonNegativeMinorAmount {
        self.amount
    }

    #[must_use]
    pub fn description(&self) -> &str {
        &self.description
    }

    #[must_use]
    pub fn notify_url(&self) -> Option<&str> {
        self.notify_url.as_deref()
    }

    #[must_use]
    pub const fn expires_at(&self) -> Option<EpochMs> {
        self.expires_at
    }

    #[must_use]
    pub const fn channel_params(&self) -> &serde_json::Value {
        &self.channel_params
    }
}

/// Provider acknowledgement returned by [`PaymentGateway::create_charge`] (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChargeCreated {
    provider_trade_no: Option<String>,
    next_action: NextAction,
    expires_at: Option<EpochMs>,
}

impl ChargeCreated {
    #[must_use]
    pub const fn new(
        provider_trade_no: Option<String>,
        next_action: NextAction,
        expires_at: Option<EpochMs>,
    ) -> Self {
        Self {
            provider_trade_no,
            next_action,
            expires_at,
        }
    }

    #[must_use]
    pub fn provider_trade_no(&self) -> Option<&str> {
        self.provider_trade_no.as_deref()
    }

    #[must_use]
    pub const fn next_action(&self) -> &NextAction {
        &self.next_action
    }

    #[must_use]
    pub const fn expires_at(&self) -> Option<EpochMs> {
        self.expires_at
    }
}

/// Lookup request for [`PaymentGateway::query_charge`] (100% private fields).
///
/// `merchant_trade_no` is the mandatory first-class key so `OutcomeUnknown` recovery works even
/// when no `provider_trade_no` was ever received.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryChargeRequest {
    merchant_trade_no: String,
    provider_trade_no: Option<String>,
}

impl QueryChargeRequest {
    pub fn new(merchant_trade_no: impl Into<String>) -> Result<Self, PaymentError> {
        let merchant_trade_no = merchant_trade_no.into();
        validate_id(&merchant_trade_no, "merchant_trade_no")?;
        Ok(Self {
            merchant_trade_no,
            provider_trade_no: None,
        })
    }

    pub fn with_provider_trade_no(
        mut self,
        provider_trade_no: impl Into<String>,
    ) -> Result<Self, PaymentError> {
        let trade_no = provider_trade_no.into();
        validate_id(&trade_no, "provider_trade_no")?;
        self.provider_trade_no = Some(trade_no);
        Ok(self)
    }

    #[must_use]
    pub fn merchant_trade_no(&self) -> &str {
        &self.merchant_trade_no
    }

    #[must_use]
    pub fn provider_trade_no(&self) -> Option<&str> {
        self.provider_trade_no.as_deref()
    }
}

/// Request payload passed to [`PaymentGateway::create_refund`] (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRefundRequest {
    merchant_trade_no: String,
    merchant_refund_no: String,
    provider_trade_no: Option<String>,
    currency: CurrencyCode,
    total_amount: NonNegativeMinorAmount,
    refund_amount: NonNegativeMinorAmount,
    reason: Option<String>,
    notify_url: Option<String>,
}

impl CreateRefundRequest {
    pub fn new(
        merchant_trade_no: impl Into<String>,
        merchant_refund_no: impl Into<String>,
        currency: CurrencyCode,
        total_amount: NonNegativeMinorAmount,
        refund_amount: NonNegativeMinorAmount,
    ) -> Result<Self, PaymentError> {
        let merchant_trade_no = merchant_trade_no.into();
        let merchant_refund_no = merchant_refund_no.into();
        validate_id(&merchant_trade_no, "merchant_trade_no")?;
        validate_id(&merchant_refund_no, "merchant_refund_no")?;
        if total_amount.is_zero() || refund_amount.is_zero() {
            return Err(PaymentError::ZeroAmount);
        }
        if refund_amount.as_i64() > total_amount.as_i64() {
            return Err(PaymentError::RefundExceedsCaptured {
                requested_minor: refund_amount.as_i64(),
                available_minor: total_amount.as_i64(),
            });
        }
        Ok(Self {
            merchant_trade_no,
            merchant_refund_no,
            provider_trade_no: None,
            currency,
            total_amount,
            refund_amount,
            reason: None,
            notify_url: None,
        })
    }

    pub fn with_provider_trade_no(
        mut self,
        provider_trade_no: impl Into<String>,
    ) -> Result<Self, PaymentError> {
        let trade_no = provider_trade_no.into();
        validate_id(&trade_no, "provider_trade_no")?;
        self.provider_trade_no = Some(trade_no);
        Ok(self)
    }

    #[must_use]
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    #[must_use]
    pub fn with_notify_url(mut self, notify_url: impl Into<String>) -> Self {
        self.notify_url = Some(notify_url.into());
        self
    }

    #[must_use]
    pub fn merchant_trade_no(&self) -> &str {
        &self.merchant_trade_no
    }

    #[must_use]
    pub fn merchant_refund_no(&self) -> &str {
        &self.merchant_refund_no
    }

    #[must_use]
    pub fn provider_trade_no(&self) -> Option<&str> {
        self.provider_trade_no.as_deref()
    }

    #[must_use]
    pub const fn currency(&self) -> CurrencyCode {
        self.currency
    }

    #[must_use]
    pub const fn total_amount(&self) -> NonNegativeMinorAmount {
        self.total_amount
    }

    #[must_use]
    pub const fn refund_amount(&self) -> NonNegativeMinorAmount {
        self.refund_amount
    }

    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    #[must_use]
    pub fn notify_url(&self) -> Option<&str> {
        self.notify_url.as_deref()
    }
}

/// Provider acknowledgement returned by [`PaymentGateway::create_refund`] (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefundCreated {
    provider_refund_no: Option<String>,
    status: ProviderRefundStatus,
}

impl RefundCreated {
    #[must_use]
    pub const fn new(provider_refund_no: Option<String>, status: ProviderRefundStatus) -> Self {
        Self {
            provider_refund_no,
            status,
        }
    }

    #[must_use]
    pub fn provider_refund_no(&self) -> Option<&str> {
        self.provider_refund_no.as_deref()
    }

    #[must_use]
    pub const fn status(&self) -> ProviderRefundStatus {
        self.status
    }
}

/// Lookup request for [`PaymentGateway::query_refund`] (100% private fields).
///
/// `merchant_refund_no` is the mandatory first-class key for `OutcomeUnknown` recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryRefundRequest {
    merchant_refund_no: String,
    merchant_trade_no: String,
    provider_refund_no: Option<String>,
}

impl QueryRefundRequest {
    pub fn new(
        merchant_refund_no: impl Into<String>,
        merchant_trade_no: impl Into<String>,
    ) -> Result<Self, PaymentError> {
        let merchant_refund_no = merchant_refund_no.into();
        let merchant_trade_no = merchant_trade_no.into();
        validate_id(&merchant_refund_no, "merchant_refund_no")?;
        validate_id(&merchant_trade_no, "merchant_trade_no")?;
        Ok(Self {
            merchant_refund_no,
            merchant_trade_no,
            provider_refund_no: None,
        })
    }

    pub fn with_provider_refund_no(
        mut self,
        provider_refund_no: impl Into<String>,
    ) -> Result<Self, PaymentError> {
        let refund_no = provider_refund_no.into();
        validate_id(&refund_no, "provider_refund_no")?;
        self.provider_refund_no = Some(refund_no);
        Ok(self)
    }

    #[must_use]
    pub fn merchant_refund_no(&self) -> &str {
        &self.merchant_refund_no
    }

    #[must_use]
    pub fn merchant_trade_no(&self) -> &str {
        &self.merchant_trade_no
    }

    #[must_use]
    pub fn provider_refund_no(&self) -> Option<&str> {
        self.provider_refund_no.as_deref()
    }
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
    ) -> impl Future<Output = Result<ProviderChargePayload, GatewayError>> + Send;

    fn create_refund(
        &self,
        request: &CreateRefundRequest,
    ) -> impl Future<Output = Result<RefundCreated, GatewayError>> + Send;

    fn query_refund(
        &self,
        request: &QueryRefundRequest,
    ) -> impl Future<Output = Result<ProviderRefundPayload, GatewayError>> + Send;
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
    ) -> BoxFuture<'a, Result<ProviderChargePayload, GatewayError>>;

    fn create_refund<'a>(
        &'a self,
        request: &'a CreateRefundRequest,
    ) -> BoxFuture<'a, Result<RefundCreated, GatewayError>>;

    fn query_refund<'a>(
        &'a self,
        request: &'a QueryRefundRequest,
    ) -> BoxFuture<'a, Result<ProviderRefundPayload, GatewayError>>;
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
    ) -> BoxFuture<'a, Result<ProviderChargePayload, GatewayError>> {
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
    ) -> BoxFuture<'a, Result<ProviderRefundPayload, GatewayError>> {
        Box::pin(PaymentGateway::query_refund(self, request))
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
