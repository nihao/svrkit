//! Sanitized error types for WeChat Mini Program OpenAPI, crypto, and WeChat Pay v3.

use svrkit_core::{ApplicationError, ErrorKind};
use thiserror::Error;

/// Structured error returned by WeChat Mini Program OpenAPI and login-exchange calls.
///
/// Never embeds raw `app_secret`, `access_token`, or `session_key` values.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WechatApiError {
    /// Required WeChat credentials (`app_id` / `app_secret`) are not configured.
    #[error("WeChat Mini Program credentials are not configured")]
    Unconfigured,
    /// Caller supplied an invalid input (for example a blank `js_code` or parameter name).
    #[error("invalid WeChat API input: {0}")]
    InvalidInput(String),
    /// Outbound HTTP transport timed out.
    #[error("WeChat OpenAPI request timed out: {0}")]
    Timeout(String),
    /// Outbound HTTP transport failure or non-2xx status.
    #[error("WeChat OpenAPI transport error: {0}")]
    Transport(String),
    /// Upstream returned malformed JSON or omitted required fields.
    #[error("WeChat OpenAPI invalid response: {0}")]
    InvalidResponse(String),
    /// Upstream returned a non-zero WeChat `errcode`.
    #[error("WeChat OpenAPI error {errcode}: {errmsg}")]
    Upstream { errcode: i64, errmsg: String },
}

impl WechatApiError {
    /// Returns `true` when WeChat rejected the cached `access_token` (`40001` / `40014` / `42001`).
    #[must_use]
    pub const fn is_token_invalid(&self) -> bool {
        matches!(
            self,
            Self::Upstream {
                errcode: 40001 | 40014 | 42001,
                ..
            }
        )
    }

    /// Returns a low-cardinality sanitized tag safe for telemetry or database notes.
    #[must_use]
    pub fn sanitized_note(&self) -> String {
        match self {
            Self::Unconfigured => "wechat_openapi_unconfigured".to_owned(),
            Self::InvalidInput(_) => "wechat_openapi_invalid_input".to_owned(),
            Self::Timeout(_) => "wechat_openapi_timeout".to_owned(),
            Self::Transport(_) => "wechat_openapi_transport_error".to_owned(),
            Self::InvalidResponse(_) => "wechat_openapi_invalid_response".to_owned(),
            Self::Upstream { errcode, .. } => format!("wechat_errcode_{errcode}"),
        }
    }
}

impl From<WechatApiError> for ApplicationError {
    fn from(err: WechatApiError) -> Self {
        match &err {
            WechatApiError::Unconfigured => Self::unavailable(
                "WECHAT_AUTH_UNCONFIGURED",
                "WeChat Mini Program credentials are not configured",
            ),
            WechatApiError::InvalidInput(detail) => {
                Self::bad_request("INVALID_WECHAT_INPUT", "Invalid WeChat request input")
                    .with_detail(detail.clone())
            }
            WechatApiError::Timeout(detail) => {
                Self::gateway_timeout("WECHAT_TIMEOUT", "WeChat OpenAPI request timed out")
                    .with_detail(detail.clone())
            }
            WechatApiError::Transport(detail) => Self::bad_gateway(
                "WECHAT_TRANSPORT_ERROR",
                "WeChat OpenAPI transport request failed",
            )
            .with_detail(detail.clone()),
            WechatApiError::InvalidResponse(detail) => Self::bad_gateway(
                "WECHAT_UPSTREAM_INVALID",
                "WeChat OpenAPI returned an invalid response",
            )
            .with_detail(detail.clone()),
            WechatApiError::Upstream { errcode, errmsg } => match errcode {
                40029 | 40163 => Self::unauthenticated(
                    "INVALID_WECHAT_CODE",
                    "WeChat login code is invalid or expired",
                )
                .with_detail(if errmsg.is_empty() {
                    format!("errcode={errcode}")
                } else {
                    errmsg.clone()
                }),
                45011 => {
                    Self::rate_limited("WECHAT_RATE_LIMITED", "WeChat API frequency limit reached")
                        .with_detail(if errmsg.is_empty() {
                            "errcode=45011".to_owned()
                        } else {
                            errmsg.clone()
                        })
                }
                _ => Self::bad_gateway(
                    "WECHAT_UPSTREAM_ERROR",
                    "WeChat OpenAPI rejected the request",
                )
                .with_detail(format!("errcode={errcode} errmsg={errmsg}")),
            },
        }
    }
}

/// Sanitized cryptographic errors for WeChat Mini Program decryption and WeChat Pay v3.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WechatCryptoError {
    #[error("invalid merchant PKCS#8 RSA private key PEM")]
    InvalidMerchantPrivateKey,
    #[error("at least one WeChat Pay platform SPKI public key must be configured")]
    EmptyPlatformKeyRing,
    #[error("invalid WeChat Pay platform SPKI public key PEM for serial `{serial}`")]
    InvalidPlatformPublicKey { serial: String },
    #[error("WeChat Pay APIv3 key must be exactly 32 bytes")]
    InvalidApiV3KeyLength,
    #[error("invalid WeChat session key encoding or length")]
    InvalidSessionKey,
    #[error("invalid WeChat encrypted payload IV encoding or length")]
    InvalidIv,
    #[error("WeChat AEAD nonce must be exactly 12 bytes")]
    InvalidNonceLength,
    #[error("WeChat encrypted payload is not valid standard Base64")]
    InvalidCiphertextBase64,
    #[error("WeChat AES-128-CBC Mini Program payload decryption failed")]
    MiniappPayloadDecryptionFailed,
    #[error("decrypted WeChat Mini Program payload is not valid JSON or missing required fields")]
    InvalidMiniappPayloadJson,
    #[error("WeChat Mini Program payload watermark appid mismatch")]
    WatermarkAppIdMismatch,
    #[error("WeChat AEAD_AES_256_GCM decryption failed")]
    AeadDecryptionFailed,
    #[error("WeChat AEAD_AES_256_GCM encryption failed")]
    AeadEncryptionFailed,
    #[error("CSPRNG nonce generation failed")]
    RngFailed,
    #[error("WeChat Pay authorization header parameter contains forbidden characters")]
    InvalidHeaderParameter,
    #[error("WeChat Pay RSA-SHA256 signing operation failed")]
    SigningFailed,
}

impl From<WechatCryptoError> for ApplicationError {
    fn from(err: WechatCryptoError) -> Self {
        match &err {
            WechatCryptoError::WatermarkAppIdMismatch => {
                Self::forbidden("WECHAT_WATERMARK_MISMATCH", err.to_string())
            }
            WechatCryptoError::InvalidSessionKey
            | WechatCryptoError::InvalidIv
            | WechatCryptoError::InvalidCiphertextBase64
            | WechatCryptoError::MiniappPayloadDecryptionFailed
            | WechatCryptoError::InvalidMiniappPayloadJson
            | WechatCryptoError::InvalidHeaderParameter => {
                Self::bad_request("WECHAT_CRYPTO_INVALID_INPUT", err.to_string())
            }
            WechatCryptoError::InvalidMerchantPrivateKey
            | WechatCryptoError::EmptyPlatformKeyRing
            | WechatCryptoError::InvalidPlatformPublicKey { .. }
            | WechatCryptoError::InvalidApiV3KeyLength
            | WechatCryptoError::InvalidNonceLength
            | WechatCryptoError::AeadDecryptionFailed
            | WechatCryptoError::AeadEncryptionFailed
            | WechatCryptoError::RngFailed
            | WechatCryptoError::SigningFailed => Self::new(
                ErrorKind::Internal,
                "WECHAT_CRYPTO_ERROR",
                "WeChat cryptographic operation failed",
            )
            .with_source(err),
        }
    }
}

/// Typed configuration, mapping, and gateway construction errors for WeChat Pay v3.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WechatPayError {
    #[error("invalid WeChat Pay configuration ({field}): {reason}")]
    InvalidConfig {
        field: &'static str,
        reason: &'static str,
    },
    #[error("WeChat Pay URL rejected by outbound policy: {detail}")]
    OutboundUrlRejected { detail: String },
    #[error("invalid WeChat Pay URL `{field}`: {detail}")]
    InvalidUrl { field: &'static str, detail: String },
    #[error(transparent)]
    Crypto(#[from] WechatCryptoError),
    #[error(
        "WeChat trade_state `REFUND` cannot be mapped to ProviderChargeStatus; reconcile via refund API"
    )]
    TradeStateRequiresRefundReconciliation,
    #[error("unrecognized WeChat trade_state `{trade_state}`")]
    UnknownTradeState { trade_state: String },
    #[error("unrecognized WeChat refund status `{status}`")]
    UnknownRefundStatus { status: String },
    #[error("invalid WeChat Pay resource field `{field}`: {detail}")]
    InvalidResource { field: &'static str, detail: String },
}

impl From<WechatPayError> for ApplicationError {
    fn from(err: WechatPayError) -> Self {
        match err {
            WechatPayError::Crypto(c) => c.into(),
            WechatPayError::InvalidConfig { .. }
            | WechatPayError::OutboundUrlRejected { .. }
            | WechatPayError::InvalidUrl { .. }
            | WechatPayError::TradeStateRequiresRefundReconciliation
            | WechatPayError::UnknownTradeState { .. }
            | WechatPayError::UnknownRefundStatus { .. }
            | WechatPayError::InvalidResource { .. } => {
                Self::bad_request("WECHAT_PAY_INVALID_INPUT", err.to_string())
            }
        }
    }
}
