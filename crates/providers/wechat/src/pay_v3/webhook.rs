//! WeChat Pay v3 webhook envelope decoding, AEAD decryption, and channel-neutral snapshot mapping.

use serde::{Deserialize, Serialize};
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{ApplicationError, EpochMs, SecretString};
use svrkit_payment::{
    ProviderChargeSnapshot, ProviderChargeStatus, ProviderRefundSnapshot, ProviderRefundStatus,
};

use super::crypto::decrypt_wechat_v3_resource;

/// Outer WeChat Pay v3 webhook notification envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WechatWebhookEnvelope {
    pub id: String,
    pub create_time: String,
    pub event_type: String,
    pub resource_type: String,
    #[serde(default)]
    pub summary: String,
    pub resource: WechatEncryptedResource,
}

/// Encrypted AEAD resource block inside [`WechatWebhookEnvelope`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WechatEncryptedResource {
    pub original_type: String,
    pub algorithm: String,
    pub ciphertext: String,
    #[serde(default)]
    pub associated_data: String,
    pub nonce: String,
}

/// WeChat Pay v3 amount object on transaction queries and payment callbacks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WechatTransactionAmount {
    pub total: i64,
    #[serde(default)]
    pub payer_total: Option<i64>,
    #[serde(default)]
    pub currency: Option<String>,
}

/// Decrypted or queried WeChat Pay v3 JSAPI transaction payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WechatTransactionResource {
    pub mchid: String,
    #[serde(default)]
    pub appid: Option<String>,
    pub out_trade_no: String,
    #[serde(default)]
    pub transaction_id: Option<String>,
    pub trade_state: String,
    #[serde(default)]
    pub trade_state_desc: Option<String>,
    #[serde(default)]
    pub amount: Option<WechatTransactionAmount>,
}

/// WeChat Pay v3 amount object on refund queries and refund callbacks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WechatRefundAmount {
    pub total: i64,
    pub refund: i64,
    #[serde(default)]
    pub currency: Option<String>,
}

/// Decrypted or queried WeChat Pay v3 domestic refund payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WechatRefundResource {
    #[serde(default)]
    pub mchid: Option<String>,
    pub out_trade_no: String,
    #[serde(default)]
    pub transaction_id: Option<String>,
    pub out_refund_no: String,
    #[serde(default)]
    pub refund_id: Option<String>,
    /// Present on refund webhook notifications (`refund_status`) or refund queries (`status`).
    #[serde(alias = "status")]
    pub refund_status: String,
    pub amount: WechatRefundAmount,
}

/// Channel-neutral payment/refund event parsed from an authenticated WeChat Pay v3 webhook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WechatWebhookEvent {
    Transaction {
        event_id: String,
        snapshot: ProviderChargeSnapshot,
    },
    Refund {
        event_id: String,
        snapshot: ProviderRefundSnapshot,
    },
    Unsupported {
        event_id: String,
        event_type: String,
    },
}

/// Maps WeChat Pay v3 `trade_state` strings to channel-neutral [`ProviderChargeStatus`].
pub fn wechat_trade_state_to_status(trade_state: &str) -> Result<ProviderChargeStatus, String> {
    match trade_state.trim().to_ascii_uppercase().as_str() {
        "NOTPAY" | "USERPAYING" | "ACCEPT" => Ok(ProviderChargeStatus::Pending),
        "SUCCESS" | "REFUND" => Ok(ProviderChargeStatus::Succeeded),
        "PAYERROR" => Ok(ProviderChargeStatus::Failed),
        "CLOSED" | "REVOKED" => Ok(ProviderChargeStatus::Closed),
        other => Err(format!("unrecognized WeChat trade_state `{other}`")),
    }
}

/// Maps WeChat Pay v3 refund `status` / `refund_status` strings to [`ProviderRefundStatus`].
pub fn wechat_refund_status_to_status(status: &str) -> Result<ProviderRefundStatus, String> {
    match status.trim().to_ascii_uppercase().as_str() {
        "PROCESSING" => Ok(ProviderRefundStatus::Processing),
        "SUCCESS" => Ok(ProviderRefundStatus::Succeeded),
        "ABNORMAL" => Ok(ProviderRefundStatus::Failed),
        "CLOSED" => Ok(ProviderRefundStatus::Closed),
        other => Err(format!("unrecognized WeChat refund status `{other}`")),
    }
}

/// Converts a WeChat Pay v3 transaction payload into a channel-neutral [`ProviderChargeSnapshot`].
pub fn transaction_to_snapshot(
    tx: &WechatTransactionResource,
    occurred_at: EpochMs,
) -> Result<ProviderChargeSnapshot, String> {
    let status = wechat_trade_state_to_status(&tx.trade_state)?;
    let (currency, amount) = match tx.amount.as_ref() {
        Some(amt) => {
            let code = amt.currency.as_deref().unwrap_or("CNY");
            let currency = CurrencyCode::parse(code).map_err(|e| e.to_string())?;
            let amount = NonNegativeMinorAmount::new(amt.total).map_err(|e| e.to_string())?;
            (currency, amount)
        }
        None => (CurrencyCode::CNY, NonNegativeMinorAmount::ZERO),
    };

    Ok(ProviderChargeSnapshot {
        merchant_trade_no: tx.out_trade_no.clone(),
        provider_trade_no: tx.transaction_id.clone(),
        status,
        currency,
        amount,
        occurred_at,
    })
}

/// Converts a WeChat Pay v3 refund payload into a channel-neutral [`ProviderRefundSnapshot`].
pub fn refund_to_snapshot(
    rf: &WechatRefundResource,
    occurred_at: EpochMs,
) -> Result<ProviderRefundSnapshot, String> {
    let status = wechat_refund_status_to_status(&rf.refund_status)?;
    let currency = CurrencyCode::parse(rf.amount.currency.as_deref().unwrap_or("CNY"))
        .map_err(|e| e.to_string())?;
    let amount = NonNegativeMinorAmount::new(rf.amount.refund).map_err(|e| e.to_string())?;
    Ok(ProviderRefundSnapshot {
        merchant_refund_no: rf.out_refund_no.clone(),
        merchant_trade_no: rf.out_trade_no.clone(),
        provider_refund_no: rf.refund_id.clone(),
        status,
        currency,
        amount,
        occurred_at,
    })
}

/// Parses and AEAD-decrypts an already signature-verified WeChat Pay v3 webhook body.
pub fn parse_and_decrypt_wechat_webhook(
    api_v3_key: &SecretString,
    raw_body: &[u8],
    occurred_at: EpochMs,
) -> Result<WechatWebhookEvent, ApplicationError> {
    let envelope: WechatWebhookEnvelope = serde_json::from_slice(raw_body).map_err(|_| {
        ApplicationError::bad_request(
            "WECHAT_WEBHOOK_INVALID_JSON",
            "Invalid WeChat webhook JSON envelope",
        )
    })?;
    let event_id = envelope.id.trim().to_owned();
    if event_id.is_empty() {
        return Err(ApplicationError::bad_request(
            "WECHAT_WEBHOOK_MISSING_ID",
            "WeChat webhook envelope missing event id",
        ));
    }
    if envelope.resource.algorithm != "AEAD_AES_256_GCM" {
        return Err(ApplicationError::bad_request(
            "WECHAT_WEBHOOK_UNSUPPORTED_CIPHER",
            format!(
                "Unsupported WeChat webhook cipher algorithm `{}`",
                envelope.resource.algorithm
            ),
        ));
    }

    let plaintext = decrypt_wechat_v3_resource(
        api_v3_key,
        &envelope.resource.ciphertext,
        &envelope.resource.nonce,
        &envelope.resource.associated_data,
    )
    .map_err(|e| {
        ApplicationError::unauthenticated(
            "WECHAT_WEBHOOK_DECRYPT_FAILED",
            "Failed to decrypt WeChat webhook resource",
        )
        .with_detail(e.to_string())
    })?;

    match envelope.event_type.as_str() {
        "TRANSACTION.SUCCESS" | "TRANSACTION.CLOSED" | "TRANSACTION.PAYERROR" => {
            let tx: WechatTransactionResource =
                serde_json::from_slice(&plaintext).map_err(|_| {
                    ApplicationError::bad_request(
                        "WECHAT_WEBHOOK_INVALID_TRANSACTION",
                        "Invalid decrypted WeChat transaction JSON",
                    )
                })?;
            let snapshot = transaction_to_snapshot(&tx, occurred_at).map_err(|detail| {
                ApplicationError::bad_request(
                    "WECHAT_WEBHOOK_INVALID_TRANSACTION",
                    "Invalid WeChat transaction snapshot",
                )
                .with_detail(detail)
            })?;
            Ok(WechatWebhookEvent::Transaction { event_id, snapshot })
        }
        "REFUND.SUCCESS" | "REFUND.ABNORMAL" | "REFUND.CLOSED" => {
            let rf: WechatRefundResource = serde_json::from_slice(&plaintext).map_err(|_| {
                ApplicationError::bad_request(
                    "WECHAT_WEBHOOK_INVALID_REFUND",
                    "Invalid decrypted WeChat refund JSON",
                )
            })?;
            let snapshot = refund_to_snapshot(&rf, occurred_at).map_err(|detail| {
                ApplicationError::bad_request(
                    "WECHAT_WEBHOOK_INVALID_REFUND",
                    "Invalid WeChat refund snapshot",
                )
                .with_detail(detail)
            })?;
            Ok(WechatWebhookEvent::Refund { event_id, snapshot })
        }
        other => Ok(WechatWebhookEvent::Unsupported {
            event_id,
            event_type: other.to_owned(),
        }),
    }
}
