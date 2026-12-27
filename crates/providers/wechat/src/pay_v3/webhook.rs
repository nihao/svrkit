//! WeChat Pay v3 webhook envelope decoding, AEAD decryption, and channel-neutral payload mapping.

use serde::{Deserialize, Serialize};
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{ApplicationError, EpochMs, SecretString};
use svrkit_payment::{
    ProviderChargePayload, ProviderChargeStatus, ProviderRefundPayload, ProviderRefundStatus,
};

use super::crypto::decrypt_wechat_v3_resource;
use crate::error::WechatPayError;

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
        payload: ProviderChargePayload,
    },
    Refund {
        event_id: String,
        payload: ProviderRefundPayload,
    },
    Unsupported {
        event_id: String,
        event_type: String,
    },
}

/// Maps WeChat Pay v3 `trade_state` strings to channel-neutral [`ProviderChargeStatus`].
///
/// Rejects `"REFUND"` fail-closed so a refunded transaction is never misclassified as newly
/// `Succeeded`; refund state must be reconciled via the refund query/webhook path.
pub fn wechat_trade_state_to_status(
    trade_state: &str,
) -> Result<ProviderChargeStatus, WechatPayError> {
    match trade_state.trim().to_ascii_uppercase().as_str() {
        "NOTPAY" | "USERPAYING" | "ACCEPT" => Ok(ProviderChargeStatus::Pending),
        "SUCCESS" => Ok(ProviderChargeStatus::Succeeded),
        "REFUND" => Err(WechatPayError::TradeStateRequiresRefundReconciliation),
        "PAYERROR" => Ok(ProviderChargeStatus::Failed),
        "CLOSED" | "REVOKED" => Ok(ProviderChargeStatus::Closed),
        other => Err(WechatPayError::UnknownTradeState {
            trade_state: other.to_owned(),
        }),
    }
}

/// Maps WeChat Pay v3 refund `status` / `refund_status` strings to [`ProviderRefundStatus`].
pub fn wechat_refund_status_to_status(
    status: &str,
) -> Result<ProviderRefundStatus, WechatPayError> {
    match status.trim().to_ascii_uppercase().as_str() {
        "PROCESSING" => Ok(ProviderRefundStatus::Processing),
        "SUCCESS" => Ok(ProviderRefundStatus::Succeeded),
        "ABNORMAL" => Ok(ProviderRefundStatus::Failed),
        "CLOSED" => Ok(ProviderRefundStatus::Closed),
        other => Err(WechatPayError::UnknownRefundStatus {
            status: other.to_owned(),
        }),
    }
}

/// Converts a WeChat Pay v3 transaction payload into a channel-neutral [`ProviderChargePayload`].
///
/// Requires a non-empty `mchid`, non-empty `out_trade_no`, and an explicit `amount` object with
/// `currency` so missing fields never silently fabricate `0 CNY`.
pub fn transaction_to_payload(
    tx: &WechatTransactionResource,
    occurred_at: EpochMs,
) -> Result<ProviderChargePayload, WechatPayError> {
    if tx.mchid.trim().is_empty() {
        return Err(WechatPayError::InvalidResource {
            field: "mchid",
            detail: "WeChat transaction missing mchid".to_owned(),
        });
    }
    if tx.out_trade_no.trim().is_empty() {
        return Err(WechatPayError::InvalidResource {
            field: "out_trade_no",
            detail: "WeChat transaction missing out_trade_no".to_owned(),
        });
    }
    let status = wechat_trade_state_to_status(&tx.trade_state)?;
    let amt = tx
        .amount
        .as_ref()
        .ok_or_else(|| WechatPayError::InvalidResource {
            field: "amount",
            detail: "WeChat transaction missing required amount object".to_owned(),
        })?;
    let code = amt
        .currency
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| WechatPayError::InvalidResource {
            field: "amount.currency",
            detail: "WeChat transaction amount missing currency".to_owned(),
        })?;
    let currency = CurrencyCode::parse(code).map_err(|e| WechatPayError::InvalidResource {
        field: "amount.currency",
        detail: e.to_string(),
    })?;
    let amount =
        NonNegativeMinorAmount::new(amt.total).map_err(|e| WechatPayError::InvalidResource {
            field: "amount.total",
            detail: e.to_string(),
        })?;

    ProviderChargePayload::new(
        tx.out_trade_no.clone(),
        tx.transaction_id.clone(),
        currency,
        amount,
        status,
        occurred_at,
    )
    .map_err(|e| WechatPayError::InvalidResource {
        field: "transaction",
        detail: e.to_string(),
    })
}

/// Converts a WeChat Pay v3 refund payload into a channel-neutral [`ProviderRefundPayload`].
pub fn refund_to_payload(
    rf: &WechatRefundResource,
    occurred_at: EpochMs,
) -> Result<ProviderRefundPayload, WechatPayError> {
    if let Some(mchid) = rf.mchid.as_deref()
        && mchid.trim().is_empty()
    {
        return Err(WechatPayError::InvalidResource {
            field: "mchid",
            detail: "WeChat refund contains blank mchid".to_owned(),
        });
    }
    if rf.out_trade_no.trim().is_empty() {
        return Err(WechatPayError::InvalidResource {
            field: "out_trade_no",
            detail: "WeChat refund missing out_trade_no".to_owned(),
        });
    }
    if rf.out_refund_no.trim().is_empty() {
        return Err(WechatPayError::InvalidResource {
            field: "out_refund_no",
            detail: "WeChat refund missing out_refund_no".to_owned(),
        });
    }
    let status = wechat_refund_status_to_status(&rf.refund_status)?;
    let currency =
        CurrencyCode::parse(rf.amount.currency.as_deref().unwrap_or("CNY")).map_err(|e| {
            WechatPayError::InvalidResource {
                field: "amount.currency",
                detail: e.to_string(),
            }
        })?;
    let amount = NonNegativeMinorAmount::new(rf.amount.refund).map_err(|e| {
        WechatPayError::InvalidResource {
            field: "amount.refund",
            detail: e.to_string(),
        }
    })?;

    ProviderRefundPayload::new(
        rf.out_refund_no.clone(),
        rf.out_trade_no.clone(),
        rf.refund_id.clone(),
        currency,
        amount,
        status,
        occurred_at,
    )
    .map_err(|e| WechatPayError::InvalidResource {
        field: "refund",
        detail: e.to_string(),
    })
}

fn parse_and_decrypt_wechat_webhook_inner(
    api_v3_key: &SecretString,
    expected_mch_id: Option<&str>,
    expected_app_id: Option<&str>,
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
            if let Some(mch_id) = expected_mch_id
                && tx.mchid.trim() != mch_id.trim()
            {
                return Err(ApplicationError::forbidden(
                    "WECHAT_WEBHOOK_MERCHANT_MISMATCH",
                    "WeChat webhook merchant identifier mismatch",
                ));
            }
            if let Some(app_id) = expected_app_id
                && tx.appid.as_deref().map(str::trim) != Some(app_id.trim())
            {
                return Err(ApplicationError::forbidden(
                    "WECHAT_WEBHOOK_APPID_MISMATCH",
                    "WeChat webhook application identifier mismatch",
                ));
            }
            let payload = transaction_to_payload(&tx, occurred_at).map_err(|err| {
                ApplicationError::bad_request(
                    "WECHAT_WEBHOOK_INVALID_TRANSACTION",
                    "Invalid WeChat transaction payload",
                )
                .with_detail(err.to_string())
            })?;
            Ok(WechatWebhookEvent::Transaction { event_id, payload })
        }
        "REFUND.SUCCESS" | "REFUND.ABNORMAL" | "REFUND.CLOSED" => {
            let rf: WechatRefundResource = serde_json::from_slice(&plaintext).map_err(|_| {
                ApplicationError::bad_request(
                    "WECHAT_WEBHOOK_INVALID_REFUND",
                    "Invalid decrypted WeChat refund JSON",
                )
            })?;
            if let Some(mch_id) = expected_mch_id
                && rf.mchid.as_deref().map(str::trim) != Some(mch_id.trim())
            {
                return Err(ApplicationError::forbidden(
                    "WECHAT_WEBHOOK_MERCHANT_MISMATCH",
                    "WeChat webhook merchant identifier mismatch",
                ));
            }
            let payload = refund_to_payload(&rf, occurred_at).map_err(|err| {
                ApplicationError::bad_request(
                    "WECHAT_WEBHOOK_INVALID_REFUND",
                    "Invalid WeChat refund payload",
                )
                .with_detail(err.to_string())
            })?;
            Ok(WechatWebhookEvent::Refund { event_id, payload })
        }
        other => Ok(WechatWebhookEvent::Unsupported {
            event_id,
            event_type: other.to_owned(),
        }),
    }
}

/// Parses and AEAD-decrypts an already signature-verified WeChat Pay v3 webhook body.
///
/// Prefer [`parse_and_decrypt_wechat_webhook_for_merchant`] when the expected merchant ID (and
/// optionally app ID) is known so cross-merchant webhook confusion is rejected fail-closed.
pub fn parse_and_decrypt_wechat_webhook(
    api_v3_key: &SecretString,
    raw_body: &[u8],
    occurred_at: EpochMs,
) -> Result<WechatWebhookEvent, ApplicationError> {
    parse_and_decrypt_wechat_webhook_inner(api_v3_key, None, None, raw_body, occurred_at)
}

/// Parses and AEAD-decrypts an already signature-verified WeChat Pay v3 webhook body while
/// enforcing `mchid == expected_mch_id` (and optionally `appid == expected_app_id` on transaction
/// callbacks).
pub fn parse_and_decrypt_wechat_webhook_for_merchant(
    api_v3_key: &SecretString,
    expected_mch_id: &str,
    expected_app_id: Option<&str>,
    raw_body: &[u8],
    occurred_at: EpochMs,
) -> Result<WechatWebhookEvent, ApplicationError> {
    if expected_mch_id.trim().is_empty() {
        return Err(ApplicationError::bad_request(
            "WECHAT_WEBHOOK_INVALID_MERCHANT",
            "Expected WeChat merchant identifier must not be empty",
        ));
    }
    parse_and_decrypt_wechat_webhook_inner(
        api_v3_key,
        Some(expected_mch_id),
        expected_app_id,
        raw_body,
        occurred_at,
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::crypto::encrypt_wechat_v3_resource;
    use super::*;

    #[test]
    fn trade_state_refund_is_not_mapped_to_succeeded() {
        assert_eq!(
            wechat_trade_state_to_status("SUCCESS"),
            Ok(ProviderChargeStatus::Succeeded)
        );
        assert_eq!(
            wechat_trade_state_to_status("NOTPAY"),
            Ok(ProviderChargeStatus::Pending)
        );
        assert_eq!(
            wechat_trade_state_to_status("REFUND"),
            Err(WechatPayError::TradeStateRequiresRefundReconciliation)
        );
    }

    #[test]
    fn transaction_to_payload_rejects_missing_amount_and_blank_mchid() {
        let now = EpochMs::from_millis(1_700_000_000_000);
        let missing_amount = WechatTransactionResource {
            mchid: "1900000109".to_owned(),
            appid: Some("wx-app-1".to_owned()),
            out_trade_no: "ord-1".to_owned(),
            transaction_id: Some("42000001".to_owned()),
            trade_state: "SUCCESS".to_owned(),
            trade_state_desc: None,
            amount: None,
        };
        assert!(transaction_to_payload(&missing_amount, now).is_err());

        let missing_currency = WechatTransactionResource {
            amount: Some(WechatTransactionAmount {
                total: 100,
                payer_total: Some(100),
                currency: None,
            }),
            ..missing_amount.clone()
        };
        assert!(transaction_to_payload(&missing_currency, now).is_err());

        let blank_mchid = WechatTransactionResource {
            mchid: "   ".to_owned(),
            amount: Some(WechatTransactionAmount {
                total: 100,
                payer_total: Some(100),
                currency: Some("CNY".to_owned()),
            }),
            ..missing_amount
        };
        assert!(transaction_to_payload(&blank_mchid, now).is_err());
    }

    #[test]
    fn webhook_for_merchant_enforces_mchid_and_appid() -> Result<(), Box<dyn std::error::Error>> {
        let api_v3_key = SecretString::from_str_value("0123456789abcdef0123456789abcdef");
        let nonce = "nonce1234567";
        let aad = "transaction";
        let tx_json = serde_json::to_vec(&json!({
            "mchid": "1900000109",
            "appid": "wx-app-1",
            "out_trade_no": "ord-100",
            "transaction_id": "tx-100",
            "trade_state": "SUCCESS",
            "amount": {
                "total": 2500,
                "payer_total": 2500,
                "currency": "CNY"
            }
        }))?;
        let ct = encrypt_wechat_v3_resource(&api_v3_key, &tx_json, nonce, aad)?;
        let raw_envelope = serde_json::to_vec(&json!({
            "id": "evt-001",
            "create_time": "2026-01-01T00:00:00+08:00",
            "event_type": "TRANSACTION.SUCCESS",
            "resource_type": "encrypt-resource",
            "resource": {
                "original_type": "transaction",
                "algorithm": "AEAD_AES_256_GCM",
                "ciphertext": ct,
                "associated_data": aad,
                "nonce": nonce
            }
        }))?;
        let now = EpochMs::from_millis(1_700_000_000_000);

        let ok = parse_and_decrypt_wechat_webhook_for_merchant(
            &api_v3_key,
            "1900000109",
            Some("wx-app-1"),
            &raw_envelope,
            now,
        )?;
        assert!(matches!(ok, WechatWebhookEvent::Transaction { .. }));

        let wrong_mch = parse_and_decrypt_wechat_webhook_for_merchant(
            &api_v3_key,
            "1999999999",
            Some("wx-app-1"),
            &raw_envelope,
            now,
        );
        assert_eq!(
            wrong_mch.err().map(|e| e.code().to_owned()),
            Some("WECHAT_WEBHOOK_MERCHANT_MISMATCH".to_owned())
        );

        let wrong_app = parse_and_decrypt_wechat_webhook_for_merchant(
            &api_v3_key,
            "1900000109",
            Some("wx-app-other"),
            &raw_envelope,
            now,
        );
        assert_eq!(
            wrong_app.err().map(|e| e.code().to_owned()),
            Some("WECHAT_WEBHOOK_APPID_MISMATCH".to_owned())
        );
        Ok(())
    }
}
