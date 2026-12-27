//! WeChat Pay v3 JSAPI / MiniProgram [`PaymentGateway`] implementation over `svrkit-http-client`.

use bytes::Bytes;
use serde::Deserialize;
use serde_json::{Value, json};
use svrkit_core::{Clock as _, EpochMs, SecretString};
use svrkit_http::{OutboundUrlError, WebhookHeaders};
use svrkit_http_client::{
    HttpBaseUrl, HttpMethod, JsonTransport, RawHttpResponse, RequestOptions, TransportError,
};
use svrkit_payment::{
    ChargeCreated, CreateChargeRequest, CreateRefundRequest, GatewayError, NextAction,
    PaymentGateway, ProviderChargeSnapshot, ProviderRefundSnapshot, QueryChargeRequest,
    QueryRefundRequest, RefundCreated,
};
use svrkit_runtime::EpochClock;

use super::config::{WECHAT_PAY_PROVIDER, WechatPayConfig};
use super::crypto::{
    WechatMerchantSigner, WechatPlatformKeyRing, WechatSigningRequest, is_valid_auth_header_token,
    random_nonce_hex, verify_wechat_v3_headers,
};
use super::webhook::{
    WechatRefundResource, WechatTransactionResource, WechatWebhookEvent,
    parse_and_decrypt_wechat_webhook_for_merchant, refund_to_snapshot, transaction_to_snapshot,
    wechat_refund_status_to_status,
};
use crate::error::WechatCryptoError;

#[derive(Debug, Deserialize)]
struct JsapiCreateResponse {
    prepay_id: String,
}

#[derive(Debug, Deserialize)]
struct WechatApiErrorBody {
    code: Option<String>,
    message: Option<String>,
}

/// WeChat Pay v3 JSAPI / MiniProgram implementation of [`PaymentGateway`].
///
/// Reuses `svrkit_http::OutboundUrlPolicy`, `HttpBaseUrl::canonical_path_and_query`, and
/// `JsonTransport::send_raw` so request signing and wire dispatch share the exact canonical URL,
/// while timeouts/network drops during mutating calls map strictly to
/// [`GatewayError::UnknownOutcome`].
#[derive(Debug, Clone)]
pub struct WechatPayGateway {
    config: WechatPayConfig,
    base_url: HttpBaseUrl,
    signer: WechatMerchantSigner,
    key_ring: WechatPlatformKeyRing,
    transport: JsonTransport,
    clock: EpochClock,
}

impl WechatPayGateway {
    /// Constructs a validated WeChat Pay v3 gateway adapter backed by `transport` and `clock`.
    pub fn new(
        config: WechatPayConfig,
        transport: JsonTransport,
        clock: EpochClock,
    ) -> Result<Self, String> {
        if config.app_id.trim().is_empty()
            || config.mch_id.trim().is_empty()
            || config.mch_serial_no.trim().is_empty()
        {
            return Err("WeChat Pay app_id, mch_id, and mch_serial_no must not be empty".into());
        }
        if !is_valid_auth_header_token(&config.mch_id)
            || !is_valid_auth_header_token(&config.mch_serial_no)
            || config.app_id.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(
                "WeChat Pay app_id, mch_id, and mch_serial_no contain forbidden characters".into(),
            );
        }
        config
            .outbound_policy
            .check_url(&config.api_base_url)
            .map_err(|e| format!("WeChat Pay api_base_url rejected by outbound policy: {e}"))?;
        let base_url = HttpBaseUrl::parse(&config.api_base_url)
            .map_err(|e| format!("invalid WeChat Pay api_base_url: {e}"))?;
        let signer = WechatMerchantSigner::from_pkcs8_pem(&config.merchant_private_key_pem)
            .map_err(|e| e.to_string())?;
        let key_ring = WechatPlatformKeyRing::from_spki_pems(&config.platform_public_keys)
            .map_err(|e| e.to_string())?;
        Ok(Self {
            config,
            base_url,
            signer,
            key_ring,
            transport,
            clock,
        })
    }

    #[must_use]
    pub const fn config(&self) -> &WechatPayConfig {
        &self.config
    }

    #[must_use]
    pub const fn key_ring(&self) -> &WechatPlatformKeyRing {
        &self.key_ring
    }

    /// Parses and AEAD-decrypts an already signature-verified WeChat Pay v3 webhook body while
    /// enforcing that `mchid` (and `appid` on transaction callbacks) match this gateway's config.
    pub fn parse_and_decrypt_webhook(
        &self,
        raw_body: &[u8],
        occurred_at: EpochMs,
    ) -> Result<WechatWebhookEvent, svrkit_core::ApplicationError> {
        parse_and_decrypt_wechat_webhook_for_merchant(
            &self.config.api_v3_key,
            &self.config.mch_id,
            Some(&self.config.app_id),
            raw_body,
            occurred_at,
        )
    }

    fn validate_outbound_url(&self, raw: &str) -> Result<(), GatewayError> {
        self.config
            .outbound_policy
            .check_url(raw)
            .map(|_| ())
            .map_err(|err: OutboundUrlError| GatewayError::Permanent {
                code: "OUTBOUND_URL_REJECTED".to_owned(),
                detail: err.to_string(),
            })
    }

    async fn send_signed(
        &self,
        method: HttpMethod,
        path: &str,
        query: &[(String, String)],
        body_json: Option<&Value>,
        is_mutating: bool,
    ) -> Result<RawHttpResponse, GatewayError> {
        let url = self
            .base_url
            .join_path(path)
            .map_err(|e| GatewayError::Permanent {
                code: "INVALID_GATEWAY_PATH".to_owned(),
                detail: e.to_string(),
            })?;
        self.validate_outbound_url(url.as_str())?;

        let canonical_path_and_query = url.canonical_path_and_query(query);
        let body_bytes = match body_json {
            Some(val) => serde_json::to_vec(val).map_err(|_| GatewayError::Permanent {
                code: "REQUEST_SERIALIZATION_FAILED".to_owned(),
                detail: "failed to serialize WeChat Pay request payload".to_owned(),
            })?,
            None => Vec::new(),
        };

        let now_ms = self.clock.now_ms();
        let ts_secs = now_ms.as_millis() / 1_000;
        let nonce = random_nonce_hex(16).map_err(crypto_to_gateway_error)?;
        let method_str = http_method_str(method);
        let auth_header = self
            .signer
            .try_build_authorization_header(&WechatSigningRequest {
                mch_id: &self.config.mch_id,
                mch_serial_no: &self.config.mch_serial_no,
                method: method_str,
                canonical_path_and_query: &canonical_path_and_query,
                timestamp_secs: ts_secs,
                nonce: &nonce,
                body: &body_bytes,
            })
            .map_err(crypto_to_gateway_error)?;

        let mut opts = RequestOptions::new()
            .with_header("accept", "application/json")
            .with_header("user-agent", "svrkit-wechat/pay-v3")
            .with_secret_header("authorization", SecretString::from_str_value(auth_header));
        if body_json.is_some() {
            opts = opts.with_header("content-type", "application/json");
        }
        for (k, v) in query {
            opts = opts.with_query_param(k.clone(), v.clone());
        }

        let wire_body = (!body_bytes.is_empty()).then(|| Bytes::from(body_bytes));
        let response = self
            .transport
            .send_raw(method, &url, wire_body, &opts)
            .await
            .map_err(|err| classify_transport_error(err, is_mutating))?;

        if response.is_success() {
            if self.config.verify_response_signatures {
                self.verify_response_signature(&response, self.clock.now_ms(), is_mutating)?;
            }
            return Ok(response);
        }

        Err(classify_http_error(&response, is_mutating))
    }

    fn verify_response_signature(
        &self,
        response: &RawHttpResponse,
        now: EpochMs,
        is_mutating: bool,
    ) -> Result<(), GatewayError> {
        let headers = WebhookHeaders::from_pairs(response.headers());
        verify_wechat_v3_headers(
            &self.key_ring,
            &headers,
            response.body(),
            now,
            self.config.replay_window,
        )
        .map(|_| ())
        .map_err(|_| {
            if is_mutating {
                GatewayError::UnknownOutcome {
                    detail: "WeChat Pay response signature verification failed after mutating call"
                        .to_owned(),
                }
            } else {
                GatewayError::Transient {
                    code: "WECHAT_RESPONSE_SIGNATURE_INVALID",
                    detail: "WeChat Pay response signature verification failed".to_owned(),
                }
            }
        })
    }
}

impl PaymentGateway for WechatPayGateway {
    fn provider_name(&self) -> &str {
        WECHAT_PAY_PROVIDER
    }

    async fn create_charge(
        &self,
        request: &CreateChargeRequest,
    ) -> Result<ChargeCreated, GatewayError> {
        let openid = request
            .channel_params
            .get("openid")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| GatewayError::Permanent {
                code: "MISSING_OPENID".to_owned(),
                detail: "WeChat JSAPI create_charge requires channel_params.openid".to_owned(),
            })?;

        let notify_url = request
            .notify_url
            .as_deref()
            .or(self.config.notify_url.as_deref())
            .ok_or_else(|| GatewayError::Permanent {
                code: "MISSING_NOTIFY_URL".to_owned(),
                detail: "WeChat JSAPI create_charge requires notify_url".to_owned(),
            })?;

        let payload = json!({
            "appid": self.config.app_id,
            "mchid": self.config.mch_id,
            "description": request.description,
            "out_trade_no": request.merchant_trade_no,
            "notify_url": notify_url,
            "amount": {
                "total": request.amount.as_i64(),
                "currency": request.currency.as_str(),
            },
            "payer": {
                "openid": openid,
            },
        });

        let response = self
            .send_signed(
                HttpMethod::Post,
                "/v3/pay/transactions/jsapi",
                &[],
                Some(&payload),
                true,
            )
            .await?;

        let created: JsapiCreateResponse =
            response.json().map_err(|_| GatewayError::UnknownOutcome {
                detail: "WeChat JSAPI create_charge returned unparseable JSON".to_owned(),
            })?;

        let ts_secs = self.clock.now_secs().as_secs();
        let nonce = random_nonce_hex(16).map_err(crypto_to_gateway_error)?;
        let sdk_payload = self.signer.build_miniprogram_pay_payload(
            &self.config.app_id,
            &created.prepay_id,
            ts_secs,
            &nonce,
        );

        Ok(ChargeCreated {
            provider_trade_no: None,
            next_action: NextAction::ClientSdkPayload(sdk_payload),
            expires_at: request.expires_at,
        })
    }

    async fn query_charge(
        &self,
        request: &QueryChargeRequest,
    ) -> Result<ProviderChargeSnapshot, GatewayError> {
        let trade_no = request.merchant_trade_no.trim();
        if trade_no.is_empty() {
            return Err(GatewayError::Permanent {
                code: "EMPTY_MERCHANT_TRADE_NO".to_owned(),
                detail: "merchant_trade_no must not be empty".to_owned(),
            });
        }
        let path = format!("/v3/pay/transactions/out-trade-no/{trade_no}");
        let query = vec![("mchid".to_owned(), self.config.mch_id.clone())];

        let response = self
            .send_signed(HttpMethod::Get, &path, &query, None, false)
            .await?;

        let tx: WechatTransactionResource =
            response.json().map_err(|_| GatewayError::Transient {
                code: "WECHAT_INVALID_JSON",
                detail: "WeChat query_charge returned unparseable JSON".to_owned(),
            })?;
        if tx.mchid.trim() != self.config.mch_id.trim() {
            return Err(GatewayError::Transient {
                code: "WECHAT_MERCHANT_MISMATCH",
                detail: "WeChat query_charge response mchid does not match configured mch_id"
                    .to_owned(),
            });
        }
        if let Some(ref app_id) = tx.appid
            && app_id.trim() != self.config.app_id.trim()
        {
            return Err(GatewayError::Transient {
                code: "WECHAT_APPID_MISMATCH",
                detail: "WeChat query_charge response appid does not match configured app_id"
                    .to_owned(),
            });
        }
        transaction_to_snapshot(&tx, self.clock.now_ms()).map_err(|detail| {
            GatewayError::Transient {
                code: "WECHAT_INVALID_TRADE_STATE",
                detail,
            }
        })
    }

    async fn create_refund(
        &self,
        request: &CreateRefundRequest,
    ) -> Result<RefundCreated, GatewayError> {
        let mut payload = json!({
            "out_trade_no": request.merchant_trade_no,
            "out_refund_no": request.merchant_refund_no,
            "amount": {
                "refund": request.refund_amount.as_i64(),
                "total": request.total_amount.as_i64(),
                "currency": request.currency.as_str(),
            },
        });
        if let Some(obj) = payload.as_object_mut() {
            if let Some(ref tx_id) = request.provider_trade_no {
                obj.insert("transaction_id".to_owned(), json!(tx_id));
            }
            if let Some(ref reason) = request.reason {
                obj.insert("reason".to_owned(), json!(reason));
            }
            if let Some(notify) = request
                .notify_url
                .as_deref()
                .or(self.config.notify_url.as_deref())
            {
                obj.insert("notify_url".to_owned(), json!(notify));
            }
        }

        let response = self
            .send_signed(
                HttpMethod::Post,
                "/v3/refund/domestic/refunds",
                &[],
                Some(&payload),
                true,
            )
            .await?;

        let rf: WechatRefundResource =
            response.json().map_err(|_| GatewayError::UnknownOutcome {
                detail: "WeChat create_refund returned unparseable JSON".to_owned(),
            })?;
        let status = wechat_refund_status_to_status(&rf.refund_status)
            .map_err(|detail| GatewayError::UnknownOutcome { detail })?;

        Ok(RefundCreated {
            provider_refund_no: rf.refund_id,
            status,
        })
    }

    async fn query_refund(
        &self,
        request: &QueryRefundRequest,
    ) -> Result<ProviderRefundSnapshot, GatewayError> {
        let refund_no = request.merchant_refund_no.trim();
        if refund_no.is_empty() {
            return Err(GatewayError::Permanent {
                code: "EMPTY_MERCHANT_REFUND_NO".to_owned(),
                detail: "merchant_refund_no must not be empty".to_owned(),
            });
        }
        let path = format!("/v3/refund/domestic/refunds/{refund_no}");

        let response = self
            .send_signed(HttpMethod::Get, &path, &[], None, false)
            .await?;

        let rf: WechatRefundResource = response.json().map_err(|_| GatewayError::Transient {
            code: "WECHAT_INVALID_JSON",
            detail: "WeChat query_refund returned unparseable JSON".to_owned(),
        })?;
        if let Some(ref mchid) = rf.mchid
            && mchid.trim() != self.config.mch_id.trim()
        {
            return Err(GatewayError::Transient {
                code: "WECHAT_MERCHANT_MISMATCH",
                detail: "WeChat query_refund response mchid does not match configured mch_id"
                    .to_owned(),
            });
        }
        refund_to_snapshot(&rf, self.clock.now_ms()).map_err(|detail| GatewayError::Transient {
            code: "WECHAT_INVALID_REFUND_STATE",
            detail,
        })
    }
}

const fn http_method_str(method: HttpMethod) -> &'static str {
    match method {
        HttpMethod::Get => "GET",
        HttpMethod::Post => "POST",
        HttpMethod::Put => "PUT",
        HttpMethod::Patch => "PATCH",
        HttpMethod::Delete => "DELETE",
    }
}

fn crypto_to_gateway_error(err: WechatCryptoError) -> GatewayError {
    GatewayError::Transient {
        code: "WECHAT_CRYPTO_ERROR",
        detail: err.to_string(),
    }
}

fn classify_transport_error(err: TransportError, is_mutating: bool) -> GatewayError {
    match err {
        TransportError::FirstByteTimeout { .. }
        | TransportError::ChunkIdleTimeout { .. }
        | TransportError::TotalWallTimeout { .. }
        | TransportError::Cancelled
        | TransportError::Transport { .. } => {
            if is_mutating {
                GatewayError::UnknownOutcome {
                    detail: format!("WeChat Pay mutating RPC outcome unknown: {err}"),
                }
            } else {
                GatewayError::Transient {
                    code: "WECHAT_TRANSPORT_ERROR",
                    detail: err.to_string(),
                }
            }
        }
        TransportError::ResponseTooLarge { .. }
        | TransportError::InvalidUtf8
        | TransportError::ResponseDeserialization => {
            if is_mutating {
                GatewayError::UnknownOutcome {
                    detail: format!("WeChat Pay mutating response unreadable: {err}"),
                }
            } else {
                GatewayError::Transient {
                    code: "WECHAT_RESPONSE_ERROR",
                    detail: err.to_string(),
                }
            }
        }
        TransportError::InvalidUrl(_)
        | TransportError::TlsConfig
        | TransportError::InvalidRequest { .. }
        | TransportError::RequestSerialization
        | TransportError::OutboundPolicyDenied { .. } => GatewayError::Permanent {
            code: "WECHAT_INVALID_REQUEST".to_owned(),
            detail: err.to_string(),
        },
        TransportError::HttpStatus { status } => {
            if is_mutating && status >= 500 {
                GatewayError::UnknownOutcome {
                    detail: format!("WeChat Pay mutating call returned HTTP {status}"),
                }
            } else {
                GatewayError::Transient {
                    code: "WECHAT_HTTP_STATUS",
                    detail: format!("WeChat Pay returned HTTP {status}"),
                }
            }
        }
    }
}

fn classify_http_error(response: &RawHttpResponse, is_mutating: bool) -> GatewayError {
    let status = response.status();
    if status == 429 {
        return GatewayError::RateLimited;
    }

    let parsed = response.json::<WechatApiErrorBody>().ok();
    let code = parsed
        .as_ref()
        .and_then(|b| b.code.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("WECHAT_API_ERROR")
        .to_owned();
    let detail = parsed
        .as_ref()
        .and_then(|b| b.message.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("WeChat Pay returned HTTP {status}"));

    if status >= 500 || code == "SYSTEM_ERROR" || code == "SYSTEMERROR" {
        if is_mutating {
            return GatewayError::UnknownOutcome {
                detail: format!("WeChat Pay HTTP {status} ({code}) during mutating call"),
            };
        }
        return GatewayError::Transient {
            code: "WECHAT_SYSTEM_ERROR",
            detail,
        };
    }

    if code == "FREQUENCY_LIMITED" || code == "RATELIMIT_EXCEEDED" {
        return GatewayError::RateLimited;
    }

    GatewayError::Permanent { code, detail }
}
