//! WeChat Pay v3 RSA-2048 SHA-256 request signing, multi-key platform signature verification,
//! and `AEAD_AES_256_GCM` callback resource encryption/decryption.

use std::collections::BTreeMap;
use std::fmt;

use pkcs8::DecodePrivateKey as _;
use ring::rand::{SecureRandom as _, SystemRandom};
use rsa::pkcs1v15::{Signature as RsaSignature, SigningKey, VerifyingKey};
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde_json::{Value, json};
use sha2::Sha256;
use signature::{SignatureEncoding as _, Signer as _, Verifier as _};
use spki::DecodePublicKey as _;
use svrkit_core::aead::{AEAD_KEY_LEN, AEAD_NONCE_LEN, AeadKey, open_aes256_gcm, seal_aes256_gcm};
use svrkit_core::crypto::{base64_std_decode, base64_std_encode, hex_lower};
use svrkit_core::{EpochMs, EpochSecs, SecretString};
use svrkit_http::{
    ReplayWindow, VerifiedWebhookMeta, WebhookHeaders, WebhookVerificationError, WebhookVerifier,
};

use super::config::WECHAT_PAY_PROVIDER;
use crate::error::WechatCryptoError;

/// Canonical WeChat Pay v3 header carrying the Unix timestamp (seconds).
pub const HEADER_WECHATPAY_TIMESTAMP: &str = "wechatpay-timestamp";
/// Canonical WeChat Pay v3 header carrying the per-message nonce.
pub const HEADER_WECHATPAY_NONCE: &str = "wechatpay-nonce";
/// Canonical WeChat Pay v3 header carrying the Base64 RSASSA-PKCS1-v1_5 SHA-256 signature.
pub const HEADER_WECHATPAY_SIGNATURE: &str = "wechatpay-signature";
/// Canonical WeChat Pay v3 header carrying the public key / platform certificate serial ID.
pub const HEADER_WECHATPAY_SERIAL: &str = "wechatpay-serial";

/// Stateless WeChat Pay v3 merchant RSA-2048 SHA-256 signer (`RSASSA-PKCS1-v1_5`).
#[derive(Clone)]
pub struct WechatMerchantSigner {
    signing_key: SigningKey<Sha256>,
}

impl fmt::Debug for WechatMerchantSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WechatMerchantSigner([REDACTED])")
    }
}

/// Canonical WeChat Pay v3 request signing fields (`METHOD\nPATH_QUERY\nTS\nNONCE\nBODY\n`).
#[derive(Debug, Clone, Copy)]
pub struct WechatSigningRequest<'a> {
    pub mch_id: &'a str,
    pub mch_serial_no: &'a str,
    pub method: &'a str,
    pub canonical_path_and_query: &'a str,
    pub timestamp_secs: i64,
    pub nonce: &'a str,
    pub body: &'a [u8],
}

impl WechatMerchantSigner {
    /// Parses a merchant RSA private key from PKCS#8 PEM wrapped in [`SecretString`].
    pub fn from_pkcs8_pem(pem: &SecretString) -> Result<Self, WechatCryptoError> {
        let key = RsaPrivateKey::from_pkcs8_pem(pem.expose_secret())
            .map_err(|_| WechatCryptoError::InvalidMerchantPrivateKey)?;
        Ok(Self {
            signing_key: SigningKey::<Sha256>::new(key),
        })
    }

    /// Signs raw message bytes with RSASSA-PKCS1-v1_5 SHA-256 and returns standard Base64.
    #[must_use]
    pub fn sign_base64(&self, message: &[u8]) -> String {
        let sig: RsaSignature = self.signing_key.sign(message);
        base64_std_encode(&sig.to_bytes())
    }

    /// Computes the `Authorization: WECHATPAY2-SHA256-RSA2048 ...` header value for a WeChat Pay v3
    /// API request over exact `METHOD\nCANONICAL_PATH_AND_QUERY\nTIMESTAMP\nNONCE\nBODY\n`.
    #[must_use]
    pub fn build_authorization_header(&self, req: &WechatSigningRequest<'_>) -> String {
        let mut message = Vec::with_capacity(
            req.method.len()
                + req.canonical_path_and_query.len()
                + req.nonce.len()
                + req.body.len()
                + 32,
        );
        message.extend_from_slice(req.method.as_bytes());
        message.push(b'\n');
        message.extend_from_slice(req.canonical_path_and_query.as_bytes());
        message.push(b'\n');
        message.extend_from_slice(req.timestamp_secs.to_string().as_bytes());
        message.push(b'\n');
        message.extend_from_slice(req.nonce.as_bytes());
        message.push(b'\n');
        message.extend_from_slice(req.body);
        message.push(b'\n');

        let sig_b64 = self.sign_base64(&message);
        format!(
            "WECHATPAY2-SHA256-RSA2048 mchid=\"{}\",nonce_str=\"{}\",signature=\"{sig_b64}\",timestamp=\"{}\",serial_no=\"{}\"",
            req.mch_id, req.nonce, req.timestamp_secs, req.mch_serial_no
        )
    }

    /// Signs MiniProgram `wx.requestPayment` parameters (`appId\ntimeStamp\nnonceStr\npackage\n`)
    /// into a protocol-neutral JSON object for `NextAction::ClientSdkPayload`.
    #[must_use]
    pub fn build_miniprogram_pay_payload(
        &self,
        app_id: &str,
        prepay_id: &str,
        timestamp_secs: i64,
        nonce: &str,
    ) -> Value {
        let ts = timestamp_secs.to_string();
        let package = format!("prepay_id={prepay_id}");
        let message = format!("{app_id}\n{ts}\n{nonce}\n{package}\n");
        let pay_sign = self.sign_base64(message.as_bytes());
        json!({
            "appId": app_id,
            "timeStamp": ts,
            "nonceStr": nonce,
            "package": package,
            "signType": "RSA",
            "paySign": pay_sign,
        })
    }
}

/// Multi-key verifying ring indexed by `Wechatpay-Serial` (`PUB_KEY_ID_*`) for zero-downtime
/// WeChat Pay public-key rotation.
#[derive(Clone)]
pub struct WechatPlatformKeyRing {
    keys: BTreeMap<String, VerifyingKey<Sha256>>,
}

impl fmt::Debug for WechatPlatformKeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WechatPlatformKeyRing")
            .field("serials", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl WechatPlatformKeyRing {
    /// Loads one or more SPKI PEM public keys indexed by `Wechatpay-Serial`.
    pub fn from_spki_pems(pems: &BTreeMap<String, String>) -> Result<Self, WechatCryptoError> {
        if pems.is_empty() {
            return Err(WechatCryptoError::EmptyPlatformKeyRing);
        }
        let mut keys = BTreeMap::new();
        for (serial, pem) in pems {
            let trimmed_serial = serial.trim();
            if trimmed_serial.is_empty() {
                return Err(WechatCryptoError::InvalidPlatformPublicKey {
                    serial: serial.clone(),
                });
            }
            let pub_key = RsaPublicKey::from_public_key_pem(pem).map_err(|_| {
                WechatCryptoError::InvalidPlatformPublicKey {
                    serial: trimmed_serial.to_owned(),
                }
            })?;
            keys.insert(
                trimmed_serial.to_owned(),
                VerifyingKey::<Sha256>::new(pub_key),
            );
        }
        Ok(Self { keys })
    }

    /// Verifies a Base64 RSASSA-PKCS1-v1_5 SHA-256 signature using the key identified by `serial`.
    pub fn verify_signature(
        &self,
        serial: &str,
        message: &[u8],
        signature_b64: &str,
    ) -> Result<(), WebhookVerificationError> {
        let Some(verifying_key) = self.keys.get(serial) else {
            return Err(WebhookVerificationError::UnknownKeyId);
        };
        let sig_bytes = base64_std_decode(signature_b64.trim()).ok_or(
            WebhookVerificationError::MalformedHeader {
                header: HEADER_WECHATPAY_SIGNATURE,
            },
        )?;
        let signature = RsaSignature::try_from(sig_bytes.as_slice())
            .map_err(|_| WebhookVerificationError::InvalidSignature)?;
        verifying_key
            .verify(message, &signature)
            .map_err(|_| WebhookVerificationError::InvalidSignature)
    }
}

/// Verifies WeChat Pay v3 response or webhook headers (`Wechatpay-Timestamp`, `Wechatpay-Nonce`,
/// `Wechatpay-Signature`, `Wechatpay-Serial`) over `"{timestamp}\n{nonce}\n{raw_body}\n"`.
pub fn verify_wechat_v3_headers(
    key_ring: &WechatPlatformKeyRing,
    headers: &WebhookHeaders<'_>,
    raw_body: &[u8],
    now: EpochMs,
    replay_window: ReplayWindow,
) -> Result<VerifiedWebhookMeta, WebhookVerificationError> {
    let ts_raw = headers.require_single(HEADER_WECHATPAY_TIMESTAMP)?.trim();
    let nonce = headers.require_single(HEADER_WECHATPAY_NONCE)?;
    let signature = headers.require_single(HEADER_WECHATPAY_SIGNATURE)?;
    let serial = headers.require_single(HEADER_WECHATPAY_SERIAL)?.trim();

    let ts_secs = ts_raw
        .parse::<i64>()
        .map_err(|_| WebhookVerificationError::MalformedHeader {
            header: HEADER_WECHATPAY_TIMESTAMP,
        })?;
    replay_window.check_epoch_secs(EpochSecs::from_secs(ts_secs), now)?;

    let mut message = Vec::with_capacity(ts_raw.len() + nonce.len() + raw_body.len() + 3);
    message.extend_from_slice(ts_raw.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(nonce.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(raw_body);
    message.push(b'\n');

    key_ring.verify_signature(serial, &message, signature)?;

    Ok(VerifiedWebhookMeta::new(WECHAT_PAY_PROVIDER)
        .with_timestamp(EpochSecs::from_secs(ts_secs).to_ms())
        .with_key_id(serial))
}

/// Synchronous WeChat Pay v3 [`WebhookVerifier`] plugged directly into
/// `svrkit::axum::webhook::WebhookVerifyLayer`.
#[derive(Debug, Clone)]
pub struct WechatWebhookVerifier {
    key_ring: WechatPlatformKeyRing,
    replay_window: ReplayWindow,
}

impl WechatWebhookVerifier {
    #[must_use]
    pub const fn new(key_ring: WechatPlatformKeyRing, replay_window: ReplayWindow) -> Self {
        Self {
            key_ring,
            replay_window,
        }
    }

    pub fn from_spki_pems(
        pems: &BTreeMap<String, String>,
        replay_window: ReplayWindow,
    ) -> Result<Self, WechatCryptoError> {
        Ok(Self::new(
            WechatPlatformKeyRing::from_spki_pems(pems)?,
            replay_window,
        ))
    }
}

impl WebhookVerifier for WechatWebhookVerifier {
    fn provider_name(&self) -> &str {
        WECHAT_PAY_PROVIDER
    }

    fn verify(
        &self,
        headers: &WebhookHeaders<'_>,
        raw_body: &[u8],
        now: EpochMs,
    ) -> Result<VerifiedWebhookMeta, WebhookVerificationError> {
        verify_wechat_v3_headers(&self.key_ring, headers, raw_body, now, self.replay_window)
    }
}

/// Decrypts a WeChat Pay v3 `AEAD_AES_256_GCM` callback resource using the 32-byte APIv3 key.
pub fn decrypt_wechat_v3_resource(
    api_v3_key: &SecretString,
    ciphertext_b64: &str,
    nonce_str: &str,
    associated_data: &str,
) -> Result<Vec<u8>, WechatCryptoError> {
    let key_bytes: [u8; AEAD_KEY_LEN] = api_v3_key
        .expose_secret()
        .as_bytes()
        .try_into()
        .map_err(|_| WechatCryptoError::InvalidApiV3KeyLength)?;
    let nonce_bytes: [u8; AEAD_NONCE_LEN] = nonce_str
        .as_bytes()
        .try_into()
        .map_err(|_| WechatCryptoError::InvalidNonceLength)?;
    let ciphertext = base64_std_decode(ciphertext_b64.trim())
        .ok_or(WechatCryptoError::InvalidCiphertextBase64)?;
    let key = AeadKey::from_bytes(key_bytes);
    open_aes256_gcm(&key, nonce_bytes, associated_data.as_bytes(), &ciphertext)
        .map_err(|_| WechatCryptoError::AeadDecryptionFailed)
}

/// Encrypts plaintext into WeChat Pay v3 `AEAD_AES_256_GCM` Base64 format (used by local tests
/// and in-memory contract gateways).
pub fn encrypt_wechat_v3_resource(
    api_v3_key: &SecretString,
    plaintext: &[u8],
    nonce_str: &str,
    associated_data: &str,
) -> Result<String, WechatCryptoError> {
    let key_bytes: [u8; AEAD_KEY_LEN] = api_v3_key
        .expose_secret()
        .as_bytes()
        .try_into()
        .map_err(|_| WechatCryptoError::InvalidApiV3KeyLength)?;
    let nonce_bytes: [u8; AEAD_NONCE_LEN] = nonce_str
        .as_bytes()
        .try_into()
        .map_err(|_| WechatCryptoError::InvalidNonceLength)?;
    let key = AeadKey::from_bytes(key_bytes);
    let sealed = seal_aes256_gcm(&key, nonce_bytes, associated_data.as_bytes(), plaintext)
        .map_err(|_| WechatCryptoError::AeadEncryptionFailed)?;
    Ok(base64_std_encode(&sealed))
}

/// Generates a lowercase hex cryptographic nonce of `num_bytes * 2` characters.
pub fn random_nonce_hex(num_bytes: usize) -> Result<String, WechatCryptoError> {
    let rng = SystemRandom::new();
    if num_bytes <= 32 {
        let mut stack_buf = [0_u8; 32];
        let slice = stack_buf
            .get_mut(..num_bytes)
            .ok_or(WechatCryptoError::RngFailed)?;
        rng.fill(slice).map_err(|_| WechatCryptoError::RngFailed)?;
        return Ok(hex_lower(slice));
    }
    let mut buf = vec![0_u8; num_bytes];
    rng.fill(&mut buf)
        .map_err(|_| WechatCryptoError::RngFailed)?;
    Ok(hex_lower(&buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wechat_v3_resource_aead_roundtrip_and_aad_rejection() {
        let key = SecretString::from_str_value("0123456789abcdef0123456789abcdef");
        let ct = encrypt_wechat_v3_resource(
            &key,
            br#"{"out_trade_no":"ord-1"}"#,
            "nonce1234567",
            "transaction",
        );
        assert!(ct.is_ok());
        if let Ok(ct) = ct {
            let pt = decrypt_wechat_v3_resource(&key, &ct, "nonce1234567", "transaction");
            assert_eq!(pt.as_deref(), Ok(&br#"{"out_trade_no":"ord-1"}"#[..]));
            assert_eq!(
                decrypt_wechat_v3_resource(&key, &ct, "nonce1234567", "wrong-aad"),
                Err(WechatCryptoError::AeadDecryptionFailed)
            );
        }
    }
}
