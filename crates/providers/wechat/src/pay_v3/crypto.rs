//! WeChat Pay v3 RSA-2048 SHA-256 request signing, multi-key platform signature verification,
//! and `AEAD_AES_256_GCM` callback resource encryption/decryption backed by `ring`.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use pkcs8::SecretDocument;
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256, RsaKeyPair, UnparsedPublicKey,
};
use serde_json::{Value, json};
use spki::der::Reader as _;
use spki::der::asn1::UintRef;
use spki::{Document, ObjectIdentifier, SubjectPublicKeyInfoRef};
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

/// `rsaEncryption` OID (`1.2.840.113549.1.1.1`) for SPKI RSA public keys.
const RSA_ENCRYPTION_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

/// Minimum RSA modulus byte length accepted by `RSA_PKCS1_2048_8192_SHA256` (2048 bits).
const MIN_RSA_MODULUS_BYTES: usize = 256;

/// Stateless WeChat Pay v3 merchant RSA-2048 SHA-256 signer (`RSASSA-PKCS1-v1_5`).
#[derive(Clone)]
pub struct WechatMerchantSigner {
    key_pair: Arc<RsaKeyPair>,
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

pub(crate) fn is_valid_auth_header_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b > 0x20 && b < 0x7f && b != b'"' && b != b'\\' && b != b',')
}

fn is_valid_signing_line(value: &str) -> bool {
    !value.is_empty() && !value.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn sanitize_auth_header_token(value: &str) -> String {
    value
        .chars()
        .filter(|&c| {
            c.is_ascii()
                && !c.is_ascii_control()
                && !c.is_ascii_whitespace()
                && c != '"'
                && c != '\\'
                && c != ','
        })
        .collect()
}

fn build_signing_message(req: &WechatSigningRequest<'_>, nonce: &str) -> Vec<u8> {
    let mut message = Vec::with_capacity(
        req.method.len() + req.canonical_path_and_query.len() + nonce.len() + req.body.len() + 32,
    );
    message.extend_from_slice(req.method.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(req.canonical_path_and_query.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(req.timestamp_secs.to_string().as_bytes());
    message.push(b'\n');
    message.extend_from_slice(nonce.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(req.body);
    message.push(b'\n');
    message
}

impl WechatMerchantSigner {
    /// Parses a merchant RSA private key from PKCS#8 PEM wrapped in [`SecretString`].
    pub fn from_pkcs8_pem(pem: &SecretString) -> Result<Self, WechatCryptoError> {
        let (label, doc) = SecretDocument::from_pem(pem.expose_secret())
            .map_err(|_| WechatCryptoError::InvalidMerchantPrivateKey)?;
        if label != "PRIVATE KEY" {
            return Err(WechatCryptoError::InvalidMerchantPrivateKey);
        }
        let key_pair = RsaKeyPair::from_pkcs8(doc.as_bytes())
            .map_err(|_| WechatCryptoError::InvalidMerchantPrivateKey)?;
        Ok(Self {
            key_pair: Arc::new(key_pair),
        })
    }

    /// Signs raw message bytes with RSASSA-PKCS1-v1_5 SHA-256 and returns standard Base64.
    pub fn try_sign_base64(&self, message: &[u8]) -> Result<String, WechatCryptoError> {
        let rng = SystemRandom::new();
        let mut sig = vec![0_u8; self.key_pair.public().modulus_len()];
        self.key_pair
            .sign(&RSA_PKCS1_SHA256, &rng, message, &mut sig)
            .map_err(|_| WechatCryptoError::SigningFailed)?;
        Ok(base64_std_encode(&sig))
    }

    /// Signs raw message bytes with RSASSA-PKCS1-v1_5 SHA-256 and returns standard Base64.
    #[must_use]
    pub fn sign_base64(&self, message: &[u8]) -> String {
        self.try_sign_base64(message).unwrap_or_default()
    }

    /// Validates signing parameters against quote/CRLF/control-character header injection and
    /// computes the `Authorization: WECHATPAY2-SHA256-RSA2048 ...` header value.
    pub fn try_build_authorization_header(
        &self,
        req: &WechatSigningRequest<'_>,
    ) -> Result<String, WechatCryptoError> {
        if !is_valid_auth_header_token(req.mch_id)
            || !is_valid_auth_header_token(req.mch_serial_no)
            || !is_valid_auth_header_token(req.nonce)
            || !is_valid_signing_line(req.method)
            || !is_valid_signing_line(req.canonical_path_and_query)
        {
            return Err(WechatCryptoError::InvalidHeaderParameter);
        }
        let message = build_signing_message(req, req.nonce);
        let sig_b64 = self.try_sign_base64(&message)?;
        Ok(format!(
            "WECHATPAY2-SHA256-RSA2048 mchid=\"{}\",nonce_str=\"{}\",signature=\"{sig_b64}\",timestamp=\"{}\",serial_no=\"{}\"",
            req.mch_id, req.nonce, req.timestamp_secs, req.mch_serial_no
        ))
    }

    /// Computes the `Authorization: WECHATPAY2-SHA256-RSA2048 ...` header value for a WeChat Pay v3
    /// API request over exact `METHOD\nCANONICAL_PATH_AND_QUERY\nTIMESTAMP\nNONCE\nBODY\n`.
    ///
    /// Prefer [`Self::try_build_authorization_header`] to explicitly reject malformed header
    /// parameters; this legacy infallible method strips quotes, backslashes, commas, whitespace,
    /// and ASCII control characters from header tokens so header injection cannot occur.
    #[must_use]
    pub fn build_authorization_header(&self, req: &WechatSigningRequest<'_>) -> String {
        if let Ok(header) = self.try_build_authorization_header(req) {
            return header;
        }
        let mch_id = sanitize_auth_header_token(req.mch_id);
        let nonce = sanitize_auth_header_token(req.nonce);
        let serial_no = sanitize_auth_header_token(req.mch_serial_no);
        let message = build_signing_message(req, &nonce);
        let sig_b64 = self.sign_base64(&message);
        format!(
            "WECHATPAY2-SHA256-RSA2048 mchid=\"{mch_id}\",nonce_str=\"{nonce}\",signature=\"{sig_b64}\",timestamp=\"{}\",serial_no=\"{serial_no}\"",
            req.timestamp_secs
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

fn validate_pkcs1_rsa_public_key_der(pkcs1_der: &[u8]) -> bool {
    let Ok(mut reader) = spki::der::SliceReader::new(pkcs1_der) else {
        return false;
    };
    let parsed = reader.sequence(|seq| {
        let modulus: UintRef<'_> = seq.decode()?;
        let exponent: UintRef<'_> = seq.decode()?;
        Ok((modulus, exponent))
    });
    let Ok((modulus, exponent)) = parsed else {
        return false;
    };
    if !reader.is_finished() {
        return false;
    }
    let mod_bytes = modulus.as_bytes();
    let exp_bytes = exponent.as_bytes();
    mod_bytes.len() >= MIN_RSA_MODULUS_BYTES
        && !exp_bytes.is_empty()
        && exp_bytes.last().is_some_and(|&b| (b & 1) == 1)
}

/// Multi-key verifying ring indexed by `Wechatpay-Serial` (`PUB_KEY_ID_*`) for zero-downtime
/// WeChat Pay public-key rotation.
#[derive(Clone)]
pub struct WechatPlatformKeyRing {
    keys: BTreeMap<String, Vec<u8>>,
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
            let invalid = || WechatCryptoError::InvalidPlatformPublicKey {
                serial: trimmed_serial.to_owned(),
            };
            let (label, doc) = Document::from_pem(pem).map_err(|_| invalid())?;
            if label != "PUBLIC KEY" {
                return Err(invalid());
            }
            let spki = SubjectPublicKeyInfoRef::try_from(doc.as_bytes()).map_err(|_| invalid())?;
            if spki.algorithm.oid != RSA_ENCRYPTION_OID
                || spki.subject_public_key.unused_bits() != 0
            {
                return Err(invalid());
            }
            let pkcs1_bytes = spki.subject_public_key.raw_bytes();
            if !validate_pkcs1_rsa_public_key_der(pkcs1_bytes) {
                return Err(invalid());
            }
            keys.insert(trimmed_serial.to_owned(), pkcs1_bytes.to_vec());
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
        let Some(pkcs1_der) = self.keys.get(serial) else {
            return Err(WebhookVerificationError::UnknownKeyId);
        };
        let sig_bytes = base64_std_decode(signature_b64.trim()).ok_or(
            WebhookVerificationError::MalformedHeader {
                header: HEADER_WECHATPAY_SIGNATURE,
            },
        )?;
        let public_key = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, pkcs1_der.as_slice());
        public_key
            .verify(message, &sig_bytes)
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

    const TEST_RSA2048_PKCS8_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCjJdxOeiX2e7YV
qdgqqAwMJv6n63wqOxlT1XYT+0qxKqWYh1TfXf4lKsiJKrNrzCwGwOkowNgbitgG
hT218duvWESzEGxYzHKSZEMj+rYL/k8AOaM1Wi+ITZS8NY8z0hK6DlJSj6sazmjK
8IhMooXj64fmjmVHYa9hXmJX1fPPO+X5gJ8PK06jJVQ7A3vkPw9ML73wVSxpu6Es
EZUlcYdZ5ZNDE/gGyVjtHc6zGjFqLaNsEFRbtHXSp5qHFm+kPIjy7atZNtbfAiTU
B+KzmenWN2EOybuBoj1NTTfDialgcBTE9AEWPkVLHQb3FaAXu+RfDn9iVnN/ndd1
OxKplfsZAgMBAAECggEACupsM3R9AIE9uTSWVeFNQA1mXbQV6Enwu4EVX8ghEtpC
fuJ0IWdLqy8yAGpy24ArRG7pErzXYL1hD4uf6cHjQ9e9Lfln9GeGdWi/rMM4JbSH
0uEoXDga5MzjChYvzQTt05TEeYlrBnW/wW9HQVBg8rNWMgz+NgDRUAuVeyDBqbBy
DTcH1nh/Zeq8G0/Of4yjB2wzGVhwQbwCkwy4KhuK+KlmDod3otfhOM3tAoBwCuMz
+Re+Pqp6onlMYDRbWxdUQTO6yBOZyVLxkoPucOvfqcPqiftHTIuhEFWFMDTCS4Et
Ux2T+sCw8cProF1nnC/upT0aZC857KY0m23n60euEQKBgQDNdkotRNKNmtZCn4vp
hJGhJZFxfa2JRSMJY+xcHwsNlA2Y1H5bsGBdS2buTyQB+Ul3z3f8v9POHJpAObEr
fInFBNNiyA/WE0poBOw6WcCNnNRgjbMX1nb7JX3hpBAXQfwRyI8RElRpJXk8CAp7
CNkNGFYGT8IN27iwuTG2+7/nMQKBgQDLRxiFN5UqavmPFUtm4x4nr96c7O9PeIFe
KX7koOtdP5JM8fzI6pV+7Fcpdd3Dpdvst2qhgwmOcQpn6Z7x0v00arEdmft3Dc7R
u/c1JEWj6Obc7RPZi0gfSAoY2/OIIn9vdyYxVVND7ojc4IThjEoMj+zQBDuMDk3j
n41rwKioaQKBgQCg9cCawkXpJZohS3iCkpa8FgBhVsHyvjT6kEuEx9US6B/W0PHE
xuJXdFDI9TsSSMdjkyc+3NEDsaiuFARWOxR7QpKP2od9gFNUNjcSZ2nQB0Lh+WCK
ljtT+UUq1iq87baZ//MEvsVeMjtN6ka7qGzSM3SBMU6nKLEB0bO+1G68oQKBgGIC
6pi43wwvvho2Kz/1fAGos444U36e3Ml4+nzj9fflAfZlqvt42BH1hGUyNnXyD6MI
ILq1QrNSX7EQnJl+oKVYWAOszeluV+0aUyxlS8qnLkERckOu+1xR0MSBsN9PuuAU
s+6PdHFJnuXYv1k82itKbeUyVT/HWdjJgleU8f0ZAoGAGes8VpZu9Y+viHMlfGIr
HD7dZc4C2/2PnXJkPf9Qhy/v/nRs+22I0MtHx0F7zyOE84PWJFbxaBq7BW87cZVc
s4jYKMHyEtP3GI0ZpbO6uBFEJ8P8VADuomp8Plae4g20g8pHXzX6NmYxOSsgizgV
qlLuFJMmxqzcbiuCEg5XZv4=
-----END PRIVATE KEY-----";

    const TEST_RSA2048_SPKI_PEM: &str = "\
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAoyXcTnol9nu2FanYKqgM
DCb+p+t8KjsZU9V2E/tKsSqlmIdU313+JSrIiSqza8wsBsDpKMDYG4rYBoU9tfHb
r1hEsxBsWMxykmRDI/q2C/5PADmjNVoviE2UvDWPM9ISug5SUo+rGs5oyvCITKKF
4+uH5o5lR2GvYV5iV9Xzzzvl+YCfDytOoyVUOwN75D8PTC+98FUsabuhLBGVJXGH
WeWTQxP4BslY7R3Osxoxai2jbBBUW7R10qeahxZvpDyI8u2rWTbW3wIk1Afis5np
1jdhDsm7gaI9TU03w4mpYHAUxPQBFj5FSx0G9xWgF7vkXw5/YlZzf53XdTsSqZX7
GQIDAQAB
-----END PUBLIC KEY-----";

    #[test]
    fn ring_rsa_sign_and_verify_roundtrip_and_tamper_rejection()
    -> Result<(), Box<dyn std::error::Error>> {
        let signer = WechatMerchantSigner::from_pkcs8_pem(&SecretString::from_str_value(
            TEST_RSA2048_PKCS8_PEM,
        ))?;
        let mut pems = BTreeMap::new();
        pems.insert(
            "PUB_KEY_ID_001".to_owned(),
            TEST_RSA2048_SPKI_PEM.to_owned(),
        );
        let key_ring = WechatPlatformKeyRing::from_spki_pems(&pems)?;

        let ts = "1700000000";
        let nonce = "nonce_abc123";
        let body = br#"{"id":"evt-1"}"#;
        let msg = format!("{ts}\n{nonce}\n{}\n", std::str::from_utf8(body)?);
        let sig_b64 = signer.try_sign_base64(msg.as_bytes())?;

        let pairs = vec![
            (HEADER_WECHATPAY_TIMESTAMP.to_owned(), ts.to_owned()),
            (HEADER_WECHATPAY_NONCE.to_owned(), nonce.to_owned()),
            (HEADER_WECHATPAY_SIGNATURE.to_owned(), sig_b64),
            (
                HEADER_WECHATPAY_SERIAL.to_owned(),
                "PUB_KEY_ID_001".to_owned(),
            ),
        ];
        let meta = verify_wechat_v3_headers(
            &key_ring,
            &WebhookHeaders::from_pairs(&pairs),
            body,
            EpochMs::from_millis(1_700_000_010_000),
            ReplayWindow::from_secs(300),
        )?;
        assert_eq!(meta.key_id.as_deref(), Some("PUB_KEY_ID_001"));

        // Tampered body must fail verification.
        assert_eq!(
            verify_wechat_v3_headers(
                &key_ring,
                &WebhookHeaders::from_pairs(&pairs),
                br#"{"id":"evt-tampered"}"#,
                EpochMs::from_millis(1_700_000_010_000),
                ReplayWindow::from_secs(300),
            ),
            Err(WebhookVerificationError::InvalidSignature)
        );
        Ok(())
    }

    #[test]
    fn authorization_header_rejects_quote_and_crlf_injection() -> Result<(), WechatCryptoError> {
        let signer = WechatMerchantSigner::from_pkcs8_pem(&SecretString::from_str_value(
            TEST_RSA2048_PKCS8_PEM,
        ))?;

        let bad_quote = WechatSigningRequest {
            mch_id: "190000\"evil",
            mch_serial_no: "SERIAL123",
            method: "POST",
            canonical_path_and_query: "/v3/pay/transactions/jsapi",
            timestamp_secs: 1_700_000_000,
            nonce: "nonce123",
            body: b"{}",
        };
        assert_eq!(
            signer.try_build_authorization_header(&bad_quote),
            Err(WechatCryptoError::InvalidHeaderParameter)
        );

        let bad_crlf = WechatSigningRequest {
            mch_id: "1900001234",
            mch_serial_no: "SERIAL\r\nX-Evil: 1",
            method: "POST",
            canonical_path_and_query: "/v3/pay/transactions/jsapi",
            timestamp_secs: 1_700_000_000,
            nonce: "nonce123",
            body: b"{}",
        };
        assert_eq!(
            signer.try_build_authorization_header(&bad_crlf),
            Err(WechatCryptoError::InvalidHeaderParameter)
        );

        // Legacy infallible builder must never emit CRLF or injected quotes.
        let sanitized = signer.build_authorization_header(&bad_crlf);
        assert!(!sanitized.contains('\r'));
        assert!(!sanitized.contains('\n'));
        Ok(())
    }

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
