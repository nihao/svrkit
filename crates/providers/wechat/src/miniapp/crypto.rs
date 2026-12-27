//! Zero-`unsafe`, zero-I/O WeChat Mini Program cryptography:
//! - Server-side `session_key` custody via `svrkit_core::aead` (domain-separated AES-256-GCM +
//!   unambiguous length-prefixed `(subject_id, app_id)` AAD binding, explicit caller-supplied
//!   96-bit nonce).
//! - Constant-time RustCrypto `aes` + `cbc` AES-128-CBC + PKCS#7 generic Mini Program payload
//!   decryption ([`decrypt_miniapp_data`]) enforcing `watermark.appid == expected_app_id`, plus
//!   convenience helper [`decrypt_group_open_gid`].

use aes::Aes128;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use svrkit_core::aead::{AEAD_NONCE_LEN, AeadKey, SealedEnvelope, open_base64_utf8, seal_base64};
use svrkit_core::crypto::base64_std_decode;

use crate::error::WechatCryptoError;

type Aes128CbcDec = cbc::Decryptor<Aes128>;

/// Derives a domain-separated 256-bit key-encryption key for WeChat `session_key` custody.
#[must_use]
pub fn derive_session_key_kek(domain_separator: &[u8], master_secret: &[u8]) -> AeadKey {
    AeadKey::derive_domain(domain_separator, master_secret)
}

fn build_session_key_aad(subject_id: &str, app_id: &str) -> Vec<u8> {
    let subject_len = u64::try_from(subject_id.len()).unwrap_or(u64::MAX);
    let app_len = u64::try_from(app_id.len()).unwrap_or(u64::MAX);
    let mut aad = Vec::with_capacity(16 + subject_id.len() + app_id.len());
    aad.extend_from_slice(&subject_len.to_be_bytes());
    aad.extend_from_slice(subject_id.as_bytes());
    aad.extend_from_slice(&app_len.to_be_bytes());
    aad.extend_from_slice(app_id.as_bytes());
    aad
}

/// Seals a WeChat `session_key` at rest with AES-256-GCM bound to `(subject_id, app_id)` AAD.
pub fn seal_session_key_with_nonce(
    kek: &AeadKey,
    nonce: [u8; AEAD_NONCE_LEN],
    subject_id: &str,
    app_id: &str,
    plaintext_session_key: &str,
) -> Result<SealedEnvelope, WechatCryptoError> {
    let trimmed = plaintext_session_key.trim();
    if trimmed.is_empty() {
        return Err(WechatCryptoError::InvalidSessionKey);
    }
    let aad = build_session_key_aad(subject_id, app_id);
    seal_base64(kek, nonce, &aad, trimmed.as_bytes())
        .map_err(|_| WechatCryptoError::AeadEncryptionFailed)
}

/// Decrypts a persisted WeChat `session_key` verifying `(subject_id, app_id)` AAD integrity.
pub fn open_session_key(
    kek: &AeadKey,
    subject_id: &str,
    app_id: &str,
    ciphertext_b64: &str,
    nonce_b64: &str,
) -> Result<String, WechatCryptoError> {
    let aad = build_session_key_aad(subject_id, app_id);
    open_base64_utf8(kek, &aad, ciphertext_b64, nonce_b64)
        .map_err(|_| WechatCryptoError::AeadDecryptionFailed)
}

#[derive(Deserialize)]
struct WechatWatermark {
    appid: Option<String>,
}

#[derive(Deserialize)]
struct WechatWatermarkEnvelope {
    watermark: Option<WechatWatermark>,
}

#[derive(Deserialize)]
struct WechatGroupEnterPayload {
    #[serde(rename = "openGId")]
    open_gid: Option<String>,
}

/// Generic AES-128-CBC + PKCS#7 decryptor for any encrypted WeChat Mini Program JSON payload
/// (`encryptedData + iv` using `session_key`), verifying `watermark.appid == expected_app_id`
/// before deserializing into `T`.
pub fn decrypt_miniapp_data<T: DeserializeOwned>(
    session_key_b64: &str,
    encrypted_data_b64: &str,
    iv_b64: &str,
    expected_app_id: &str,
) -> Result<T, WechatCryptoError> {
    let expected_app_id = expected_app_id.trim();
    if expected_app_id.is_empty() {
        return Err(WechatCryptoError::WatermarkAppIdMismatch);
    }

    let key_bytes =
        base64_std_decode(session_key_b64.trim()).ok_or(WechatCryptoError::InvalidSessionKey)?;
    let key: [u8; 16] = key_bytes
        .try_into()
        .map_err(|_| WechatCryptoError::InvalidSessionKey)?;

    let iv_bytes = base64_std_decode(iv_b64.trim()).ok_or(WechatCryptoError::InvalidIv)?;
    let iv: [u8; 16] = iv_bytes
        .try_into()
        .map_err(|_| WechatCryptoError::InvalidIv)?;

    let ciphertext = base64_std_decode(encrypted_data_b64.trim())
        .ok_or(WechatCryptoError::InvalidCiphertextBase64)?;

    let plaintext = aes128_cbc_decrypt_pkcs7(&key, &iv, &ciphertext)
        .ok_or(WechatCryptoError::MiniappPayloadDecryptionFailed)?;

    let envelope: WechatWatermarkEnvelope = serde_json::from_slice(&plaintext)
        .map_err(|_| WechatCryptoError::InvalidMiniappPayloadJson)?;
    let watermark_appid = envelope
        .watermark
        .and_then(|w| w.appid)
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    if watermark_appid != expected_app_id {
        return Err(WechatCryptoError::WatermarkAppIdMismatch);
    }

    serde_json::from_slice(&plaintext).map_err(|_| WechatCryptoError::InvalidMiniappPayloadJson)
}

/// Decrypts a `wx.getGroupEnterInfo` `encryptedData + iv` payload using [`decrypt_miniapp_data`]
/// and returns its non-empty `openGId`.
pub fn decrypt_group_open_gid(
    session_key_b64: &str,
    encrypted_data_b64: &str,
    iv_b64: &str,
    expected_app_id: &str,
) -> Result<String, WechatCryptoError> {
    let parsed: WechatGroupEnterPayload =
        decrypt_miniapp_data(session_key_b64, encrypted_data_b64, iv_b64, expected_app_id)?;
    parsed
        .open_gid
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or(WechatCryptoError::InvalidMiniappPayloadJson)
}

fn aes128_cbc_decrypt_pkcs7(key: &[u8; 16], iv: &[u8; 16], ciphertext: &[u8]) -> Option<Vec<u8>> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return None;
    }
    Aes128CbcDec::new(key.into(), iv.into())
        .decrypt_padded_vec::<Pkcs7>(ciphertext)
        .ok()
}

#[cfg(test)]
mod tests {
    use cbc::cipher::BlockModeEncrypt;
    use svrkit_core::crypto::base64_std_encode;

    use super::*;

    type Aes128CbcEnc = cbc::Encryptor<Aes128>;

    fn aes128_cbc_encrypt_pkcs7(key: &[u8; 16], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
        Aes128CbcEnc::new(key.into(), iv.into()).encrypt_padded_vec::<Pkcs7>(plaintext)
    }

    #[test]
    fn aes128_cbc_pkcs7_roundtrip_and_invalid_padding_rejection() {
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let iv: [u8; 16] = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ];
        let pt = b"hello wechat aes-128-cbc pkcs7";
        let mut ct = aes128_cbc_encrypt_pkcs7(&key, &iv, pt);
        assert_eq!(
            aes128_cbc_decrypt_pkcs7(&key, &iv, &ct).as_deref(),
            Some(&pt[..])
        );

        if let Some(last) = ct.last_mut() {
            *last ^= 0xff;
        }
        assert_eq!(aes128_cbc_decrypt_pkcs7(&key, &iv, &ct), None);
        assert_eq!(aes128_cbc_decrypt_pkcs7(&key, &iv, b""), None);
        assert_eq!(aes128_cbc_decrypt_pkcs7(&key, &iv, b"short"), None);
    }

    #[test]
    fn session_key_aead_roundtrip_and_aad_isolation() -> Result<(), Box<dyn std::error::Error>> {
        let kek =
            derive_session_key_kek(b"app:wechat-session-key:v1:", b"master-secret-0123456789");
        let nonce = [0x42_u8; AEAD_NONCE_LEN];
        let env = seal_session_key_with_nonce(
            &kek,
            nonce,
            "u-alice",
            "wx-app-1",
            "tiihtNczf5v6AKRyjwEUhQ==",
        )?;
        let plain = open_session_key(
            &kek,
            "u-alice",
            "wx-app-1",
            &env.ciphertext_b64,
            &env.nonce_b64,
        )?;
        assert_eq!(plain, "tiihtNczf5v6AKRyjwEUhQ==");
        assert_eq!(
            open_session_key(
                &kek,
                "u-bob",
                "wx-app-1",
                &env.ciphertext_b64,
                &env.nonce_b64
            ),
            Err(WechatCryptoError::AeadDecryptionFailed)
        );
        Ok(())
    }

    #[test]
    fn decrypt_miniapp_data_supports_arbitrary_typed_payloads_and_enforces_watermark()
    -> Result<(), Box<dyn std::error::Error>> {
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct PhonePayload {
            #[serde(rename = "phoneNumber")]
            phone_number: String,
            #[serde(rename = "countryCode")]
            country_code: String,
        }

        let key: [u8; 16] = *b"0123456789abcdef";
        let iv: [u8; 16] = *b"fedcba9876543210";
        let phone_json = br#"{"phoneNumber":"13800138000","countryCode":"86","watermark":{"timestamp":1760000000,"appid":"wx-demo-1"}}"#;
        let ct = aes128_cbc_encrypt_pkcs7(&key, &iv, phone_json);

        let sk_b64 = base64_std_encode(&key);
        let iv_b64 = base64_std_encode(&iv);
        let ct_b64 = base64_std_encode(&ct);

        let decoded: PhonePayload = decrypt_miniapp_data(&sk_b64, &ct_b64, &iv_b64, "wx-demo-1")?;
        assert_eq!(
            decoded,
            PhonePayload {
                phone_number: "13800138000".to_owned(),
                country_code: "86".to_owned(),
            }
        );

        let mismatch: Result<PhonePayload, _> =
            decrypt_miniapp_data(&sk_b64, &ct_b64, &iv_b64, "wx-other");
        assert_eq!(mismatch, Err(WechatCryptoError::WatermarkAppIdMismatch));

        // Convenience wrapper decrypt_group_open_gid delegates to decrypt_miniapp_data.
        let group_json = br#"{"openGId":"tG_group_001","watermark":{"timestamp":1760000000,"appid":"wx-demo-1"}}"#;
        let group_ct = base64_std_encode(&aes128_cbc_encrypt_pkcs7(&key, &iv, group_json));
        assert_eq!(
            decrypt_group_open_gid(&sk_b64, &group_ct, &iv_b64, "wx-demo-1").as_deref(),
            Ok("tG_group_001")
        );
        Ok(())
    }
}
