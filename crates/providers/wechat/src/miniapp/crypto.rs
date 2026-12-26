//! Zero-`unsafe`, zero-I/O WeChat Mini Program cryptography:
//! - Server-side `session_key` custody via `svrkit_core::aead` (domain-separated AES-256-GCM +
//!   `(subject_id, app_id)` AAD binding, explicit caller-supplied 96-bit nonce).
//! - Pure FIPS-197 AES-128-CBC + constant-time PKCS#7 decryption for `wx.getGroupEnterInfo`
//!   (`openGId` + `watermark.appid` enforcement).

use serde::Deserialize;
use svrkit_core::aead::{AEAD_NONCE_LEN, AeadKey, SealedEnvelope, open_base64_utf8, seal_base64};
use svrkit_core::crypto::base64_std_decode;

use crate::error::WechatCryptoError;

/// Derives a domain-separated 256-bit key-encryption key for WeChat `session_key` custody.
#[must_use]
pub fn derive_session_key_kek(domain_separator: &[u8], master_secret: &[u8]) -> AeadKey {
    AeadKey::derive_domain(domain_separator, master_secret)
}

fn build_session_key_aad(subject_id: &str, app_id: &str) -> Vec<u8> {
    format!("{subject_id}|{app_id}").into_bytes()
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
struct WechatGroupEnterPayload {
    #[serde(rename = "openGId")]
    open_gid: Option<String>,
    watermark: Option<WechatWatermark>,
}

/// Decrypts a `wx.getGroupEnterInfo` `encryptedData + iv` payload using the user's WeChat
/// `session_key` (AES-128-CBC + constant-time PKCS#7) and enforces
/// `watermark.appid == expected_app_id`.
pub fn decrypt_group_open_gid(
    session_key_b64: &str,
    encrypted_data_b64: &str,
    iv_b64: &str,
    expected_app_id: &str,
) -> Result<String, WechatCryptoError> {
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
        .ok_or(WechatCryptoError::GroupPayloadDecryptionFailed)?;

    let parsed: WechatGroupEnterPayload = serde_json::from_slice(&plaintext)
        .map_err(|_| WechatCryptoError::InvalidGroupPayloadJson)?;

    let watermark_appid = parsed
        .watermark
        .and_then(|w| w.appid)
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    if watermark_appid != expected_app_id.trim() {
        return Err(WechatCryptoError::WatermarkAppIdMismatch);
    }

    parsed
        .open_gid
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or(WechatCryptoError::InvalidGroupPayloadJson)
}

// ---------------------------------------------------------------------------
// Pure, zero-unsafe, zero-indexing-panic FIPS-197 AES-128-CBC + PKCS#7
// ---------------------------------------------------------------------------

#[rustfmt::skip]
const SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

#[rustfmt::skip]
const INV_SBOX: [u8; 256] = [
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
];

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline]
fn sbox(b: u8) -> u8 {
    SBOX.get(usize::from(b)).copied().unwrap_or(0)
}

#[inline]
fn inv_sbox(b: u8) -> u8 {
    INV_SBOX.get(usize::from(b)).copied().unwrap_or(0)
}

fn expand_aes128_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut rk = [[0_u8; 16]; 11];
    if let Some(slot) = rk.first_mut() {
        *slot = *key;
    }
    for round in 1..=10 {
        let prev = rk.get(round - 1).copied().unwrap_or([0_u8; 16]);
        let rcon = RCON.get(round - 1).copied().unwrap_or(0);
        let t0 = sbox(prev.get(13).copied().unwrap_or(0)) ^ rcon;
        let t1 = sbox(prev.get(14).copied().unwrap_or(0));
        let t2 = sbox(prev.get(15).copied().unwrap_or(0));
        let t3 = sbox(prev.get(12).copied().unwrap_or(0));

        let mut next = [0_u8; 16];
        let b0 = prev.first().copied().unwrap_or(0) ^ t0;
        let b1 = prev.get(1).copied().unwrap_or(0) ^ t1;
        let b2 = prev.get(2).copied().unwrap_or(0) ^ t2;
        let b3 = prev.get(3).copied().unwrap_or(0) ^ t3;
        if let Some(head) = next.get_mut(0..4) {
            head.copy_from_slice(&[b0, b1, b2, b3]);
        }
        for i in 4..16 {
            let p = prev.get(i).copied().unwrap_or(0);
            let n = next.get(i - 4).copied().unwrap_or(0);
            if let Some(dst) = next.get_mut(i) {
                *dst = p ^ n;
            }
        }
        if let Some(slot) = rk.get_mut(round) {
            *slot = next;
        }
    }
    rk
}

const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0_u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1b;
        }
        b >>= 1;
        i += 1;
    }
    res
}

fn add_round_key(state: &mut [u8; 16], rk: &[u8; 16]) {
    for (s, &k) in state.iter_mut().zip(rk.iter()) {
        *s ^= k;
    }
}

fn inv_shift_rows(s: &mut [u8; 16]) {
    let [
        s0,
        s1,
        s2,
        s3,
        s4,
        s5,
        s6,
        s7,
        s8,
        s9,
        s10,
        s11,
        s12,
        s13,
        s14,
        s15,
    ] = *s;
    *s = [
        s0, s13, s10, s7, s4, s1, s14, s11, s8, s5, s2, s15, s12, s9, s6, s3,
    ];
}

fn inv_sub_bytes(s: &mut [u8; 16]) {
    for byte in s.iter_mut() {
        *byte = inv_sbox(*byte);
    }
}

fn inv_mix_columns(s: &mut [u8; 16]) {
    let (cols, _) = s.as_chunks_mut::<4>();
    for col in cols {
        let [a0, a1, a2, a3] = *col;
        *col = [
            gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9),
            gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13),
            gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11),
            gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14),
        ];
    }
}

fn aes128_decrypt_block(rk: &[[u8; 16]; 11], block: &[u8; 16]) -> [u8; 16] {
    let mut state = *block;
    if let Some(last) = rk.get(10) {
        add_round_key(&mut state, last);
    }
    for round in (1..=9).rev() {
        inv_shift_rows(&mut state);
        inv_sub_bytes(&mut state);
        if let Some(round_key) = rk.get(round) {
            add_round_key(&mut state, round_key);
        }
        inv_mix_columns(&mut state);
    }
    inv_shift_rows(&mut state);
    inv_sub_bytes(&mut state);
    if let Some(first) = rk.first() {
        add_round_key(&mut state, first);
    }
    state
}

fn aes128_cbc_decrypt_pkcs7(key: &[u8; 16], iv: &[u8; 16], ciphertext: &[u8]) -> Option<Vec<u8>> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return None;
    }
    let rk = expand_aes128_key(key);
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut prev = *iv;

    let (blocks, _) = ciphertext.as_chunks::<16>();
    for block in blocks {
        let mut plain_block = aes128_decrypt_block(&rk, block);
        for (p, &c) in plain_block.iter_mut().zip(prev.iter()) {
            *p ^= c;
        }
        out.extend_from_slice(&plain_block);
        prev = *block;
    }

    // Constant-time PKCS#7 padding check over the final 16 bytes.
    let pad = *out.last()?;
    let pad_usize = usize::from(pad);
    let valid_range = (1..=16).contains(&pad_usize);
    let mut diff = 0_u8;
    for offset in 0..16 {
        let idx = out.len().saturating_sub(1 + offset);
        let byte = out.get(idx).copied().unwrap_or(0);
        let in_pad = u8::from(offset < pad_usize);
        diff |= (byte ^ pad) & in_pad.wrapping_neg();
    }
    if !valid_range || diff != 0 {
        return None;
    }
    out.truncate(out.len().saturating_sub(pad_usize));
    Some(out)
}

#[cfg(test)]
mod tests {
    use svrkit_core::crypto::base64_std_encode;

    use super::*;

    fn shift_rows(s: &mut [u8; 16]) {
        let [
            s0,
            s1,
            s2,
            s3,
            s4,
            s5,
            s6,
            s7,
            s8,
            s9,
            s10,
            s11,
            s12,
            s13,
            s14,
            s15,
        ] = *s;
        *s = [
            s0, s5, s10, s15, s4, s9, s14, s3, s8, s13, s2, s7, s12, s1, s6, s11,
        ];
    }

    fn sub_bytes(s: &mut [u8; 16]) {
        for byte in s.iter_mut() {
            *byte = sbox(*byte);
        }
    }

    fn mix_columns(s: &mut [u8; 16]) {
        let (cols, _) = s.as_chunks_mut::<4>();
        for col in cols {
            let [a0, a1, a2, a3] = *col;
            *col = [
                gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3,
                a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3,
                a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3),
                gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2),
            ];
        }
    }

    fn aes128_encrypt_block(rk: &[[u8; 16]; 11], block: &[u8; 16]) -> [u8; 16] {
        let mut state = *block;
        if let Some(first) = rk.first() {
            add_round_key(&mut state, first);
        }
        for round in 1..=9 {
            sub_bytes(&mut state);
            shift_rows(&mut state);
            mix_columns(&mut state);
            if let Some(round_key) = rk.get(round) {
                add_round_key(&mut state, round_key);
            }
        }
        sub_bytes(&mut state);
        shift_rows(&mut state);
        if let Some(last) = rk.get(10) {
            add_round_key(&mut state, last);
        }
        state
    }

    fn aes128_cbc_encrypt_pkcs7(key: &[u8; 16], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
        let rk = expand_aes128_key(key);
        let pad_len = 16 - (plaintext.len() % 16);
        let pad_byte = u8::try_from(pad_len).unwrap_or(16);
        let mut padded = plaintext.to_vec();
        padded.resize(plaintext.len() + pad_len, pad_byte);

        let mut out = Vec::with_capacity(padded.len());
        let mut prev = *iv;
        let (blocks, _) = padded.as_chunks::<16>();
        for chunk in blocks {
            let mut block = [0_u8; 16];
            for ((dst, &c), &p) in block.iter_mut().zip(chunk.iter()).zip(prev.iter()) {
                *dst = c ^ p;
            }
            let ct = aes128_encrypt_block(&rk, &block);
            out.extend_from_slice(&ct);
            prev = ct;
        }
        out
    }

    #[test]
    fn fips197_appendix_c1_aes128_vector() {
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected_ct: [u8; 16] = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        let rk = expand_aes128_key(&key);
        assert_eq!(aes128_encrypt_block(&rk, &pt), expected_ct);
        assert_eq!(aes128_decrypt_block(&rk, &expected_ct), pt);
    }

    #[test]
    fn session_key_aead_roundtrip_and_aad_isolation() {
        let kek =
            derive_session_key_kek(b"app:wechat-session-key:v1:", b"master-secret-0123456789");
        let nonce = [0x42_u8; AEAD_NONCE_LEN];
        let env = seal_session_key_with_nonce(
            &kek,
            nonce,
            "u-alice",
            "wx-app-1",
            "tiihtNczf5v6AKRyjwEUhQ==",
        );
        assert!(env.is_ok());
        if let Ok(env) = env {
            let plain = open_session_key(
                &kek,
                "u-alice",
                "wx-app-1",
                &env.ciphertext_b64,
                &env.nonce_b64,
            );
            assert_eq!(plain.as_deref(), Ok("tiihtNczf5v6AKRyjwEUhQ=="));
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
        }
    }

    #[test]
    fn decrypts_group_open_gid_and_enforces_watermark() {
        let key: [u8; 16] = *b"0123456789abcdef";
        let iv: [u8; 16] = *b"fedcba9876543210";
        let payload = br#"{"openGId":"tG_group_001","watermark":{"timestamp":1760000000,"appid":"wx-demo-1"}}"#;
        let ct = aes128_cbc_encrypt_pkcs7(&key, &iv, payload);

        let sk_b64 = base64_std_encode(&key);
        let iv_b64 = base64_std_encode(&iv);
        let ct_b64 = base64_std_encode(&ct);

        assert_eq!(
            decrypt_group_open_gid(&sk_b64, &ct_b64, &iv_b64, "wx-demo-1").as_deref(),
            Ok("tG_group_001")
        );
        assert_eq!(
            decrypt_group_open_gid(&sk_b64, &ct_b64, &iv_b64, "wx-other"),
            Err(WechatCryptoError::WatermarkAppIdMismatch)
        );
    }
}
