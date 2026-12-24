//! Pure-Rust, 100% safe cryptographic and encoding primitives:
//! FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, constant-time equality, lowercase hex,
//! and strict RFC 4648 Base64 (both unpadded URL-safe and standard padded).

/// Constant-time byte-slice equality check to avoid timing side-channels on MAC comparison.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Encodes `bytes` as lowercase hexadecimal ASCII.
#[must_use]
pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

/// Computes the FIPS 180-4 SHA-256 digest of `data` formatted as a 64-character lowercase hex string.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&sha256(data))
}

/// Pure-Rust, 100% safe FIPS 180-4 SHA-256 implementation.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let pad_zero_len = (55_usize.wrapping_sub(data.len() % 64)) % 64;
    let total_len = data.len() + 1 + pad_zero_len + 8;

    let mut padded = Vec::with_capacity(total_len);
    padded.extend_from_slice(data);
    padded.push(0x80);
    padded.resize(padded.len() + pad_zero_len, 0);
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0_u32; 64];
        for (i, &word_bytes) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(word_bytes);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut digest = [0_u8; 32];
    for (i, word) in state.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

/// Pure-Rust, 100% safe RFC 2104 HMAC-SHA256 implementation.
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0_u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = sha256(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner_input = Vec::with_capacity(BLOCK_SIZE + message.len());
    for byte in key_block {
        inner_input.push(byte ^ 0x36);
    }
    inner_input.extend_from_slice(message);
    let inner_hash = sha256(&inner_input);

    let mut outer_input = Vec::with_capacity(BLOCK_SIZE + 32);
    for byte in key_block {
        outer_input.push(byte ^ 0x5c);
    }
    outer_input.extend_from_slice(&inner_hash);
    sha256(&outer_input)
}

const BASE64URL_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const BASE64_STD_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes `input` using RFC 4648 §5 URL-safe Base64 without `=` padding.
#[must_use]
pub fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n =
            (u32::from(input[i]) << 16) | (u32::from(input[i + 1]) << 8) | u32::from(input[i + 2]);
        out.push(BASE64URL_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(BASE64URL_TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(BASE64URL_TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(BASE64URL_TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = u32::from(input[i]) << 16;
        out.push(BASE64URL_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(BASE64URL_TABLE[((n >> 12) & 0x3f) as usize] as char);
    } else if rem == 2 {
        let n = (u32::from(input[i]) << 16) | (u32::from(input[i + 1]) << 8);
        out.push(BASE64URL_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(BASE64URL_TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(BASE64URL_TABLE[((n >> 6) & 0x3f) as usize] as char);
    }
    out
}

const fn base64url_value(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Strictly decodes RFC 4648 §5 URL-safe unpadded Base64.
///
/// Rejects padding (`=`), invalid alphabet characters, invalid lengths (`len % 4 == 1`),
/// and non-canonical non-zero trailing bits.
#[must_use]
pub fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let a = u32::from(base64url_value(bytes[i])?);
        let b = u32::from(base64url_value(bytes[i + 1])?);
        let c = u32::from(base64url_value(bytes[i + 2])?);
        let d = u32::from(base64url_value(bytes[i + 3])?);
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }
    let rem = bytes.len() - i;
    if rem == 2 {
        let a = u32::from(base64url_value(bytes[i])?);
        let b_val = base64url_value(bytes[i + 1])?;
        if (b_val & 0x0f) != 0 {
            return None;
        }
        let n = (a << 18) | (u32::from(b_val) << 12);
        out.push(((n >> 16) & 0xff) as u8);
    } else if rem == 3 {
        let a = u32::from(base64url_value(bytes[i])?);
        let b = u32::from(base64url_value(bytes[i + 1])?);
        let c_val = base64url_value(bytes[i + 2])?;
        if (c_val & 0x03) != 0 {
            return None;
        }
        let n = (a << 18) | (b << 12) | (u32::from(c_val) << 6);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
    }
    Some(out)
}

/// Encodes `input` using RFC 4648 §4 standard Base64 with `=` padding.
#[must_use]
pub fn base64_std_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n =
            (u32::from(input[i]) << 16) | (u32::from(input[i + 1]) << 8) | u32::from(input[i + 2]);
        out.push(BASE64_STD_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(BASE64_STD_TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(BASE64_STD_TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(BASE64_STD_TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = u32::from(input[i]) << 16;
        out.push(BASE64_STD_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(BASE64_STD_TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = (u32::from(input[i]) << 16) | (u32::from(input[i + 1]) << 8);
        out.push(BASE64_STD_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(BASE64_STD_TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(BASE64_STD_TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push('=');
    }
    out
}

const fn base64_std_value(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strictly decodes RFC 4648 §4 standard Base64 with `=` padding.
///
/// Rejects non-multiple-of-4 lengths, invalid alphabet characters, misplaced padding,
/// and non-canonical non-zero trailing bits.
#[must_use]
pub fn base64_std_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    if bytes.is_empty() {
        return Some(Vec::new());
    }

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let last_block_start = bytes.len() - 4;
    let mut i = 0;

    while i < last_block_start {
        let a = u32::from(base64_std_value(bytes[i])?);
        let b = u32::from(base64_std_value(bytes[i + 1])?);
        let c = u32::from(base64_std_value(bytes[i + 2])?);
        let d = u32::from(base64_std_value(bytes[i + 3])?);
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }

    let b0 = bytes[last_block_start];
    let b1 = bytes[last_block_start + 1];
    let b2 = bytes[last_block_start + 2];
    let b3 = bytes[last_block_start + 3];

    if b2 == b'=' && b3 == b'=' {
        let a = u32::from(base64_std_value(b0)?);
        let b_val = base64_std_value(b1)?;
        if (b_val & 0x0f) != 0 {
            return None;
        }
        let n = (a << 18) | (u32::from(b_val) << 12);
        out.push(((n >> 16) & 0xff) as u8);
    } else if b3 == b'=' {
        let a = u32::from(base64_std_value(b0)?);
        let b = u32::from(base64_std_value(b1)?);
        let c_val = base64_std_value(b2)?;
        if (c_val & 0x03) != 0 {
            return None;
        }
        let n = (a << 18) | (b << 12) | (u32::from(c_val) << 6);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
    } else {
        let a = u32::from(base64_std_value(b0)?);
        let b = u32::from(base64_std_value(b1)?);
        let c = u32::from(base64_std_value(b2)?);
        let d = u32::from(base64_std_value(b3)?);
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    }

    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_test_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231_test_cases() {
        let key1 = [0x0b_u8; 20];
        assert_eq!(
            hex_lower(&hmac_sha256(&key1, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        assert_eq!(
            hex_lower(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let key6 = [0xaa_u8; 131];
        assert_eq!(
            hex_lower(&hmac_sha256(
                &key6,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn constant_time_eq_checks_length_and_contents() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"secret1"));
    }

    #[test]
    fn base64url_matches_rfc_4648_vectors_and_rejects_invalid() {
        let vectors: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
            (&[0xfb, 0xff, 0xfe], "-__-"),
        ];
        for &(raw, expected) in vectors {
            let encoded = base64url_encode(raw);
            assert_eq!(encoded, expected);
            assert_eq!(base64url_decode(&encoded).as_deref(), Some(raw));
        }
        assert_eq!(base64url_decode("Zg=="), None);
        assert_eq!(base64url_decode("+/+/"), None);
        assert_eq!(base64url_decode("A"), None);
        assert_eq!(base64url_decode("Zh"), None);
        assert_eq!(base64url_decode("Zm9"), None);
    }

    #[test]
    fn base64_std_matches_rfc_4648_vectors_and_rejects_invalid() {
        let vectors: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
            (b"user:pass", "dXNlcjpwYXNz"),
            (&[0xfb, 0xff, 0xfe], "+//+"),
        ];
        for &(raw, expected) in vectors {
            let encoded = base64_std_encode(raw);
            assert_eq!(encoded, expected);
            assert_eq!(base64_std_decode(&encoded).as_deref(), Some(raw));
        }
        assert_eq!(base64_std_decode("Zg"), None);
        assert_eq!(base64_std_decode("Zm8"), None);
        assert_eq!(base64_std_decode("-__-"), None);
        assert_eq!(base64_std_decode("Zg==AAAA"), None);
        assert_eq!(base64_std_decode("Zh=="), None);
        assert_eq!(base64_std_decode("Zm9="), None);
        assert_eq!(base64_std_decode("A=AA"), None);
    }
}
