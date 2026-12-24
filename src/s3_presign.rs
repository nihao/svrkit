//! Pure-Rust AWS Signature Version 4 (`AWS4-HMAC-SHA256`) presigned `PUT` URL generator
//! compatible with Amazon S3 and Cloudflare R2, plus object-key path-segment validation.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::{hex_lower, hmac_sha256, sha256_hex};

/// Maximum SigV4 query-string presigned URL lifetime (7 days, per AWS S3 specification).
pub const MAX_PRESIGN_EXPIRES_SECS: u64 = 7 * 24 * 60 * 60;

/// Maximum length of a validated object-key path segment.
pub const MAX_SAFE_SEGMENT_LEN: usize = 64;

/// Errors returned during path-segment validation or S3/R2 URL presigning.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PresignError {
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    InvalidConfig(String),
}

/// Validates an object-key path segment against `[A-Za-z0-9_-]{1,64}` to prevent path traversal
/// (`..`, `/`, `\`, whitespace, or control characters).
pub fn validate_safe_path_segment(field: &str, value: &str) -> Result<(), PresignError> {
    if value.is_empty() || value.len() > MAX_SAFE_SEGMENT_LEN {
        return Err(PresignError::BadRequest(format!(
            "{field} must be 1..={MAX_SAFE_SEGMENT_LEN} ASCII characters matching [A-Za-z0-9_-]"
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(PresignError::BadRequest(format!(
            "{field} contains forbidden characters; only [A-Za-z0-9_-] allowed"
        )));
    }
    Ok(())
}

/// Parameters for generating an AWS Signature Version 4 presigned S3/R2 `PUT` URL.
#[derive(Debug, Clone, Copy)]
pub struct PresignPutParams<'a> {
    pub endpoint_base_url: &'a str,
    pub bucket: &'a str,
    pub object_key: &'a str,
    pub region: &'a str,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
    pub content_type: &'a str,
    pub expires_in_secs: u64,
    pub now: SystemTime,
}

/// Generates an AWS Signature Version 4 (`AWS4-HMAC-SHA256`) query-string presigned
/// `PUT` URL compatible with Amazon S3 and Cloudflare R2.
pub fn presign_put_url(params: &PresignPutParams<'_>) -> Result<String, PresignError> {
    if params.access_key_id.trim().is_empty() || params.secret_access_key.trim().is_empty() {
        return Err(PresignError::InvalidConfig(
            "S3 access key credentials must not be empty".into(),
        ));
    }
    if params.region.trim().is_empty() {
        return Err(PresignError::InvalidConfig(
            "S3 region must not be empty".into(),
        ));
    }
    if params.expires_in_secs == 0 || params.expires_in_secs > MAX_PRESIGN_EXPIRES_SECS {
        return Err(PresignError::BadRequest(format!(
            "expires_in_secs must be between 1 and {MAX_PRESIGN_EXPIRES_SECS}"
        )));
    }

    let parsed = parse_endpoint_url(params.endpoint_base_url)?;
    let canonical_uri = build_canonical_uri(
        &parsed.host,
        &parsed.base_path,
        params.bucket,
        params.object_key,
    );

    let (date_stamp, amz_date) = format_amz_timestamps(params.now)?;
    let region = params.region.trim();
    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let credential = format!("{}/{credential_scope}", params.access_key_id.trim());
    let signed_headers = "content-type;host";

    let canonical_query = format!(
        "X-Amz-Algorithm=AWS4-HMAC-SHA256\
         &X-Amz-Credential={}\
         &X-Amz-Date={amz_date}\
         &X-Amz-Expires={}\
         &X-Amz-SignedHeaders={}",
        uri_encode_component(&credential),
        params.expires_in_secs,
        uri_encode_component(signed_headers),
    );

    let content_type = params.content_type.trim();
    let canonical_headers = format!("content-type:{content_type}\nhost:{}\n", parsed.host);

    let canonical_request = format!(
        "PUT\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\nUNSIGNED-PAYLOAD"
    );

    let hashed_canonical_request = sha256_hex(canonical_request.as_bytes());
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{hashed_canonical_request}");

    let signing_key = derive_signing_key(params.secret_access_key, &date_stamp, region, "s3");
    let signature = hex_lower(&hmac_sha256(&signing_key, string_to_sign.as_bytes()));

    Ok(format!(
        "{}://{}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}",
        parsed.scheme, parsed.host
    ))
}

struct ParsedEndpoint {
    scheme: String,
    host: String,
    base_path: String,
}

fn parse_endpoint_url(url: &str) -> Result<ParsedEndpoint, PresignError> {
    let trimmed = url.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(PresignError::InvalidConfig(format!(
            "invalid S3 endpoint URL '{trimmed}': must start with http:// or https://"
        )));
    };

    let rest = rest.split(['?', '#']).next().unwrap_or(rest);
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    let host = authority.trim().to_ascii_lowercase();
    if host.is_empty() {
        return Err(PresignError::InvalidConfig(format!(
            "invalid S3 endpoint URL '{trimmed}': missing host"
        )));
    }

    let base_path = path.trim_matches('/').to_string();
    Ok(ParsedEndpoint {
        scheme: scheme.to_string(),
        host,
        base_path,
    })
}

fn build_canonical_uri(host: &str, base_path: &str, bucket: &str, object_key: &str) -> String {
    let key = object_key.trim_start_matches('/');
    let bucket = bucket.trim().trim_matches('/');

    let host_without_port = host.split(':').next().unwrap_or(host);
    let is_bare_path_style_endpoint = !bucket.is_empty()
        && base_path.is_empty()
        && !host_without_port.starts_with(&format!("{bucket}."))
        && (host_without_port.ends_with(".r2.cloudflarestorage.com")
            || host_without_port.starts_with("s3.")
            || host_without_port == "s3.amazonaws.com");

    let raw_path = if !base_path.is_empty() {
        format!("/{base_path}/{key}")
    } else if is_bare_path_style_endpoint {
        format!("/{bucket}/{key}")
    } else {
        format!("/{key}")
    };

    uri_encode_path(&raw_path)
}

/// Formats `SystemTime` as `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` in UTC.
pub fn format_amz_timestamps(now: SystemTime) -> Result<(String, String), PresignError> {
    let secs = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| PresignError::InvalidConfig("system clock is before UNIX_EPOCH".into()))?
        .as_secs();

    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let (year, month, day) = civil_from_days(days as i64);
    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    Ok((date_stamp, amz_date))
}

/// Howard Hinnant's civil-from-days conversion (proleptic Gregorian calendar, UTC).
fn civil_from_days(days_since_unix_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_unix_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = y + i64::from(month <= 2);
    (year, month, day)
}

fn derive_signing_key(secret_key: &str, date_stamp: &str, region: &str, service: &str) -> [u8; 32] {
    let mut k_secret = Vec::with_capacity(4 + secret_key.len());
    k_secret.extend_from_slice(b"AWS4");
    k_secret.extend_from_slice(secret_key.as_bytes());

    let k_date = hmac_sha256(&k_secret, date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

/// RFC 3986 percent-encoding for AWS SigV4 query components (encodes `/`).
#[must_use]
pub fn uri_encode_component(input: &str) -> String {
    percent_encode(input, false)
}

/// RFC 3986 percent-encoding for AWS SigV4 canonical URI paths (preserves `/`).
#[must_use]
pub fn uri_encode_path(input: &str) -> String {
    percent_encode(input, true)
}

fn percent_encode(input: &str, keep_slash: bool) -> String {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let is_unreserved = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (keep_slash && b == b'/');
        if is_unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX_UPPER[(b >> 4) as usize] as char);
            out.push(HEX_UPPER[(b & 0x0f) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn safe_path_segment_rejects_traversal_and_special_chars() {
        assert!(validate_safe_path_segment("session_id", "sess-100_ok").is_ok());
        assert!(matches!(
            validate_safe_path_segment("session_id", ""),
            Err(PresignError::BadRequest(_))
        ));
        assert!(matches!(
            validate_safe_path_segment("session_id", "../secret"),
            Err(PresignError::BadRequest(_))
        ));
        assert!(validate_safe_path_segment("highlight_id", "a/b").is_err());
        assert!(validate_safe_path_segment("highlight_id", "a\\b").is_err());
        assert!(validate_safe_path_segment("highlight_id", "has space").is_err());
        assert!(validate_safe_path_segment("highlight_id", &"a".repeat(65)).is_err());
    }

    #[test]
    fn utc_timestamp_formatting_handles_leap_years_and_boundaries() {
        assert_eq!(
            format_amz_timestamps(UNIX_EPOCH).unwrap(),
            ("19700101".to_string(), "19700101T000000Z".to_string())
        );

        let leap_2000 = UNIX_EPOCH + Duration::from_secs(951_782_400);
        assert_eq!(
            format_amz_timestamps(leap_2000).unwrap(),
            ("20000229".to_string(), "20000229T000000Z".to_string())
        );

        let leap_2024 = UNIX_EPOCH + Duration::from_secs(1_709_251_199);
        assert_eq!(
            format_amz_timestamps(leap_2024).unwrap(),
            ("20240229".to_string(), "20240229T235959Z".to_string())
        );

        let non_leap_2023 = UNIX_EPOCH + Duration::from_secs(1_677_628_800);
        assert_eq!(
            format_amz_timestamps(non_leap_2023).unwrap(),
            ("20230301".to_string(), "20230301T000000Z".to_string())
        );
    }

    #[test]
    fn presign_put_url_produces_deterministic_aws_sigv4_query() {
        let fixed_time = UNIX_EPOCH + Duration::from_secs(1_709_251_199);
        let params = PresignPutParams {
            endpoint_base_url: "https://oss.example.com",
            bucket: "media-bucket",
            object_key: "sessions/sess-100/highlights/hl-0001.mp4",
            region: "auto",
            access_key_id: "AKIAIOSFODNN7EXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            content_type: "video/mp4",
            expires_in_secs: 900,
            now: fixed_time,
        };

        let url1 = presign_put_url(&params).unwrap();
        let url2 = presign_put_url(&params).unwrap();
        assert_eq!(url1, url2);

        assert!(
            url1.starts_with("https://oss.example.com/sessions/sess-100/highlights/hl-0001.mp4?")
        );
        assert!(url1.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
        assert!(url1.contains(
            "X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20240229%2Fauto%2Fs3%2Faws4_request"
        ));
        assert!(url1.contains("X-Amz-Date=20240229T235959Z"));
        assert!(url1.contains("X-Amz-Expires=900"));
        assert!(url1.contains("X-Amz-SignedHeaders=content-type%3Bhost"));

        let sig = url1
            .split("X-Amz-Signature=")
            .nth(1)
            .expect("signature parameter present");
        assert_eq!(sig.len(), 64);
        assert!(sig.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
    }

    #[test]
    fn presign_put_url_handles_path_style_and_validation_errors() {
        let fixed_time = UNIX_EPOCH + Duration::from_secs(1_709_251_199);

        let prefixed = presign_put_url(&PresignPutParams {
            endpoint_base_url: "https://acct.r2.cloudflarestorage.com/media-bucket",
            bucket: "media-bucket",
            object_key: "sessions/s1/highlights/hl-0001.jpg",
            region: "auto",
            access_key_id: "AKIA_TEST",
            secret_access_key: "SECRET_TEST",
            content_type: "image/jpeg",
            expires_in_secs: 900,
            now: fixed_time,
        })
        .unwrap();
        assert!(prefixed.starts_with(
            "https://acct.r2.cloudflarestorage.com/media-bucket/sessions/s1/highlights/hl-0001.jpg?"
        ));

        let bare_r2 = presign_put_url(&PresignPutParams {
            endpoint_base_url: "https://acct.r2.cloudflarestorage.com",
            bucket: "media-bucket",
            object_key: "sessions/s1/highlights/hl-0001.jpg",
            region: "auto",
            access_key_id: "AKIA_TEST",
            secret_access_key: "SECRET_TEST",
            content_type: "image/jpeg",
            expires_in_secs: 900,
            now: fixed_time,
        })
        .unwrap();
        assert_eq!(prefixed, bare_r2);

        assert!(matches!(
            presign_put_url(&PresignPutParams {
                endpoint_base_url: "https://oss.example.com",
                bucket: "b",
                object_key: "k",
                region: "auto",
                access_key_id: "",
                secret_access_key: "secret",
                content_type: "application/octet-stream",
                expires_in_secs: 60,
                now: fixed_time,
            }),
            Err(PresignError::InvalidConfig(_))
        ));

        assert!(matches!(
            presign_put_url(&PresignPutParams {
                endpoint_base_url: "https://oss.example.com",
                bucket: "b",
                object_key: "k",
                region: "auto",
                access_key_id: "ak",
                secret_access_key: "secret",
                content_type: "application/octet-stream",
                expires_in_secs: MAX_PRESIGN_EXPIRES_SECS + 1,
                now: fixed_time,
            }),
            Err(PresignError::BadRequest(_))
        ));
    }
}
