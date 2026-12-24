//! AWS Signature Version 4 (`AWS4-HMAC-SHA256`) presigned `PUT` URL compatibility module
//! wrapping the pure UNIX-second core in [`crate::pure`] with `0.2.0` [`SystemTime`] signatures.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

pub use crate::pure::{
    MAX_PRESIGN_EXPIRES_SECS, MAX_SAFE_SEGMENT_LEN, PresignError, PresignPutUnixParams,
    format_amz_timestamps_unix, presign_put_url_unix, uri_encode_component, uri_encode_path,
    validate_safe_path_segment,
};

/// Parameters for generating an AWS Signature Version 4 presigned S3/R2 `PUT` URL.
///
/// [`fmt::Debug`] redacts `access_key_id` and `secret_access_key`.
#[derive(Clone, Copy)]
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

impl fmt::Debug for PresignPutParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_endpoint = crate::pure::parse_endpoint_url(self.endpoint_base_url).map_or_else(
            |_| "<invalid-endpoint-redacted>".to_owned(),
            |p| {
                if p.base_path.is_empty() {
                    format!("{}://{}", p.scheme, p.host)
                } else {
                    format!("{}://{}/{}", p.scheme, p.host, p.base_path)
                }
            },
        );
        f.debug_struct("PresignPutParams")
            .field("endpoint_base_url", &safe_endpoint)
            .field("bucket", &self.bucket)
            .field("object_key", &self.object_key)
            .field("region", &self.region)
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field("content_type", &self.content_type)
            .field("expires_in_secs", &self.expires_in_secs)
            .field("now", &self.now)
            .finish()
    }
}

fn system_time_to_unix_secs(now: SystemTime) -> Result<i64, PresignError> {
    let secs = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| PresignError::InvalidConfig("system clock is before UNIX_EPOCH".into()))?
        .as_secs();
    i64::try_from(secs).map_err(|_| {
        PresignError::InvalidConfig("system clock timestamp exceeds supported range".into())
    })
}

/// Generates an AWS Signature Version 4 (`AWS4-HMAC-SHA256`) query-string presigned
/// `PUT` URL compatible with Amazon S3 and Cloudflare R2.
pub fn presign_put_url(params: &PresignPutParams<'_>) -> Result<String, PresignError> {
    let now_unix_secs = match params.now.duration_since(UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_secs()).map_err(|_| {
            PresignError::InvalidConfig("system clock timestamp exceeds supported range".into())
        })?,
        Err(_) => -1,
    };
    presign_put_url_unix(&PresignPutUnixParams {
        endpoint_base_url: params.endpoint_base_url,
        bucket: params.bucket,
        object_key: params.object_key,
        region: params.region,
        access_key_id: params.access_key_id,
        secret_access_key: params.secret_access_key,
        content_type: params.content_type,
        expires_in_secs: params.expires_in_secs,
        now_unix_secs,
    })
}

/// Formats `SystemTime` as `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` in UTC.
pub fn format_amz_timestamps(now: SystemTime) -> Result<(String, String), PresignError> {
    format_amz_timestamps_unix(system_time_to_unix_secs(now)?)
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

        let dbg = format!("{params:?}");
        assert!(!dbg.contains("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"));
        assert!(!dbg.contains("AKIAIOSFODNN7EXAMPLE"));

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
