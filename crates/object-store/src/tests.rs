//! Pure object-key, byte-range, XML list, and SigV4 unit tests.

use svrkit_core::EpochSecs;

use super::*;

const AWS_AK: &str = "AKIAIOSFODNN7EXAMPLE";
const AWS_SK: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
// 2013-05-24T00:00:00Z
const AWS_2013_05_24_TS: EpochSecs = EpochSecs::from_secs(1_369_353_600);
// 9999-12-31T23:59:59Z
const MAX_UNIX_SECS: EpochSecs = EpochSecs::from_secs(253_402_300_799);

#[test]
fn safe_path_segment_rejects_traversal_and_special_chars() {
    assert!(validate_safe_path_segment("session_id", "sess-100_ok").is_ok());
    assert!(validate_safe_path_segment("session_id", "").is_err());
    assert!(validate_safe_path_segment("session_id", "../secret").is_err());
    assert!(validate_safe_path_segment("highlight_id", "a/b").is_err());
    assert!(validate_safe_path_segment("highlight_id", "a\\b").is_err());
    assert!(validate_safe_path_segment("highlight_id", "has space").is_err());
    assert!(validate_safe_path_segment("highlight_id", &"a".repeat(65)).is_err());
}

#[test]
fn utc_timestamp_formatting_handles_leap_years_and_boundaries() {
    assert!(matches!(
        format_amz_timestamps_unix(EpochSecs::from_secs(-1)),
        Err(PresignError::InvalidConfig(_))
    ));
    assert!(matches!(
        format_amz_timestamps_unix(EpochSecs::from_secs(MAX_UNIX_SECS.as_secs() + 1)),
        Err(PresignError::InvalidConfig(_))
    ));
    assert_eq!(
        format_amz_timestamps_unix(EpochSecs::ZERO).unwrap(),
        ("19700101".to_owned(), "19700101T000000Z".to_owned())
    );
    // 2000-02-29T00:00:00Z (century leap year)
    assert_eq!(
        format_amz_timestamps_unix(EpochSecs::from_secs(951_782_400)).unwrap(),
        ("20000229".to_owned(), "20000229T000000Z".to_owned())
    );
    // 2024-02-29T23:59:59Z (leap year end of day)
    assert_eq!(
        format_amz_timestamps_unix(EpochSecs::from_secs(1_709_251_199)).unwrap(),
        ("20240229".to_owned(), "20240229T235959Z".to_owned())
    );
    // 2023-03-01T00:00:00Z (non-leap year)
    assert_eq!(
        format_amz_timestamps_unix(EpochSecs::from_secs(1_677_628_800)).unwrap(),
        ("20230301".to_owned(), "20230301T000000Z".to_owned())
    );
    // 9999-12-31T23:59:59Z (exact upper 4-digit UTC boundary)
    assert_eq!(
        format_amz_timestamps_unix(MAX_UNIX_SECS).unwrap(),
        ("99991231".to_owned(), "99991231T235959Z".to_owned())
    );
}

#[test]
fn presign_put_produces_deterministic_aws_sigv4_query() {
    let params = PresignRequestUnixParams {
        method: SigV4Method::Put,
        endpoint_base_url: "https://oss.example.com",
        bucket: "media-bucket",
        object_key: "sessions/sess-100/highlights/hl-0001.mp4",
        region: "auto",
        access_key_id: AWS_AK,
        secret_access_key: AWS_SK,
        session_token: None,
        addressing_style: S3AddressingStyle::Auto,
        content_type: Some("video/mp4"),
        extra_headers: &[],
        extra_query_params: &[],
        expires_in_secs: 900,
        now_unix_secs: EpochSecs::from_secs(1_709_251_199),
    };

    let dbg = format!("{params:?}");
    assert!(!dbg.contains(AWS_SK));
    assert!(!dbg.contains(AWS_AK));

    let url1 = presign_url_unix(&params).unwrap();
    let url2 = presign_url_unix(&params).unwrap();
    assert_eq!(url1, url2);

    let raw = url1.expose_url();
    assert!(raw.starts_with(
        "https://oss.example.com/media-bucket/sessions/sess-100/highlights/hl-0001.mp4?"
    ));
    assert!(raw.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
    assert!(
        raw.contains("X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20240229%2Fauto%2Fs3%2Faws4_request")
    );
    assert!(raw.contains("X-Amz-Date=20240229T235959Z"));
    assert!(raw.contains("X-Amz-Expires=900"));
    assert!(raw.contains("X-Amz-SignedHeaders=content-type%3Bhost"));

    let sig = raw
        .split("X-Amz-Signature=")
        .nth(1)
        .expect("signature parameter present");
    assert_eq!(sig.len(), 64);
    assert!(sig.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
}

#[test]
fn presign_put_handles_r2_auto_path_style_and_validation_errors() {
    let fixed_ts = EpochSecs::from_secs(1_709_251_199);

    let prefixed = presign_url_unix(&PresignRequestUnixParams {
        method: SigV4Method::Put,
        endpoint_base_url: "https://acct.r2.cloudflarestorage.com/media-bucket",
        bucket: "media-bucket",
        object_key: "sessions/s1/highlights/hl-0001.jpg",
        region: "auto",
        access_key_id: "AKIA_TEST",
        secret_access_key: "SECRET_TEST",
        session_token: None,
        addressing_style: S3AddressingStyle::Auto,
        content_type: Some("image/jpeg"),
        extra_headers: &[],
        extra_query_params: &[],
        expires_in_secs: 900,
        now_unix_secs: fixed_ts,
    })
    .unwrap();
    assert!(prefixed.expose_url().starts_with(
        "https://acct.r2.cloudflarestorage.com/media-bucket/sessions/s1/highlights/hl-0001.jpg?"
    ));

    let bare_r2 = presign_url_unix(&PresignRequestUnixParams {
        method: SigV4Method::Put,
        endpoint_base_url: "https://acct.r2.cloudflarestorage.com",
        bucket: "media-bucket",
        object_key: "sessions/s1/highlights/hl-0001.jpg",
        region: "auto",
        access_key_id: "AKIA_TEST",
        secret_access_key: "SECRET_TEST",
        session_token: None,
        addressing_style: S3AddressingStyle::Auto,
        content_type: Some("image/jpeg"),
        extra_headers: &[],
        extra_query_params: &[],
        expires_in_secs: 900,
        now_unix_secs: fixed_ts,
    })
    .unwrap();
    assert_eq!(prefixed, bare_r2);

    assert!(matches!(
        presign_url_unix(&PresignRequestUnixParams {
            method: SigV4Method::Put,
            endpoint_base_url: "https://oss.example.com",
            bucket: "b",
            object_key: "k",
            region: "auto",
            access_key_id: "",
            secret_access_key: "secret",
            session_token: None,
            addressing_style: S3AddressingStyle::Auto,
            content_type: Some("application/octet-stream"),
            extra_headers: &[],
            extra_query_params: &[],
            expires_in_secs: 60,
            now_unix_secs: fixed_ts,
        }),
        Err(PresignError::InvalidConfig(_))
    ));

    assert!(matches!(
        presign_url_unix(&PresignRequestUnixParams {
            method: SigV4Method::Put,
            endpoint_base_url: "https://oss.example.com",
            bucket: "b",
            object_key: "k",
            region: "auto",
            access_key_id: "ak",
            secret_access_key: "secret",
            session_token: None,
            addressing_style: S3AddressingStyle::Auto,
            content_type: Some("application/octet-stream"),
            extra_headers: &[],
            extra_query_params: &[],
            expires_in_secs: 0,
            now_unix_secs: fixed_ts,
        }),
        Err(PresignError::BadRequest(_))
    ));

    assert!(matches!(
        presign_url_unix(&PresignRequestUnixParams {
            method: SigV4Method::Put,
            endpoint_base_url: "https://oss.example.com",
            bucket: "b",
            object_key: "k",
            region: "auto",
            access_key_id: "ak",
            secret_access_key: "secret",
            session_token: None,
            addressing_style: S3AddressingStyle::Auto,
            content_type: Some("application/octet-stream"),
            extra_headers: &[],
            extra_query_params: &[],
            expires_in_secs: MAX_PRESIGN_EXPIRES_SECS + 1,
            now_unix_secs: fixed_ts,
        }),
        Err(PresignError::BadRequest(_))
    ));
}

#[test]
fn aws_official_sigv4_presigned_get_vector() {
    // AWS S3 API Reference: "Example: GET Object" (Query Parameters Authentication)
    let presigned = presign_url_unix(&PresignRequestUnixParams {
        method: SigV4Method::Get,
        endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
        bucket: "examplebucket",
        object_key: "test.txt",
        region: "us-east-1",
        access_key_id: AWS_AK,
        secret_access_key: AWS_SK,
        session_token: None,
        addressing_style: S3AddressingStyle::Auto,
        content_type: None,
        extra_headers: &[],
        extra_query_params: &[],
        expires_in_secs: 86_400,
        now_unix_secs: AWS_2013_05_24_TS,
    })
    .unwrap();

    let expected = "https://examplebucket.s3.amazonaws.com/test.txt\
        ?X-Amz-Algorithm=AWS4-HMAC-SHA256\
        &X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request\
        &X-Amz-Date=20130524T000000Z\
        &X-Amz-Expires=86400\
        &X-Amz-SignedHeaders=host\
        &X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404";
    assert_eq!(presigned.expose_url(), expected);
}

#[test]
fn aws_official_sigv4_header_signed_get_put_and_bucket_vectors() {
    // 1. AWS Official Example: GET Object with Range header
    let get_signed = sign_headers_unix(&SignHeadersUnixParams {
        method: SigV4Method::Get,
        endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
        bucket: "examplebucket",
        target: SigV4Target::Object("test.txt"),
        region: "us-east-1",
        access_key_id: AWS_AK,
        secret_access_key: AWS_SK,
        session_token: None,
        addressing_style: S3AddressingStyle::VirtualHosted,
        query_params: &[],
        extra_headers: &[("Range", "bytes=0-9")],
        payload: SigV4Payload::Empty,
        now_unix_secs: AWS_2013_05_24_TS,
    })
    .unwrap();
    assert_eq!(
        get_signed.signature(),
        "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    );
    assert_eq!(
        get_signed.signed_headers(),
        "host;range;x-amz-content-sha256;x-amz-date"
    );

    // 2. AWS Official Example: PUT Object with `$` in key, payload hash, Date & storage-class
    let put_signed = sign_headers_unix(&SignHeadersUnixParams {
        method: SigV4Method::Put,
        endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
        bucket: "examplebucket",
        target: SigV4Target::Object("test$file.text"),
        region: "us-east-1",
        access_key_id: AWS_AK,
        secret_access_key: AWS_SK,
        session_token: None,
        addressing_style: S3AddressingStyle::VirtualHosted,
        query_params: &[],
        extra_headers: &[
            ("Date", "Fri, 24 May 2013 00:00:00 GMT"),
            ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
        ],
        payload: SigV4Payload::Bytes(b"Welcome to Amazon S3."),
        now_unix_secs: AWS_2013_05_24_TS,
    })
    .unwrap();
    assert_eq!(
        put_signed.url(),
        "https://examplebucket.s3.amazonaws.com/test%24file.text"
    );
    assert_eq!(
        put_signed.content_sha256(),
        "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
    );
    assert_eq!(
        put_signed.signature(),
        "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
    );

    // 3. AWS Official Example: GET Bucket Lifecycle (`?lifecycle=`)
    let lifecycle_signed = sign_headers_unix(&SignHeadersUnixParams {
        method: SigV4Method::Get,
        endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
        bucket: "examplebucket",
        target: SigV4Target::Bucket,
        region: "us-east-1",
        access_key_id: AWS_AK,
        secret_access_key: AWS_SK,
        session_token: None,
        addressing_style: S3AddressingStyle::VirtualHosted,
        query_params: &[("lifecycle", "")],
        extra_headers: &[],
        payload: SigV4Payload::Empty,
        now_unix_secs: AWS_2013_05_24_TS,
    })
    .unwrap();
    assert_eq!(
        lifecycle_signed.signature(),
        "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"
    );

    // 4. AWS Official Example: GET Bucket List Objects (unsorted query params -> sorted)
    let list_signed = sign_headers_unix(&SignHeadersUnixParams {
        method: SigV4Method::Get,
        endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
        bucket: "examplebucket",
        target: SigV4Target::Bucket,
        region: "us-east-1",
        access_key_id: AWS_AK,
        secret_access_key: AWS_SK,
        session_token: None,
        addressing_style: S3AddressingStyle::VirtualHosted,
        query_params: &[("prefix", "J"), ("max-keys", "2")],
        extra_headers: &[],
        payload: SigV4Payload::Empty,
        now_unix_secs: AWS_2013_05_24_TS,
    })
    .unwrap();
    assert_eq!(
        list_signed.url(),
        "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J"
    );
    assert_eq!(
        list_signed.signature(),
        "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
    );
}

#[test]
fn independent_fixed_vectors_for_put_head_delete_presign_and_header_signing() {
    // Independently derived from AWS SigV4 specification for PUT/HEAD/DELETE.
    let put_pre = presign_url_unix(&PresignRequestUnixParams {
        method: SigV4Method::Put,
        endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
        bucket: "examplebucket",
        object_key: "uploads/obj.bin",
        region: "us-east-1",
        access_key_id: AWS_AK,
        secret_access_key: AWS_SK,
        session_token: None,
        addressing_style: S3AddressingStyle::VirtualHosted,
        content_type: Some("application/octet-stream"),
        extra_headers: &[],
        extra_query_params: &[],
        expires_in_secs: 3600,
        now_unix_secs: AWS_2013_05_24_TS,
    })
    .unwrap();
    assert!(put_pre.expose_url().ends_with(
        "&X-Amz-Signature=992810961879ba32f6dfc195689dbdc255e638010b0f7dacd602d98869717288"
    ));

    let head_pre = presign_url_unix(&PresignRequestUnixParams {
        method: SigV4Method::Head,
        endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
        bucket: "examplebucket",
        object_key: "test.txt",
        region: "us-east-1",
        access_key_id: AWS_AK,
        secret_access_key: AWS_SK,
        session_token: None,
        addressing_style: S3AddressingStyle::VirtualHosted,
        content_type: None,
        extra_headers: &[],
        extra_query_params: &[],
        expires_in_secs: 600,
        now_unix_secs: AWS_2013_05_24_TS,
    })
    .unwrap();
    assert!(head_pre.expose_url().ends_with(
        "&X-Amz-Signature=d6b38836ffa0eb3625223a858e5771c59ce17ae835d106fa4ce3650c96504df0"
    ));

    let del_pre = presign_url_unix(&PresignRequestUnixParams {
        method: SigV4Method::Delete,
        endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
        bucket: "examplebucket",
        object_key: "test.txt",
        region: "us-east-1",
        access_key_id: AWS_AK,
        secret_access_key: AWS_SK,
        session_token: None,
        addressing_style: S3AddressingStyle::VirtualHosted,
        content_type: None,
        extra_headers: &[],
        extra_query_params: &[],
        expires_in_secs: 300,
        now_unix_secs: AWS_2013_05_24_TS,
    })
    .unwrap();
    assert!(del_pre.expose_url().ends_with(
        "&X-Amz-Signature=1d101a20982ed26de656b49384a6346ec323d0e26924b2bf56f2a636c5ea20d7"
    ));

    let head_hdr = sign_headers_unix(&SignHeadersUnixParams {
        method: SigV4Method::Head,
        endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
        bucket: "examplebucket",
        target: SigV4Target::Object("test.txt"),
        region: "us-east-1",
        access_key_id: AWS_AK,
        secret_access_key: AWS_SK,
        session_token: None,
        addressing_style: S3AddressingStyle::VirtualHosted,
        query_params: &[],
        extra_headers: &[],
        payload: SigV4Payload::Empty,
        now_unix_secs: AWS_2013_05_24_TS,
    })
    .unwrap();
    assert_eq!(
        head_hdr.signature(),
        "69463d8f0bf59cfd12d6fc9f45cd84a5323d7bf3c5bd316736a2f8e50c8959a7"
    );

    let del_hdr = sign_headers_unix(&SignHeadersUnixParams {
        method: SigV4Method::Delete,
        endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
        bucket: "examplebucket",
        target: SigV4Target::Object("test.txt"),
        region: "us-east-1",
        access_key_id: AWS_AK,
        secret_access_key: AWS_SK,
        session_token: None,
        addressing_style: S3AddressingStyle::VirtualHosted,
        query_params: &[],
        extra_headers: &[],
        payload: SigV4Payload::Empty,
        now_unix_secs: AWS_2013_05_24_TS,
    })
    .unwrap();
    assert_eq!(
        del_hdr.signature(),
        "6c438fd8462d72c52c853c21024341c13138927b9fa4d2863a4f639bc99f25fe"
    );
}

#[test]
fn object_key_and_content_addressed_key_validate_strictly() {
    let abc_hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let digest = Sha256Digest::of_bytes(b"abc");
    assert_eq!(digest.to_hex(), abc_hex);
    assert_eq!(Sha256Digest::from_hex(abc_hex).unwrap(), digest);

    let key = content_addressed_key("blobs/v1", abc_hex).unwrap();
    assert_eq!(key.as_str(), format!("blobs/v1/ba/78/{abc_hex}"));
    assert_eq!(key.content_addressed_digest().unwrap(), digest);

    let unprefixed = content_addressed_key("", abc_hex).unwrap();
    assert_eq!(unprefixed.as_str(), format!("ba/78/{abc_hex}"));
    assert_eq!(unprefixed.content_addressed_digest().unwrap(), digest);

    // Reject uppercase hex, bad shard, traversal, empty, leading/trailing slash, dotfiles
    assert!(Sha256Digest::from_hex(&abc_hex.to_ascii_uppercase()).is_err());
    assert!(content_addressed_key("../escape", abc_hex).is_err());
    assert!(content_addressed_key("/leading", abc_hex).is_err());
    assert!(content_addressed_key("trailing/", abc_hex).is_err());

    for bad_key in [
        "",
        "/",
        "/abs/path",
        "trailing/",
        "a//b",
        ".",
        "..",
        "../etc/passwd",
        "a/../b",
        "a/./b",
        "a\\b",
        ".hidden",
        "dir/.svrkit-tmp-1.tmp",
        "has space/file",
        "ctrl\nchar",
        "has?query",
        "has#frag",
    ] {
        assert!(
            ObjectKey::parse(bad_key).is_err(),
            "expected ObjectKey::parse to reject `{bad_key}`"
        );
    }

    // Mismatched shard prefix rejected by `content_addressed_digest`
    let bad_shard = ObjectKey::parse(&format!("ff/00/{abc_hex}")).unwrap();
    assert!(bad_shard.content_addressed_digest().is_err());
}

#[test]
fn byte_range_and_content_range_enforce_strict_bounds() {
    let r = ByteRange::try_new(10, 19).unwrap();
    assert_eq!(r.len(), 10);
    assert_eq!(r.to_http_header(), "bytes=10-19");
    assert_eq!(r.validate_max_bytes(10).unwrap(), 10);
    assert!(matches!(
        r.validate_max_bytes(9),
        Err(RangeError::ExceedsMaxBytes {
            len: 10,
            max_bytes: 9
        })
    ));

    assert_eq!(ByteRange::from_offset_len(10, 10).unwrap(), r);
    assert!(matches!(
        ByteRange::from_offset_len(0, 0),
        Err(RangeError::Empty)
    ));
    assert!(matches!(
        ByteRange::try_new(20, 10),
        Err(RangeError::Inverted {
            start: 20,
            end_inclusive: 10
        })
    ));
    assert!(matches!(
        ByteRange::try_new(0, u64::MAX),
        Err(RangeError::Overflow)
    ));
    assert!(matches!(
        ByteRange::from_offset_len(u64::MAX, 2),
        Err(RangeError::Overflow)
    ));

    assert_eq!(
        parse_content_range("bytes 2-5/10").unwrap(),
        ContentRange::Bytes {
            start: 2,
            end_inclusive: 5,
            total_len: 10
        }
    );
    assert_eq!(
        parse_content_range("bytes */10").unwrap(),
        ContentRange::Unsatisfied { total_len: 10 }
    );
    for bad in [
        "items 0-1/10",
        "bytes 0-1/*",
        "bytes 5-2/10",
        "bytes 0-10/10",
        "bytes 0-1",
        "bytes -5/10",
        "bytes 0-1/abc",
    ] {
        assert!(
            parse_content_range(bad).is_err(),
            "expected parse_content_range to reject `{bad}`"
        );
    }
}

#[test]
fn debug_and_errors_redact_secrets_signatures_and_sensitive_urls() {
    let secret = "SUPER_SECRET_KEY_VALUE_999";
    let token = "SECRET_SESSION_TOKEN_888";
    let ak = "AKIA_SENSITIVE_ACCESS_KEY";

    let bad_endpoint_params = PresignRequestUnixParams {
        method: SigV4Method::Put,
        endpoint_base_url: "https://user:pass@evil.example.com?leak=1",
        bucket: "b",
        object_key: "k",
        region: "us-east-1",
        access_key_id: ak,
        secret_access_key: secret,
        session_token: Some(token),
        addressing_style: S3AddressingStyle::Auto,
        content_type: Some("application/octet-stream"),
        extra_headers: &[],
        extra_query_params: &[],
        expires_in_secs: 60,
        now_unix_secs: AWS_2013_05_24_TS,
    };
    let dbg = format!("{bad_endpoint_params:?}");
    assert!(!dbg.contains(secret));
    assert!(!dbg.contains(token));
    assert!(!dbg.contains(ak));
    assert!(!dbg.contains("pass"));
    assert!(!dbg.contains("leak=1"));

    let err = presign_url_unix(&bad_endpoint_params).unwrap_err();
    let err_str = format!("{err} | {err:?}");
    assert!(!err_str.contains("pass"));
    assert!(!err_str.contains("leak=1"));
    assert!(!err_str.contains(secret));
    assert!(!err_str.contains(token));

    let req_params = PresignRequestUnixParams {
        method: SigV4Method::Get,
        endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
        bucket: "examplebucket",
        object_key: "test.txt",
        region: "us-east-1",
        access_key_id: ak,
        secret_access_key: secret,
        session_token: Some(token),
        addressing_style: S3AddressingStyle::Auto,
        content_type: None,
        extra_headers: &[],
        extra_query_params: &[],
        expires_in_secs: 60,
        now_unix_secs: AWS_2013_05_24_TS,
    };
    let req_dbg = format!("{req_params:?}");
    assert!(!req_dbg.contains(secret));
    assert!(!req_dbg.contains(token));
    assert!(!req_dbg.contains(ak));

    let presigned = presign_url_unix(&req_params).unwrap();
    let p_dbg = format!("{presigned:?}");
    let p_disp = format!("{presigned}");
    for text in [&p_dbg, &p_disp] {
        assert!(!text.contains(ak));
        assert!(!text.contains(token));
        assert!(!text.contains("X-Amz-Signature="));
        assert!(text.contains("[REDACTED]"));
    }

    let signed = sign_headers_unix(&SignHeadersUnixParams {
        method: SigV4Method::Head,
        endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
        bucket: "examplebucket",
        target: SigV4Target::Object("test.txt"),
        region: "us-east-1",
        access_key_id: ak,
        secret_access_key: secret,
        session_token: Some(token),
        addressing_style: S3AddressingStyle::VirtualHosted,
        query_params: &[("versionId", "secret-ver")],
        extra_headers: &[],
        payload: SigV4Payload::Empty,
        now_unix_secs: AWS_2013_05_24_TS,
    })
    .unwrap();
    let s_dbg = format!("{signed:?}");
    assert!(!s_dbg.contains(signed.signature()));
    assert!(!s_dbg.contains(ak));
    assert!(!s_dbg.contains(token));
    assert!(!s_dbg.contains("secret-ver"));
}

#[test]
fn sigv4_rejects_path_traversal_header_injection_and_bad_endpoints() {
    for bad_key in [
        "", "/a", "a/", "a//b", "../a", "a/../b", "a/./b", "a\\b", "a?x=1", "a#frag",
    ] {
        let res = presign_url_unix(&PresignRequestUnixParams {
            method: SigV4Method::Get,
            endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
            bucket: "examplebucket",
            object_key: bad_key,
            region: "us-east-1",
            access_key_id: AWS_AK,
            secret_access_key: AWS_SK,
            session_token: None,
            addressing_style: S3AddressingStyle::Auto,
            content_type: None,
            extra_headers: &[],
            extra_query_params: &[],
            expires_in_secs: 60,
            now_unix_secs: AWS_2013_05_24_TS,
        });
        assert!(res.is_err(), "must reject bad key `{bad_key}`");
    }

    // Header injection CR/LF rejected
    let inj = sign_headers_unix(&SignHeadersUnixParams {
        method: SigV4Method::Put,
        endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
        bucket: "examplebucket",
        target: SigV4Target::Object("ok.bin"),
        region: "us-east-1",
        access_key_id: AWS_AK,
        secret_access_key: AWS_SK,
        session_token: None,
        addressing_style: S3AddressingStyle::VirtualHosted,
        query_params: &[],
        extra_headers: &[("x-custom", "good\r\nEvil: injected")],
        payload: SigV4Payload::Empty,
        now_unix_secs: AWS_2013_05_24_TS,
    });
    assert!(inj.is_err());

    // Bad endpoints rejected
    for bad_url in [
        "ftp://example.com",
        "https://user:pass@example.com",
        "https://example.com?foo=bar",
        "https://example.com#frag",
        "https://example.com/a/../b",
        "https://example.com:0",
        "https://example.com:99999",
        "https://",
    ] {
        assert!(
            sigv4::parse_endpoint_url(bad_url).is_err(),
            "must reject endpoint `{bad_url}`"
        );
    }
}

#[test]
fn presign_preserves_encoded_query_sort_duplicate_headers_and_session_token() {
    // AWS SigV4 requires sorting query params AFTER percent-encoding:
    // "a/b" -> "a%2Fb" ('%'=0x25) sorts before "a-b" ('-'=0x2D),
    // whereas pre-encoding ASCII sort would place "a-b" before "a/b".
    let url = presign_url_unix(&PresignRequestUnixParams {
        method: SigV4Method::Get,
        endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
        bucket: "examplebucket",
        object_key: "test.txt",
        region: "us-east-1",
        access_key_id: AWS_AK,
        secret_access_key: AWS_SK,
        session_token: Some("oej5cie4uctureturdtuc5dctd"),
        addressing_style: S3AddressingStyle::Auto,
        content_type: None,
        extra_headers: &[("X-Custom", "  a\t b "), ("x-custom", "c")],
        extra_query_params: &[("a-b", "1"), ("a/b", "2"), ("dup", "z"), ("dup", "a")],
        expires_in_secs: 86_400,
        now_unix_secs: AWS_2013_05_24_TS,
    })
    .unwrap();
    let raw = url.expose_url();
    let pos_encoded_slash = raw.find("a%2Fb=2").expect("a%2Fb present");
    let pos_hyphen = raw.find("a-b=1").expect("a-b present");
    assert!(
        pos_encoded_slash < pos_hyphen,
        "query params must sort after RFC 3986 encoding: {raw}"
    );
    assert!(raw.contains("dup=a&dup=z"));
    assert!(raw.contains("X-Amz-Security-Token=oej5cie4uctureturdtuc5dctd"));
    assert!(raw.contains("X-Amz-SignedHeaders=host%3Bx-custom"));

    // Verify AWS reference session-token presigned GET vector matches byte-for-byte.
    let tok_url = presign_url_unix(&PresignRequestUnixParams {
        method: SigV4Method::Get,
        endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
        bucket: "examplebucket",
        object_key: "test.txt",
        region: "us-east-1",
        access_key_id: AWS_AK,
        secret_access_key: AWS_SK,
        session_token: Some("oej5cie4uctureturdtuc5dctd"),
        addressing_style: S3AddressingStyle::Auto,
        content_type: None,
        extra_headers: &[],
        extra_query_params: &[],
        expires_in_secs: 86_400,
        now_unix_secs: AWS_2013_05_24_TS,
    })
    .unwrap();
    assert_eq!(
        tok_url.expose_url(),
        "https://examplebucket.s3.amazonaws.com/test.txt\
        ?X-Amz-Algorithm=AWS4-HMAC-SHA256\
        &X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request\
        &X-Amz-Date=20130524T000000Z\
        &X-Amz-Expires=86400\
        &X-Amz-Security-Token=oej5cie4uctureturdtuc5dctd\
        &X-Amz-SignedHeaders=host\
        &X-Amz-Signature=bf77b83a7135594046c90a7e7e10cf1a4c8f8ecc1d541d0f42bea6b7670870c7"
    );
}

#[test]
fn auto_addressing_regression_minio_loopback_aws_and_r2() {
    let presign = |endpoint: &str, bucket: &str| {
        presign_url_unix(&PresignRequestUnixParams {
            method: SigV4Method::Get,
            endpoint_base_url: endpoint,
            bucket,
            object_key: "blobs/item.bin",
            region: "us-east-1",
            access_key_id: AWS_AK,
            secret_access_key: AWS_SK,
            session_token: None,
            addressing_style: S3AddressingStyle::Auto,
            content_type: None,
            extra_headers: &[],
            extra_query_params: &[],
            expires_in_secs: 300,
            now_unix_secs: AWS_2013_05_24_TS,
        })
        .expect("presign")
        .into_url()
    };

    assert!(
        presign("https://minio.internal:9000", "uploads")
            .starts_with("https://minio.internal:9000/uploads/blobs/item.bin?")
    );
    assert!(
        presign("http://127.0.0.1:9000", "uploads")
            .starts_with("http://127.0.0.1:9000/uploads/blobs/item.bin?")
    );
    assert!(
        presign("https://uploads.s3.us-east-1.amazonaws.com", "uploads")
            .starts_with("https://uploads.s3.us-east-1.amazonaws.com/blobs/item.bin?")
    );
    assert!(
        presign("https://s3.us-east-1.amazonaws.com", "uploads")
            .starts_with("https://s3.us-east-1.amazonaws.com/uploads/blobs/item.bin?")
    );
    assert!(
        presign("https://acct.r2.cloudflarestorage.com", "uploads")
            .starts_with("https://acct.r2.cloudflarestorage.com/uploads/blobs/item.bin?")
    );
    assert!(
        presign("https://uploads.acct.r2.cloudflarestorage.com", "uploads")
            .starts_with("https://uploads.acct.r2.cloudflarestorage.com/blobs/item.bin?")
    );
}

#[cfg(any(feature = "local-fs", feature = "s3"))]
#[test]
fn storage_error_into_application_error_preserves_phase_retry_snapshot() {
    use svrkit_core::{ApplicationError, CommitPhase, RetryClass, SafeDiagnosticError as _};

    let redirect: ApplicationError = StorageError::UnexpectedRedirect { status: 302 }.into();
    assert_eq!(
        redirect.retry_class(CommitPhase::BeforeCommit),
        RetryClass::Permanent
    );
    assert_eq!(
        redirect.retry_class(CommitPhase::DuringCommit),
        RetryClass::Permanent
    );

    let bad_403: ApplicationError = StorageError::HttpStatus {
        status: 403,
        code: Some("AccessDenied".to_owned()),
    }
    .into();
    assert_eq!(
        bad_403.retry_class(CommitPhase::BeforeCommit),
        RetryClass::Permanent
    );

    let cancelled: ApplicationError = StorageError::Cancelled.into();
    assert_eq!(
        cancelled.retry_class(CommitPhase::BeforeCommit),
        RetryClass::Permanent
    );

    let status_503: ApplicationError = StorageError::HttpStatus {
        status: 503,
        code: None,
    }
    .into();
    assert_eq!(
        status_503.retry_class(CommitPhase::BeforeCommit),
        RetryClass::Transient
    );

    let status_504: ApplicationError = StorageError::HttpStatus {
        status: 504,
        code: None,
    }
    .into();
    assert_eq!(
        status_504.retry_class(CommitPhase::BeforeCommit),
        RetryClass::Transient
    );
    assert_eq!(
        status_504.retry_class(CommitPhase::DuringCommit),
        RetryClass::UnknownOutcome
    );
}

#[test]
fn object_key_error_converts_to_invalid_object_key_application_error() {
    use svrkit_core::{ApplicationError, ErrorKind};

    let err = ObjectKey::parse("../bad").expect_err("traversal must fail");
    let app_err: ApplicationError = err.into();
    assert_eq!(app_err.kind(), ErrorKind::BadRequest);
    assert_eq!(app_err.code(), "INVALID_OBJECT_KEY");

    let prefix_err = ObjectPrefix::parse("/leading").expect_err("leading slash must fail");
    let prefix_app: ApplicationError = prefix_err.into();
    assert_eq!(prefix_app.kind(), ErrorKind::BadRequest);
    assert_eq!(prefix_app.code(), "INVALID_OBJECT_KEY");
}

#[cfg(feature = "local-fs")]
#[test]
fn local_fs_io_error_preserves_two_phase_retry_classification() {
    use std::io;
    use svrkit_core::{ApplicationError, CommitPhase, RetryClass, SafeDiagnosticError as _};

    let denied_io = io::Error::new(io::ErrorKind::PermissionDenied, "eacces");
    let denied_storage = StorageError::io("open object", &denied_io);
    assert_eq!(
        denied_storage.retry_class(CommitPhase::BeforeCommit),
        RetryClass::Permanent
    );
    assert_eq!(
        denied_storage.retry_class(CommitPhase::DuringCommit),
        RetryClass::Permanent
    );
    let denied_app: ApplicationError = denied_storage.into();
    assert_eq!(
        denied_app.retry_class(CommitPhase::BeforeCommit),
        RetryClass::Permanent
    );
    assert_eq!(
        denied_app.retry_class(CommitPhase::DuringCommit),
        RetryClass::Permanent
    );

    let reset_io = io::Error::new(io::ErrorKind::ConnectionReset, "reset");
    let reset_storage = StorageError::io("read object", &reset_io);
    assert_eq!(
        reset_storage.retry_class(CommitPhase::BeforeCommit),
        RetryClass::Transient
    );
    assert_eq!(
        reset_storage.retry_class(CommitPhase::DuringCommit),
        RetryClass::UnknownOutcome
    );
    let reset_app: ApplicationError = reset_storage.into();
    assert_eq!(
        reset_app.retry_class(CommitPhase::BeforeCommit),
        RetryClass::Transient
    );
    assert_eq!(
        reset_app.retry_class(CommitPhase::DuringCommit),
        RetryClass::UnknownOutcome
    );

    // LocalFsStorage::new rejects empty root_dir via unified ValidateConfig.
    let empty_cfg = LocalFsConfig::new("");
    assert!(matches!(
        LocalFsStorage::new(empty_cfg),
        Err(StorageError::InvalidConfig(_))
    ));
}

#[cfg(feature = "s3")]
#[test]
fn s3_transport_error_preserves_two_phase_retry_classification() {
    use crate::providers::s3::config::map_transport_error;
    use svrkit_core::{ApplicationError, CommitPhase, RetryClass, SafeDiagnosticError as _};
    use svrkit_http_client::{TransportError, TransportFailureKind};

    for perm in [
        TransportError::OutboundPolicyDenied {
            reason: "host not allowed",
        },
        TransportError::Transport {
            kind: TransportFailureKind::Redirect,
        },
        TransportError::Transport {
            kind: TransportFailureKind::Decode,
        },
        TransportError::Transport {
            kind: TransportFailureKind::Request,
        },
    ] {
        let storage_err = map_transport_error(perm);
        assert_eq!(
            storage_err.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
        assert_eq!(
            storage_err.retry_class(CommitPhase::DuringCommit),
            RetryClass::Permanent
        );
        let app_err: ApplicationError = storage_err.into();
        assert_eq!(
            app_err.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
        assert_eq!(
            app_err.retry_class(CommitPhase::DuringCommit),
            RetryClass::Permanent
        );
    }

    let body_err = map_transport_error(TransportError::Transport {
        kind: TransportFailureKind::Body,
    });
    assert_eq!(
        body_err.retry_class(CommitPhase::BeforeCommit),
        RetryClass::Transient
    );
    assert_eq!(
        body_err.retry_class(CommitPhase::DuringCommit),
        RetryClass::UnknownOutcome
    );
    let body_app: ApplicationError = body_err.into();
    assert_eq!(
        body_app.retry_class(CommitPhase::BeforeCommit),
        RetryClass::Transient
    );
    assert_eq!(
        body_app.retry_class(CommitPhase::DuringCommit),
        RetryClass::UnknownOutcome
    );
}
