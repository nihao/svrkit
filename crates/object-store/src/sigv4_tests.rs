use super::*;

#[test]
fn pure_utc_timestamp_formatting_matches_epoch_leap_years_and_year_9999() {
    assert!(format_amz_timestamps_unix(EpochSecs::from_secs(-1)).is_err());
    assert!(format_amz_timestamps_unix(EpochSecs::from_secs(MAX_SIGV4_UNIX_SECS + 1)).is_err());
    assert_eq!(
        format_amz_timestamps_unix(EpochSecs::ZERO).unwrap(),
        ("19700101".into(), "19700101T000000Z".into())
    );
    assert_eq!(
        format_amz_timestamps_unix(EpochSecs::from_secs(951_782_400)).unwrap(),
        ("20000229".into(), "20000229T000000Z".into())
    );
    assert_eq!(
        format_amz_timestamps_unix(EpochSecs::from_secs(1_709_251_199)).unwrap(),
        ("20240229".into(), "20240229T235959Z".into())
    );
    assert_eq!(
        format_amz_timestamps_unix(EpochSecs::from_secs(1_677_628_800)).unwrap(),
        ("20230301".into(), "20230301T000000Z".into())
    );
    assert_eq!(
        format_amz_timestamps_unix(EpochSecs::from_secs(MAX_SIGV4_UNIX_SECS)).unwrap(),
        ("99991231".into(), "99991231T235959Z".into())
    );
}

#[test]
fn service_parameterized_sigv4_signs_distinct_services() {
    let params = SignHeadersUnixParams {
        method: SigV4Method::Get,
        endpoint_base_url: "https://s3.us-east-1.amazonaws.com",
        bucket: "demo-bucket",
        target: SigV4Target::Object("dir/file.txt"),
        region: "us-east-1",
        access_key_id: "AKIAIOSFODNN7EXAMPLE",
        secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        session_token: None,
        addressing_style: S3AddressingStyle::PathStyle,
        query_params: &[],
        extra_headers: &[],
        payload: SigV4Payload::Empty,
        now_unix_secs: EpochSecs::from_secs(1_700_000_000),
    };
    let s3 = sign_headers_unix(&params).expect("s3 sign");
    let custom = sign_headers_unix_for_service("sts", &params).expect("sts sign");
    assert!(s3.authorization().contains("/us-east-1/s3/aws4_request"));
    assert!(
        custom
            .authorization()
            .contains("/us-east-1/sts/aws4_request")
    );
    assert_ne!(s3.signature(), custom.signature());
}

#[test]
fn auto_addressing_style_preserves_bucket_for_minio_loopback_and_custom_endpoints() {
    let sign_url = |endpoint: &str, bucket: &str, style: S3AddressingStyle| {
        sign_headers_unix(&SignHeadersUnixParams {
            method: SigV4Method::Get,
            endpoint_base_url: endpoint,
            bucket,
            target: SigV4Target::Object("dir/file.bin"),
            region: "us-east-1",
            access_key_id: "AKIAIOSFODNN7EXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            session_token: None,
            addressing_style: style,
            query_params: &[],
            extra_headers: &[],
            payload: SigV4Payload::Empty,
            now_unix_secs: EpochSecs::from_secs(1_700_000_000),
        })
        .expect("sign headers")
        .url()
        .to_owned()
    };

    // MinIO with custom port must NEVER drop /{bucket} (even if bucket == "minio").
    assert_eq!(
        sign_url(
            "https://minio.internal:9000",
            "artifacts",
            S3AddressingStyle::Auto
        ),
        "https://minio.internal:9000/artifacts/dir/file.bin"
    );
    assert_eq!(
        sign_url(
            "https://minio.internal:9000",
            "minio",
            S3AddressingStyle::Auto
        ),
        "https://minio.internal:9000/minio/dir/file.bin"
    );

    // IPv4, IPv6, and localhost must ALWAYS use path-style.
    assert_eq!(
        sign_url("http://127.0.0.1:9000", "demo", S3AddressingStyle::Auto),
        "http://127.0.0.1:9000/demo/dir/file.bin"
    );
    assert_eq!(
        sign_url("http://[::1]:9000", "demo", S3AddressingStyle::Auto),
        "http://[::1]:9000/demo/dir/file.bin"
    );
    assert_eq!(
        sign_url("http://localhost:9000", "demo", S3AddressingStyle::Auto),
        "http://localhost:9000/demo/dir/file.bin"
    );

    // Custom S3-compatible domain without virtual-hosted AWS/R2 host uses path-style in Auto,
    // while explicit VirtualHosted still omits /{bucket}.
    assert_eq!(
        sign_url("https://oss.example.com", "media", S3AddressingStyle::Auto),
        "https://oss.example.com/media/dir/file.bin"
    );
    assert_eq!(
        sign_url(
            "https://oss.example.com",
            "media",
            S3AddressingStyle::VirtualHosted
        ),
        "https://oss.example.com/dir/file.bin"
    );

    // AWS S3: bare endpoint uses path-style; bucket-prefixed virtual-hosted uses host bucket.
    assert_eq!(
        sign_url(
            "https://s3.us-east-1.amazonaws.com",
            "my-bucket",
            S3AddressingStyle::Auto
        ),
        "https://s3.us-east-1.amazonaws.com/my-bucket/dir/file.bin"
    );
    assert_eq!(
        sign_url(
            "https://my-bucket.s3.amazonaws.com",
            "my-bucket",
            S3AddressingStyle::Auto
        ),
        "https://my-bucket.s3.amazonaws.com/dir/file.bin"
    );
    assert_eq!(
        sign_url(
            "https://my-bucket.s3.us-east-1.amazonaws.com",
            "my-bucket",
            S3AddressingStyle::Auto
        ),
        "https://my-bucket.s3.us-east-1.amazonaws.com/dir/file.bin"
    );

    // Cloudflare R2: bare endpoint and bucket-path endpoint use path-style; bucket subdomain
    // uses virtual-hosted.
    assert_eq!(
        sign_url(
            "https://acct123.r2.cloudflarestorage.com",
            "media-bucket",
            S3AddressingStyle::Auto
        ),
        "https://acct123.r2.cloudflarestorage.com/media-bucket/dir/file.bin"
    );
    assert_eq!(
        sign_url(
            "https://acct123.r2.cloudflarestorage.com/media-bucket",
            "media-bucket",
            S3AddressingStyle::Auto
        ),
        "https://acct123.r2.cloudflarestorage.com/media-bucket/dir/file.bin"
    );
    assert_eq!(
        sign_url(
            "https://media-bucket.acct123.r2.cloudflarestorage.com",
            "media-bucket",
            S3AddressingStyle::Auto
        ),
        "https://media-bucket.acct123.r2.cloudflarestorage.com/dir/file.bin"
    );

    // Serde round-trip for S3AddressingStyle.
    #[cfg(feature = "local-fs")]
    {
        let parsed: S3AddressingStyle =
            serde_json::from_str("\"path_style\"").expect("deserialize");
        assert_eq!(parsed, S3AddressingStyle::PathStyle);
        assert_eq!(
            serde_json::to_string(&S3AddressingStyle::VirtualHosted).expect("serialize"),
            "\"virtual_hosted\""
        );
    }
}
