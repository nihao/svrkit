//! Pure, zero-`jiff`, deterministic AWS Signature Version 4 (`AWS4-HMAC-SHA256`) query-string
//! presigning and `Authorization` request header signing parameterized by service name.

use std::collections::BTreeMap;
use std::fmt;

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use svrkit_core::EpochSecs;
use svrkit_core::crypto::{hex_lower, hmac_sha256, sha256_hex};

/// Maximum SigV4 object key length in bytes (`1024` bytes, AWS S3 limit).
const MAX_SIGV4_OBJECT_KEY_LEN: usize = 1024;

/// Maximum supported UNIX timestamp for 4-digit UTC year (`9999-12-31T23:59:59Z`).
pub const MAX_SIGV4_UNIX_SECS: i64 = 253_402_300_799;

/// Errors returned during path/key validation or AWS SigV4 signing.
///
/// Error messages never embed raw secret keys, session tokens, signatures, or full URLs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PresignError {
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    InvalidConfig(String),
}

impl From<PresignError> for svrkit_core::ApplicationError {
    fn from(err: PresignError) -> Self {
        match err {
            PresignError::BadRequest(detail) => {
                Self::bad_request("INVALID_PRESIGN_REQUEST", "Invalid presign request")
                    .with_detail(detail)
            }
            PresignError::InvalidConfig(msg) => {
                Self::internal_with_source(PresignError::InvalidConfig(msg))
            }
        }
    }
}

const AWS_SIGV4_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

const AWS_SIGV4_PATH: &AsciiSet = &AWS_SIGV4_COMPONENT.remove(b'/');

/// Maximum SigV4 query-string presigned URL lifetime (7 days, per AWS S3 specification).
pub const MAX_PRESIGN_EXPIRES_SECS: u64 = 7 * 24 * 60 * 60;

/// SHA-256 hex digest of an empty byte slice (`""`).
pub const EMPTY_PAYLOAD_SHA256_HEX: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Supported HTTP methods for AWS SigV4 presigning and request header signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigV4Method {
    Get,
    Put,
    Head,
    Delete,
}

impl SigV4Method {
    /// Returns the uppercase HTTP method token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Put => "PUT",
            Self::Head => "HEAD",
            Self::Delete => "DELETE",
        }
    }

    /// Converts to the corresponding [`http::Method`].
    #[must_use]
    pub const fn to_http_method(self) -> http::Method {
        match self {
            Self::Get => http::Method::GET,
            Self::Put => http::Method::PUT,
            Self::Head => http::Method::HEAD,
            Self::Delete => http::Method::DELETE,
        }
    }
}

impl fmt::Display for SigV4Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bucket addressing mode for S3-compatible endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum S3AddressingStyle {
    /// Uses virtual-hosted style ONLY when the endpoint host already carries `{bucket}.` on a
    /// standard AWS S3 or Cloudflare R2 virtual-hostable domain (no custom port, IP literal,
    /// `localhost`, or non-empty base path). Uses path-style `/{bucket}/{key}` for MinIO,
    /// IP literals, `localhost`, custom ports, bare AWS/R2 endpoints, and custom S3-compatible
    /// hosts so `/{bucket}` is never silently dropped.
    #[default]
    Auto,
    /// Always includes `/{bucket}` in the canonical request path.
    PathStyle,
    /// Bucket is carried by the endpoint hostname (`https://{bucket}.s3.amazonaws.com`).
    VirtualHosted,
}

/// Target resource for header-signed SigV4 requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigV4Target<'a> {
    /// Bucket-level operation (e.g., `HEAD` bucket readiness probe, `GET /?lifecycle`).
    Bucket,
    /// Object-level operation targeting a non-empty relative key.
    Object(&'a str),
}

/// Payload representation for `x-amz-content-sha256` during SigV4 header signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigV4Payload<'a> {
    /// Empty request body (uses `EMPTY_PAYLOAD_SHA256_HEX`).
    Empty,
    /// Raw request payload bytes hashed with SHA-256.
    Bytes(&'a [u8]),
    /// Precomputed 64-character lowercase SHA-256 hex digest.
    Sha256Hex(&'a str),
    /// Explicit `UNSIGNED-PAYLOAD` marker.
    UnsignedPayload,
}

/// Parameters for generating an AWS SigV4 query-string presigned URL for
/// `GET`, `PUT`, `HEAD`, or `DELETE`.
///
/// [`fmt::Debug`] redacts credentials and session tokens.
#[derive(Clone, Copy)]
pub struct PresignRequestUnixParams<'a> {
    pub method: SigV4Method,
    pub endpoint_base_url: &'a str,
    pub bucket: &'a str,
    pub object_key: &'a str,
    pub region: &'a str,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
    pub session_token: Option<&'a str>,
    pub addressing_style: S3AddressingStyle,
    pub content_type: Option<&'a str>,
    pub extra_headers: &'a [(&'a str, &'a str)],
    pub extra_query_params: &'a [(&'a str, &'a str)],
    pub expires_in_secs: u64,
    pub now_unix_secs: EpochSecs,
}

impl fmt::Debug for PresignRequestUnixParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresignRequestUnixParams")
            .field("method", &self.method)
            .field(
                "endpoint_base_url",
                &redact_endpoint_for_debug(self.endpoint_base_url),
            )
            .field("bucket", &self.bucket)
            .field("object_key", &self.object_key)
            .field("region", &self.region)
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field("session_token", &self.session_token.map(|_| "[REDACTED]"))
            .field("addressing_style", &self.addressing_style)
            .field("content_type", &self.content_type)
            .field("extra_headers_len", &self.extra_headers.len())
            .field("extra_query_params_len", &self.extra_query_params.len())
            .field("expires_in_secs", &self.expires_in_secs)
            .field("now_unix_secs", &self.now_unix_secs)
            .finish()
    }
}

/// Presigned URL wrapper whose [`fmt::Debug`] and [`fmt::Display`] always redact the
/// query string (`X-Amz-Credential`, `X-Amz-Signature`, `X-Amz-Security-Token`).
#[derive(Clone, PartialEq, Eq)]
pub struct PresignedUrl(String);

impl PresignedUrl {
    /// Wraps an already-signed URL string.
    #[must_use]
    pub fn from_signed_url(url: String) -> Self {
        Self(url)
    }

    /// Returns the full live presigned URL including query signature parameters.
    #[must_use]
    pub fn expose_url(&self) -> &str {
        &self.0
    }

    /// Consumes the wrapper and returns the full live presigned URL.
    #[must_use]
    pub fn into_url(self) -> String {
        self.0
    }

    /// Returns a log-safe URL with query parameters replaced by `?[REDACTED]`.
    #[must_use]
    pub fn redacted_url(&self) -> String {
        redact_query_url(&self.0)
    }
}

impl fmt::Debug for PresignedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PresignedUrl")
            .field(&self.redacted_url())
            .finish()
    }
}

impl fmt::Display for PresignedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted_url())
    }
}

/// Parameters for generating AWS SigV4 `Authorization` request headers for
/// `GET`, `PUT`, `HEAD`, or `DELETE`.
///
/// [`fmt::Debug`] redacts credentials and session tokens.
#[derive(Clone, Copy)]
pub struct SignHeadersUnixParams<'a> {
    pub method: SigV4Method,
    pub endpoint_base_url: &'a str,
    pub bucket: &'a str,
    pub target: SigV4Target<'a>,
    pub region: &'a str,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
    pub session_token: Option<&'a str>,
    pub addressing_style: S3AddressingStyle,
    pub query_params: &'a [(&'a str, &'a str)],
    pub extra_headers: &'a [(&'a str, &'a str)],
    pub payload: SigV4Payload<'a>,
    pub now_unix_secs: EpochSecs,
}

impl fmt::Debug for SignHeadersUnixParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignHeadersUnixParams")
            .field("method", &self.method)
            .field(
                "endpoint_base_url",
                &redact_endpoint_for_debug(self.endpoint_base_url),
            )
            .field("bucket", &self.bucket)
            .field("target", &self.target)
            .field("region", &self.region)
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field("session_token", &self.session_token.map(|_| "[REDACTED]"))
            .field("addressing_style", &self.addressing_style)
            .field("query_params_len", &self.query_params.len())
            .field("extra_headers_len", &self.extra_headers.len())
            .field("now_unix_secs", &self.now_unix_secs)
            .finish()
    }
}

/// Output of [`sign_headers_unix`]: target URL and signed HTTP headers ready for transmission.
///
/// [`fmt::Debug`] redacts `authorization`, `signature`, `x-amz-security-token`, and query params.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedRequest {
    method: SigV4Method,
    url: String,
    host: String,
    amz_date: String,
    content_sha256: String,
    signed_headers: String,
    authorization: String,
    signature: String,
    headers: Vec<(String, String)>,
}

impl SignedRequest {
    #[must_use]
    pub const fn method(&self) -> SigV4Method {
        self.method
    }

    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    #[must_use]
    pub fn amz_date(&self) -> &str {
        &self.amz_date
    }

    #[must_use]
    pub fn content_sha256(&self) -> &str {
        &self.content_sha256
    }

    #[must_use]
    pub fn signed_headers(&self) -> &str {
        &self.signed_headers
    }

    #[must_use]
    pub fn authorization(&self) -> &str {
        &self.authorization
    }

    #[must_use]
    pub fn signature(&self) -> &str {
        &self.signature
    }

    #[must_use]
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }
}

impl fmt::Debug for SignedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedRequest")
            .field("method", &self.method)
            .field("url", &redact_query_url(&self.url))
            .field("host", &self.host)
            .field("amz_date", &self.amz_date)
            .field("content_sha256", &self.content_sha256)
            .field("signed_headers", &self.signed_headers)
            .field("authorization", &"[REDACTED]")
            .field("signature", &"[REDACTED]")
            .finish()
    }
}

struct SigV4Context<'a> {
    service: &'a str,
    creds: ValidatedCredentials<'a>,
    parsed: ParsedEndpoint,
    canonical_uri: String,
    date_stamp: String,
    amz_date: String,
    credential_scope: String,
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper consolidating shared SigV4 request validation and canonical URI/scope setup"
)]
fn prepare_sigv4_context<'a>(
    service: &'a str,
    endpoint_base_url: &str,
    bucket: &str,
    target: SigV4Target<'a>,
    region: &'a str,
    access_key_id: &'a str,
    secret_access_key: &'a str,
    session_token: Option<&'a str>,
    addressing_style: S3AddressingStyle,
    now_unix_secs: EpochSecs,
) -> Result<SigV4Context<'a>, PresignError> {
    let service = validate_service_name(service)?;
    let creds = validate_credentials(access_key_id, secret_access_key, session_token, region)?;
    let bucket = validate_bucket_name(bucket)?;
    let validated_target = match target {
        SigV4Target::Bucket => SigV4Target::Bucket,
        SigV4Target::Object(key) => SigV4Target::Object(validate_sigv4_object_key(key)?),
    };
    let parsed = parse_endpoint_url(endpoint_base_url)?;
    let canonical_uri = build_canonical_uri(
        &parsed.host,
        &parsed.base_path,
        bucket,
        validated_target,
        addressing_style,
    );
    let (date_stamp, amz_date) = format_amz_timestamps_unix(now_unix_secs)?;
    let credential_scope = format!("{date_stamp}/{}/{service}/aws4_request", creds.region);
    Ok(SigV4Context {
        service,
        creds,
        parsed,
        canonical_uri,
        date_stamp,
        amz_date,
        credential_scope,
    })
}

fn compute_sigv4_signature(
    ctx: &SigV4Context<'_>,
    method: SigV4Method,
    canonical_query: &str,
    canonical_headers: &str,
    signed_headers: &str,
    payload_hash: &str,
) -> String {
    let canonical_request = format!(
        "{}\n{}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        method.as_str(),
        ctx.canonical_uri
    );
    let hashed_canonical_request = sha256_hex(canonical_request.as_bytes());
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{hashed_canonical_request}",
        ctx.amz_date, ctx.credential_scope
    );
    let signing_key = derive_signing_key(
        ctx.creds.secret_access_key,
        &ctx.date_stamp,
        ctx.creds.region,
        ctx.service,
    );
    hex_lower(&hmac_sha256(&signing_key, string_to_sign.as_bytes()))
}

/// Pure, deterministic AWS Signature Version 4 (`AWS4-HMAC-SHA256`) query-string presigned
/// URL generator for the `"s3"` service.
pub fn presign_url_unix(
    params: &PresignRequestUnixParams<'_>,
) -> Result<PresignedUrl, PresignError> {
    presign_url_unix_for_service("s3", params)
}

/// Service-parameterized AWS Signature Version 4 (`AWS4-HMAC-SHA256`) query-string presigned
/// URL generator (for example `"s3"`, `"sts"`, `"bedrock"`).
pub fn presign_url_unix_for_service(
    service: &str,
    params: &PresignRequestUnixParams<'_>,
) -> Result<PresignedUrl, PresignError> {
    let ctx = prepare_sigv4_context(
        service,
        params.endpoint_base_url,
        params.bucket,
        SigV4Target::Object(params.object_key),
        params.region,
        params.access_key_id,
        params.secret_access_key,
        params.session_token,
        params.addressing_style,
        params.now_unix_secs,
    )?;
    if params.expires_in_secs == 0 || params.expires_in_secs > MAX_PRESIGN_EXPIRES_SECS {
        return Err(PresignError::BadRequest(format!(
            "expires_in_secs must be between 1 and {MAX_PRESIGN_EXPIRES_SECS}"
        )));
    }

    let mut canonical_headers_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    insert_canonical_header(&mut canonical_headers_map, "host", &ctx.parsed.host)?;
    if let Some(content_type) = params.content_type {
        insert_canonical_header(&mut canonical_headers_map, "content-type", content_type)?;
    }
    for &(name, value) in params.extra_headers {
        insert_canonical_header(&mut canonical_headers_map, name, value)?;
    }

    let (canonical_headers, signed_headers) = format_canonical_headers(&canonical_headers_map);

    let credential = format!("{}/{}", ctx.creds.access_key_id, ctx.credential_scope);
    let expires_str = params.expires_in_secs.to_string();
    let mut query_entries: Vec<(&str, &str)> =
        Vec::with_capacity(params.extra_query_params.len() + 6);
    for &(k, v) in params.extra_query_params {
        validate_query_component(k, v)?;
        if k.eq_ignore_ascii_case("X-Amz-Signature")
            || k.eq_ignore_ascii_case("X-Amz-Algorithm")
            || k.eq_ignore_ascii_case("X-Amz-Credential")
            || k.eq_ignore_ascii_case("X-Amz-Date")
            || k.eq_ignore_ascii_case("X-Amz-Expires")
            || k.eq_ignore_ascii_case("X-Amz-SignedHeaders")
            || k.eq_ignore_ascii_case("X-Amz-Security-Token")
        {
            return Err(PresignError::BadRequest(
                "extra_query_params must not override reserved X-Amz-* signing parameters".into(),
            ));
        }
        query_entries.push((k, v));
    }
    query_entries.push(("X-Amz-Algorithm", "AWS4-HMAC-SHA256"));
    query_entries.push(("X-Amz-Credential", &credential));
    query_entries.push(("X-Amz-Date", &ctx.amz_date));
    query_entries.push(("X-Amz-Expires", &expires_str));
    if let Some(token) = ctx.creds.session_token {
        query_entries.push(("X-Amz-Security-Token", token));
    }
    query_entries.push(("X-Amz-SignedHeaders", &signed_headers));

    let canonical_query = build_canonical_query_string(&query_entries);
    let signature = compute_sigv4_signature(
        &ctx,
        params.method,
        &canonical_query,
        &canonical_headers,
        &signed_headers,
        "UNSIGNED-PAYLOAD",
    );

    Ok(PresignedUrl(format!(
        "{}://{}{}?{canonical_query}&X-Amz-Signature={signature}",
        ctx.parsed.scheme, ctx.parsed.host, ctx.canonical_uri
    )))
}

/// Pure, deterministic AWS Signature Version 4 (`AWS4-HMAC-SHA256`) `Authorization` header
/// signer for the `"s3"` service.
pub fn sign_headers_unix(
    params: &SignHeadersUnixParams<'_>,
) -> Result<SignedRequest, PresignError> {
    sign_headers_unix_for_service("s3", params)
}

/// Service-parameterized AWS Signature Version 4 (`AWS4-HMAC-SHA256`) `Authorization` header
/// signer (for example `"s3"`, `"sts"`, `"bedrock"`).
pub fn sign_headers_unix_for_service(
    service: &str,
    params: &SignHeadersUnixParams<'_>,
) -> Result<SignedRequest, PresignError> {
    let ctx = prepare_sigv4_context(
        service,
        params.endpoint_base_url,
        params.bucket,
        params.target,
        params.region,
        params.access_key_id,
        params.secret_access_key,
        params.session_token,
        params.addressing_style,
        params.now_unix_secs,
    )?;

    let content_sha256 = resolve_payload_hash(params.payload)?;

    for &(k, v) in params.query_params {
        validate_query_component(k, v)?;
    }
    let canonical_query = build_canonical_query_string(params.query_params);

    let mut canonical_headers_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    insert_canonical_header(&mut canonical_headers_map, "host", &ctx.parsed.host)?;
    insert_canonical_header(&mut canonical_headers_map, "x-amz-date", &ctx.amz_date)?;
    insert_canonical_header(
        &mut canonical_headers_map,
        "x-amz-content-sha256",
        &content_sha256,
    )?;
    if let Some(token) = ctx.creds.session_token {
        insert_canonical_header(&mut canonical_headers_map, "x-amz-security-token", token)?;
    }
    for &(name, value) in params.extra_headers {
        let lower = name.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "authorization"
                | "host"
                | "x-amz-date"
                | "x-amz-content-sha256"
                | "x-amz-security-token"
        ) {
            return Err(PresignError::BadRequest(
                "extra_headers must not override reserved SigV4 headers".into(),
            ));
        }
        insert_canonical_header(&mut canonical_headers_map, name, value)?;
    }

    let (canonical_headers, signed_headers) = format_canonical_headers(&canonical_headers_map);
    let signature = compute_sigv4_signature(
        &ctx,
        params.method,
        &canonical_query,
        &canonical_headers,
        &signed_headers,
        &content_sha256,
    );
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={signed_headers}, Signature={signature}",
        ctx.creds.access_key_id, ctx.credential_scope
    );

    let mut headers = Vec::with_capacity(canonical_headers_map.len());
    headers.push(("authorization".to_owned(), authorization.clone()));
    for (name, values) in &canonical_headers_map {
        if name == "host" {
            continue;
        }
        headers.push((name.clone(), values.join(",")));
    }

    let url = if canonical_query.is_empty() {
        format!(
            "{}://{}{}",
            ctx.parsed.scheme, ctx.parsed.host, ctx.canonical_uri
        )
    } else {
        format!(
            "{}://{}{}?{canonical_query}",
            ctx.parsed.scheme, ctx.parsed.host, ctx.canonical_uri
        )
    };

    Ok(SignedRequest {
        method: params.method,
        url,
        host: ctx.parsed.host,
        amz_date: ctx.amz_date,
        content_sha256,
        signed_headers,
        authorization,
        signature,
        headers,
    })
}

fn validate_service_name(service: &str) -> Result<&str, PresignError> {
    let trimmed = service.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(PresignError::InvalidConfig(
            "SigV4 service name must be non-empty [A-Za-z0-9_-]".into(),
        ));
    }
    Ok(trimmed)
}

struct ValidatedCredentials<'a> {
    access_key_id: &'a str,
    secret_access_key: &'a str,
    session_token: Option<&'a str>,
    region: &'a str,
}

fn validate_credentials<'a>(
    access_key_id: &'a str,
    secret_access_key: &'a str,
    session_token: Option<&'a str>,
    region: &'a str,
) -> Result<ValidatedCredentials<'a>, PresignError> {
    let ak = access_key_id.trim();
    if ak.is_empty() || secret_access_key.trim().is_empty() {
        return Err(PresignError::InvalidConfig(
            "S3 access key credentials must not be empty".into(),
        ));
    }
    if ak
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'/' || b == b'\\')
    {
        return Err(PresignError::InvalidConfig(
            "S3 access key ID contains forbidden control, whitespace, or slash characters".into(),
        ));
    }
    if secret_access_key
        .bytes()
        .any(|b| b == 0 || b == b'\r' || b == b'\n')
    {
        return Err(PresignError::InvalidConfig(
            "S3 secret access key contains forbidden control characters".into(),
        ));
    }
    if let Some(token) = session_token
        && (token.trim().is_empty()
            || token
                .bytes()
                .any(|b| b < 0x20 || b == 0x7f || b == b'\r' || b == b'\n'))
    {
        return Err(PresignError::InvalidConfig(
            "S3 session token must be non-empty printable ASCII".into(),
        ));
    }
    let reg = region.trim();
    if reg.is_empty()
        || !reg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(PresignError::InvalidConfig(
            "S3 region must be non-empty [A-Za-z0-9_-]".into(),
        ));
    }
    Ok(ValidatedCredentials {
        access_key_id: ak,
        secret_access_key,
        session_token,
        region: reg,
    })
}

fn validate_bucket_name(bucket: &str) -> Result<&str, PresignError> {
    let trimmed = bucket.trim();
    if trimmed.is_empty() || trimmed.len() > 63 || trimmed == "." || trimmed == ".." {
        return Err(PresignError::InvalidConfig(
            "S3 bucket name must be 1..=63 safe ASCII characters".into(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(PresignError::InvalidConfig(
            "S3 bucket name contains forbidden characters".into(),
        ));
    }
    Ok(trimmed)
}

fn validate_sigv4_object_key(key: &str) -> Result<&str, PresignError> {
    if key.is_empty() || key.len() > MAX_SIGV4_OBJECT_KEY_LEN {
        return Err(PresignError::BadRequest(format!(
            "object key must be 1..={MAX_SIGV4_OBJECT_KEY_LEN} bytes"
        )));
    }
    if key.starts_with('/') || key.ends_with('/') {
        return Err(PresignError::BadRequest(
            "object key must not start or end with '/'".into(),
        ));
    }
    if key
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || matches!(b, b'\\' | b'?' | b'#'))
    {
        return Err(PresignError::BadRequest(
            "object key contains forbidden control, backslash, query, or fragment characters"
                .into(),
        ));
    }
    for segment in key.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(PresignError::BadRequest(
                "object key must not contain empty, '.', or '..' path segments".into(),
            ));
        }
    }
    Ok(key)
}

fn resolve_payload_hash(payload: SigV4Payload<'_>) -> Result<String, PresignError> {
    match payload {
        SigV4Payload::Empty => Ok(EMPTY_PAYLOAD_SHA256_HEX.to_owned()),
        SigV4Payload::Bytes(data) => Ok(sha256_hex(data)),
        SigV4Payload::Sha256Hex(hex) => {
            let trimmed = hex.trim();
            if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(PresignError::BadRequest(
                    "SHA-256 hex digest must be exactly 64 hexadecimal characters".into(),
                ));
            }
            Ok(trimmed.to_ascii_lowercase())
        }
        SigV4Payload::UnsignedPayload => Ok("UNSIGNED-PAYLOAD".to_owned()),
    }
}

fn insert_canonical_header(
    map: &mut BTreeMap<String, Vec<String>>,
    name: &str,
    value: &str,
) -> Result<(), PresignError> {
    let normalized_name = name.trim().to_ascii_lowercase();
    if normalized_name.is_empty() || !normalized_name.bytes().all(svrkit_core::is_rfc9110_tchar) {
        return Err(PresignError::BadRequest(
            "HTTP header name is empty or contains invalid token characters".into(),
        ));
    }
    if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return Err(PresignError::BadRequest(
            "HTTP header value contains forbidden control characters".into(),
        ));
    }
    let normalized_value = collapse_header_whitespace(value);
    map.entry(normalized_name)
        .or_default()
        .push(normalized_value);
    Ok(())
}

fn collapse_header_whitespace(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut prev_space = false;
    for ch in value.trim().chars() {
        if ch == ' ' || ch == '\t' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

fn format_canonical_headers(map: &BTreeMap<String, Vec<String>>) -> (String, String) {
    let mut canonical = String::new();
    let mut signed = String::new();
    for (idx, (name, values)) in map.iter().enumerate() {
        if idx > 0 {
            signed.push(';');
        }
        signed.push_str(name);
        canonical.push_str(name);
        canonical.push(':');
        canonical.push_str(&values.join(","));
        canonical.push('\n');
    }
    (canonical, signed)
}

fn validate_query_component(key: &str, value: &str) -> Result<(), PresignError> {
    if key.is_empty()
        || key.bytes().any(|b| b < 0x20 || b == 0x7f)
        || value.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(PresignError::BadRequest(
            "query parameter key must be non-empty and free of control characters".into(),
        ));
    }
    Ok(())
}

fn build_canonical_query_string(params: &[(&str, &str)]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|&(k, v)| (uri_encode_component(k), uri_encode_component(v)))
        .collect();
    encoded.sort();
    let mut out = String::new();
    for (idx, (k, v)) in encoded.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out
}

/// Parsed HTTP(S) endpoint components validated for SigV4 signing.
pub struct ParsedEndpoint {
    scheme: String,
    host: String,
    base_path: String,
}

/// Parses and validates an HTTP(S) endpoint URL for SigV4 signing.
pub fn parse_endpoint_url(url: &str) -> Result<ParsedEndpoint, PresignError> {
    let trimmed = url.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(PresignError::InvalidConfig(
            "invalid S3 endpoint URL: must start with http:// or https://".into(),
        ));
    };

    if rest.is_empty()
        || rest
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'?' | b'#' | b'\\'))
    {
        return Err(PresignError::InvalidConfig(
            "invalid S3 endpoint URL: must not contain whitespace, control chars, query, or fragment"
                .into(),
        ));
    }

    let (authority, path) = match rest.find('/') {
        Some(idx) => (
            rest.get(..idx).unwrap_or(rest),
            rest.get(idx..).unwrap_or(""),
        ),
        None => (rest, ""),
    };

    if authority.contains('@') {
        return Err(PresignError::InvalidConfig(
            "invalid S3 endpoint URL: userinfo credentials are forbidden in endpoint authority"
                .into(),
        ));
    }

    let normalized_host = normalize_authority(scheme, authority)?;

    let base_path = path.trim_matches('/').to_owned();
    if !base_path.is_empty() {
        for seg in base_path.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(PresignError::InvalidConfig(
                    "invalid S3 endpoint URL: base path contains empty or traversal segments"
                        .into(),
                ));
            }
        }
    }

    Ok(ParsedEndpoint {
        scheme: scheme.to_owned(),
        host: normalized_host,
        base_path,
    })
}

fn normalize_authority(scheme: &str, authority: &str) -> Result<String, PresignError> {
    let lower = authority.to_ascii_lowercase();
    if lower.is_empty() {
        return Err(PresignError::InvalidConfig(
            "invalid S3 endpoint URL: missing host".into(),
        ));
    }

    let (host_part, port_opt) = if lower.starts_with('[') {
        let Some(end_bracket) = lower.find(']') else {
            return Err(PresignError::InvalidConfig(
                "invalid S3 endpoint URL: unclosed IPv6 bracket".into(),
            ));
        };
        let host = lower.get(..=end_bracket).unwrap_or("");
        let tail = lower.get(end_bracket + 1..).unwrap_or("");
        if tail.is_empty() {
            (host, None)
        } else if let Some(port_str) = tail.strip_prefix(':') {
            (host, Some(port_str))
        } else {
            return Err(PresignError::InvalidConfig(
                "invalid S3 endpoint URL: invalid authority after IPv6 literal".into(),
            ));
        }
    } else if let Some((h, p)) = lower.rsplit_once(':') {
        if h.contains(':') {
            return Err(PresignError::InvalidConfig(
                "invalid S3 endpoint URL: bracketed IPv6 literal required".into(),
            ));
        }
        (h, Some(p))
    } else {
        (lower.as_str(), None)
    };

    if host_part.is_empty()
        || !host_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'[' | b']' | b':'))
    {
        return Err(PresignError::InvalidConfig(
            "invalid S3 endpoint URL: invalid host characters".into(),
        ));
    }

    let Some(port_str) = port_opt else {
        return Ok(host_part.to_owned());
    };
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PresignError::InvalidConfig(
            "invalid S3 endpoint URL: invalid port number".into(),
        ));
    }
    let port: u16 = port_str.parse().ok().filter(|&p| p > 0).ok_or_else(|| {
        PresignError::InvalidConfig("invalid S3 endpoint URL: port out of range".into())
    })?;

    let is_default = (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
    if is_default {
        Ok(host_part.to_owned())
    } else {
        Ok(format!("{host_part}:{port}"))
    }
}

fn redact_query_url(url: &str) -> String {
    match url.split_once('?') {
        Some((prefix, _)) => format!("{prefix}?[REDACTED]"),
        None => url.to_owned(),
    }
}

/// Redacts query/invalid components of an endpoint URL for diagnostic logs.
#[must_use]
pub fn redact_endpoint_for_debug(url: &str) -> String {
    match parse_endpoint_url(url) {
        Ok(parsed) => {
            if parsed.base_path.is_empty() {
                format!("{}://{}", parsed.scheme, parsed.host)
            } else {
                format!("{}://{}/{}", parsed.scheme, parsed.host, parsed.base_path)
            }
        }
        Err(_) => "<invalid-endpoint-redacted>".to_owned(),
    }
}

fn is_auto_virtual_hosted_endpoint(host: &str, host_without_port: &str, bucket: &str) -> bool {
    if bucket.is_empty() || host != host_without_port {
        return false;
    }
    if host_without_port == "localhost"
        || host_without_port.ends_with(".localhost")
        || host_without_port.starts_with('[')
        || host_without_port.parse::<core::net::IpAddr>().is_ok()
    {
        return false;
    }

    let bucket_lower = bucket.to_ascii_lowercase();
    let Some(suffix) = host_without_port
        .strip_prefix(&bucket_lower)
        .and_then(|rest| rest.strip_prefix('.'))
    else {
        return false;
    };

    let is_aws_s3 = suffix == "s3.amazonaws.com"
        || ((suffix.starts_with("s3.") || suffix.starts_with("s3-"))
            && (suffix.ends_with(".amazonaws.com") || suffix.ends_with(".amazonaws.com.cn")));
    let is_cloudflare_r2 = suffix.ends_with(".r2.cloudflarestorage.com")
        && suffix.len() > ".r2.cloudflarestorage.com".len();

    is_aws_s3 || is_cloudflare_r2
}

fn build_canonical_uri(
    host: &str,
    base_path: &str,
    bucket: &str,
    target: SigV4Target<'_>,
    style: S3AddressingStyle,
) -> String {
    let host_without_port = if host.starts_with('[') {
        host.find(']').and_then(|i| host.get(..=i)).unwrap_or(host)
    } else {
        host.split(':').next().unwrap_or(host)
    };

    let use_path_style_bucket = match style {
        S3AddressingStyle::PathStyle => true,
        S3AddressingStyle::VirtualHosted => false,
        S3AddressingStyle::Auto => {
            !bucket.is_empty()
                && !(base_path.is_empty()
                    && is_auto_virtual_hosted_endpoint(host, host_without_port, bucket))
        }
    };

    let mut segments: Vec<&str> = Vec::new();
    if !base_path.is_empty() {
        segments.push(base_path);
    }
    if use_path_style_bucket && !bucket.is_empty() {
        let already_prefixed = base_path == bucket
            || base_path
                .rsplit_once('/')
                .is_some_and(|(_, last)| last == bucket);
        if !already_prefixed {
            segments.push(bucket);
        }
    }
    if let SigV4Target::Object(key) = target {
        segments.push(key);
    }

    let raw_path = if segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", segments.join("/"))
    };

    uri_encode_path(&raw_path)
}

/// Formats explicit UNIX epoch seconds (`0..=253_402_300_799`) as
/// `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` in UTC using pure civil-calendar arithmetic (zero external date crates).
pub fn format_amz_timestamps_unix(
    now_unix_secs: EpochSecs,
) -> Result<(String, String), PresignError> {
    let secs = now_unix_secs.as_secs();
    if secs < 0 {
        return Err(PresignError::InvalidConfig(
            "system clock is before UNIX_EPOCH".into(),
        ));
    }
    if secs > MAX_SIGV4_UNIX_SECS {
        return Err(PresignError::InvalidConfig(
            "timestamp exceeds maximum supported 4-digit UTC year (9999)".into(),
        ));
    }

    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's proleptic Gregorian civil_from_days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    Ok((date_stamp, amz_date))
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
    utf8_percent_encode(input, AWS_SIGV4_COMPONENT).to_string()
}

/// RFC 3986 percent-encoding for AWS SigV4 canonical URI paths (preserves `/`).
#[must_use]
pub fn uri_encode_path(input: &str) -> String {
    utf8_percent_encode(input, AWS_SIGV4_PATH).to_string()
}

#[cfg(test)]
mod tests {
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
        let parsed: S3AddressingStyle =
            serde_json::from_str("\"path_style\"").expect("deserialize");
        assert_eq!(parsed, S3AddressingStyle::PathStyle);
        assert_eq!(
            serde_json::to_string(&S3AddressingStyle::VirtualHosted).expect("serialize"),
            "\"virtual_hosted\""
        );
    }
}
