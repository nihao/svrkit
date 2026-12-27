#![forbid(unsafe_code)]
//! Zero-Tokio, framework-agnostic synchronous HTTP protocol semantics for `svrkit`:
//! - Fail-closed RFC 9457 Problem Details projection and HTTP status code mapping ([`problem`])
//! - HTTP `409`/`422` idempotency mismatch policy mapping ([`idempotency`])
//! - Pure browser origin parsing, TLS policy validation, safe HTTP methods, Origin allowlists,
//!   and RFC 6265bis `__Host-` cookie formatting ([`origin`])
//! - `Host` / HTTP/2 `:authority` allowlist validation ([`host`])
//! - RFC 9110 §8.8.3 / §13.1 entity-tag parsing, formatting, and conditional request evaluation
//!   ([`etag`])
//! - Overflow-checked RFC 9110 byte ranges and `Content-Range` parsing ([`range`])
//! - Generic zero-`jiff` AWS SigV4 request header signing and query-string presigning ([`sigv4`])
//! - Pure HTTP status code retry classification ([`status_retry`])
//! - RFC 5987 / RFC 6266 safe `Content-Disposition: attachment` formatting ([`disposition`])
//! - WHATWG Server-Sent Events wire encoding and incremental byte-stream decoding ([`sse`])

pub mod auth_header;
pub mod csrf;
pub mod disposition;
pub mod etag;
pub mod host;
pub mod idempotency;
pub mod origin;
pub mod outbound;
pub mod problem;
pub mod range;
pub mod sigv4;
pub mod sse;
pub mod status_retry;
pub mod url;
pub mod webhook;

pub use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};

pub use auth_header::{
    BasicAuthError, BearerTokenError, MAX_BASIC_AUTH_HEADER_LEN, MAX_BEARER_TOKEN_LEN,
    decode_basic_component, parse_basic_auth_str, parse_bearer_authorization,
    valid_ascii_header_token,
};
pub use csrf::{
    BASE64URL_256BIT_LEN, CsrfBindingFormat, CsrfConfigError, CsrfError, CsrfPolicy,
    MAX_CSRF_BINDING_LEN, MAX_CSRF_DOMAIN_LEN, derive_csrf_token, is_base64url_256bit_token,
    verify_csrf_token,
};
pub use disposition::format_content_disposition_attachment;
pub use etag::{
    ConditionalMethod, EntityTag, EntityTagCondition, EtagError, IfMatchOutcome,
    IfNoneMatchOutcome, MAX_ETAG_HEADER_BYTES, MAX_ETAG_LIST_EMPTY_ITEMS, MAX_ETAG_LIST_ITEMS,
    PreconditionError, evaluate_if_match, evaluate_if_none_match, format_sha256_etag,
    format_weak_etag, parse_entity_tag_condition, require_if_match,
};
pub use host::{
    AllowedHost, HostCheckError, HostValidationError, evaluate_host_and_authority,
    parse_allowed_hosts,
};
pub use idempotency::IdempotencyMismatchPolicy;
pub use origin::{
    HOST_COOKIE_PREFIX, HostCookieAttributes, HostCookieError, MAX_HOST_COOKIE_NAME_LEN,
    OriginCheckError, OriginTlsPolicy, OriginValidationError, SameSite, WebOrigin,
    build_clear_host_cookie_header, build_host_cookie_header, evaluate_origin_allowlist,
    is_safe_http_method, is_safe_method, is_valid_host, parse_allowed_origins, parse_host_port,
    validate_allowed_origins, validate_host_cookie_name,
};
pub use outbound::{OutboundUrlError, OutboundUrlPolicy};
pub use problem::{
    ProblemAlias, ProblemDetails, ProblemPolicy, ProblemRenderOptions, TraceIds, http_status,
    kind_http_status, kind_status_code, render_problem, render_problem_with_options,
    resolve_status_code, status_code,
};
pub use range::{ByteRange, ContentRange, RangeError, parse_content_range};
pub use sigv4::{
    EMPTY_PAYLOAD_SHA256_HEX, MAX_PRESIGN_EXPIRES_SECS, MAX_SIGV4_UNIX_SECS, ParsedEndpoint,
    PresignError, PresignRequestUnixParams, PresignedUrl, S3AddressingStyle, SigV4Method,
    SigV4Payload, SigV4Target, SignHeadersUnixParams, SignedRequest, format_amz_timestamps_unix,
    parse_endpoint_url, presign_url_unix, presign_url_unix_for_service, redact_endpoint_for_debug,
    sign_headers_unix, sign_headers_unix_for_service, uri_encode_component, uri_encode_path,
};
pub use sse::{
    DEFAULT_MAX_SSE_EVENT_BYTES, SseDecodeError, SseDecoder, SseFrame, SseItem, encode_sse_comment,
    format_sse_comment, parse_sse_frames, parse_sse_items,
};
pub use status_retry::{classify_http_status, classify_http_status_code, is_transient_http_status};
pub use url::{HttpBaseUrl, HttpBaseUrlError};
pub use webhook::{
    DEFAULT_WEBHOOK_REPLAY_WINDOW_MS, DEFAULT_WEBHOOK_SIGNATURE_HEADER, HmacSha256WebhookVerifier,
    ReplayWindow, VerifiedWebhookMeta, WebhookHeaders, WebhookVerificationError, WebhookVerifier,
    sign_hmac_webhook_payload, verify_hmac_webhook_header,
};
