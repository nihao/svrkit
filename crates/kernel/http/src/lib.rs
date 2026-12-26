#![forbid(unsafe_code)]
//! Zero-Tokio, framework-agnostic synchronous HTTP protocol semantics for `svrkit`:
//! - Fail-closed RFC 9457 Problem Details projection and HTTP status code mapping ([`problem`])
//! - HTTP `409`/`422` idempotency mismatch policy mapping ([`idempotency`])
//! - Pure browser origin parsing, TLS policy validation, safe HTTP methods, Origin allowlists,
//!   and RFC 6265bis `__Host-` cookie formatting ([`origin`])
//! - RFC 9110 §8.8.3 / §13.1 entity-tag parsing, formatting, and conditional request evaluation
//!   ([`etag`])
//! - RFC 5987 / RFC 6266 safe `Content-Disposition: attachment` formatting ([`disposition`])
//! - WHATWG Server-Sent Events wire encoding and incremental byte-stream decoding ([`sse`])

pub mod auth_header;
pub mod csrf;
pub mod disposition;
pub mod etag;
pub mod idempotency;
pub mod origin;
pub mod outbound;
pub mod problem;
pub mod sse;
pub mod url;
pub mod webhook;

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
    IfMatchVersionError, IfNoneMatchOutcome, InitialVersion, MAX_ETAG_HEADER_BYTES,
    MAX_ETAG_LIST_EMPTY_ITEMS, MAX_ETAG_LIST_ITEMS, PreconditionError, evaluate_if_match,
    evaluate_if_none_match, evaluate_if_none_match_for_get, format_sha256_etag,
    format_version_etag, format_weak_etag, parse_entity_tag_condition, parse_if_match_version,
    parse_if_match_version_headers, require_if_match,
};
pub use idempotency::IdempotencyMismatchPolicy;
pub use origin::{
    HOST_COOKIE_PREFIX, HostCookieAttributes, HostCookieError, MAX_HOST_COOKIE_NAME_LEN,
    OriginCheckError, OriginTlsPolicy, OriginValidationError, SameSite, WebOrigin,
    build_clear_host_cookie_header, build_host_cookie_header, evaluate_origin_allowlist,
    is_safe_http_method, parse_allowed_origins, validate_allowed_origins,
    validate_host_cookie_name,
};
pub use outbound::{OutboundUrlError, OutboundUrlPolicy};
pub use problem::{
    ProblemAlias, ProblemDetails, ProblemInvalidParam, ProblemLegacyMirror, ProblemPolicy,
    ProblemRenderOptions, TraceIds, kind_status_code, render_problem, render_problem_with_options,
    resolve_status_code, status_code,
};
pub use sse::{
    DEFAULT_MAX_SSE_EVENT_BYTES, SseDecodeError, SseDecoder, SseFrame, SseItem, encode_sse_comment,
    format_sse_comment, parse_sse_frames, parse_sse_items,
};
pub use url::{HttpBaseUrl, HttpBaseUrlError};
pub use webhook::{
    DEFAULT_WEBHOOK_REPLAY_WINDOW_MS, DEFAULT_WEBHOOK_SIGNATURE_HEADER, HmacSha256WebhookVerifier,
    ReplayWindow, VerifiedWebhookMeta, WebhookHeaders, WebhookVerificationError, WebhookVerifier,
    sign_hmac_webhook_payload, verify_hmac_webhook_header,
};
