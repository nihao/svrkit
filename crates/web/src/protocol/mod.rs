//! Pure zero-I/O, zero-Tokio HTTP protocol semantics (RFC 9457 Problem Details, RFC 9110
//! ETags & headers, WebOrigin/`__Host-` cookies, Host allowlisting, CSRF, idempotency mismatch
//! policy, Content-Disposition, WHATWG SSE, and HMAC webhook verification).

pub mod auth_header;
pub mod csrf;
pub mod disposition;
pub mod etag;
pub mod headers;
pub mod host;
pub mod idempotency;
pub mod origin;
pub mod problem;
pub mod sse;
pub mod webhook;

pub use auth_header::{
    BasicAuthError, BearerTokenError, MAX_BASIC_AUTH_HEADER_LEN, MAX_BEARER_TOKEN_LEN,
    decode_basic_component, parse_basic_auth_str, parse_bearer_authorization,
    valid_ascii_header_token,
};
pub use csrf::{
    BASE64URL_256BIT_LEN, CsrfBindingFormat, CsrfError, CsrfPolicy, CsrfPolicyError,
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
pub use headers::{
    CookieHeaderError, CredentialConflictError, SingleHeaderError, check_conflicting_credentials,
    extract_cookie_value, extract_optional_bearer_token, has_cookie_named, single_header_value,
    split_cookie_pair,
};
pub use host::{
    AllowedHost, HostCheckError, HostValidationError, evaluate_host_and_authority,
    parse_allowed_hosts,
};
pub use idempotency::{
    HEADER_IDEMPOTENCY_KEY, HEADER_IDEMPOTENCY_REPLAYED, IdempotencyMismatchPolicy,
};
pub use origin::{
    HOST_COOKIE_PREFIX, HostCookieAttributes, HostCookieError, MAX_HOST_COOKIE_NAME_LEN,
    OriginCheckError, OriginTlsPolicy, OriginValidationError, SameSite, WebOrigin,
    build_clear_host_cookie_header, build_host_cookie_header, evaluate_origin_allowlist,
    is_safe_method, is_valid_host, parse_allowed_origins, parse_host_port,
    validate_allowed_origins, validate_host_cookie_name,
};
pub use problem::{
    HEADER_CORRELATION_ID, HEADER_REQUEST_ID, PROBLEM_JSON_CONTENT_TYPE, ProblemDetails,
    ProblemPolicy, ProblemRenderOptions, TraceIds, http_status, kind_http_status, render_problem,
    render_problem_with_options, resolve_status_code,
};
pub use sse::{
    DEFAULT_MAX_SSE_EVENT_BYTES, SseDecodeError, SseDecoder, SseFrame, SseItem, format_sse_comment,
    parse_sse_frames, parse_sse_items,
};
pub use webhook::{
    DEFAULT_WEBHOOK_REPLAY_WINDOW_MS, DEFAULT_WEBHOOK_SIGNATURE_HEADER, HmacSha256WebhookVerifier,
    ReplayWindow, VerifiedWebhookMeta, WebhookHeaders, WebhookVerificationError, WebhookVerifier,
    sign_hmac_webhook_payload, verify_hmac_webhook_header,
};
