//! Axum request extractors: unified zero-`Box::pin` authentication ([`auth`]), canonical
//! idempotency ([`idempotency`]), headers, cookies, pagination, preconditions, bounded body
//! reading, and inbound webhook verification.

pub mod auth;
pub mod body;
pub mod client_ip;
pub mod cookie;
pub mod headers;
pub mod idempotency;
pub mod pagination;
pub mod preconditions;
pub mod request_context;
pub mod serde;
pub mod webhook;

pub use auth::{
    AuthClaims, AuthFuture, AuthLayer, AuthService, Authenticator, BearerAuth, OptionalAuthClaims,
};
pub use body::{BodyReadError, is_length_limit_error, read_bounded_body};
pub use client_ip::{
    ClientIp, OptionalClientIp, TrustedProxyPolicyLayer, TrustedProxyPolicyService,
};
pub use cookie::{
    CredentialConflictPolicy, clear_host_cookie_header, extract_host_cookie, set_host_cookie_header,
};
pub use headers::{
    HEADER_AUTHORIZATION, bearer_token_raw, bearer_token_strict, content_type, cookie_value,
    extract_optional_bearer_str, route_template, single_header, target_uri,
};
pub use idempotency::{
    ExtractedIdempotencyMismatchPolicy, IdempotencyMismatchPolicyLayer,
    IdempotencyMismatchPolicyService, IdempotencyPolicyLayer, IdempotencyPolicyService,
    OptionalIdempotencyKey, RequiredIdempotencyKey, extract_idempotency_key,
};
pub use pagination::{CursorQuery, CursorRequest, NumberedQuery, NumberedRequest};
pub use preconditions::PreconditionHeaders;
pub use serde::{Json, ParsedJson, Path, Query};
pub use webhook::{
    DEFAULT_MAX_WEBHOOK_BODY_BYTES, VerifiedWebhook, WebhookVerifyLayer, WebhookVerifyPolicy,
    WebhookVerifyService,
};
