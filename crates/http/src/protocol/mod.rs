//! Pure HTTP protocol decision core (zero `axum`, `tokio`, `tower`, I/O, or clocks).
//!
//! Covers RFC 9110 entity-tag parsing and conditional request evaluation ([`etag`]),
//! RFC 5987 / RFC 6266 safe attachment headers ([`disposition`]), and pure browser origin /
//! `__Host-` cookie formatting rules ([`origin`]).

pub mod disposition;
pub mod etag;
pub mod origin;

pub use disposition::format_content_disposition_attachment;
pub use etag::{
    ConditionalMethod, EntityTag, EntityTagCondition, EtagError, IfMatchOutcome,
    IfMatchVersionError, IfNoneMatchOutcome, InitialVersion, PreconditionError, evaluate_if_match,
    evaluate_if_none_match, evaluate_if_none_match_for_get, format_sha256_etag,
    format_version_etag, format_weak_etag, parse_entity_tag_condition, parse_if_match_version,
    parse_if_match_version_headers, require_if_match,
};
pub use origin::{
    HostCookieAttributes, HostCookieError, OriginCheckError, OriginTlsPolicy,
    OriginValidationError, PureOrigin, SameSite, build_clear_host_cookie_header,
    build_host_cookie_header, evaluate_origin_allowlist, is_safe_http_method,
    parse_allowed_origins, validate_allowed_origins, validate_host_cookie_name,
};
