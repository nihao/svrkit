#![forbid(unsafe_code)]
//! Composable, stateless Streamable HTTP MCP security gateway, RFC 9728 OAuth Protected Resource
//! Metadata builder/router, and fail-closed `rmcp::ErrorData` JSON-RPC error mapping for `svrkit`.
//!
//! # Architecture & Security Boundaries
//! - **Policy** ([`policy`]): zero-I/O `Host`/`:authority` parsing, explicit [`OriginPolicy`],
//!   and [`McpErrorPolicy`] configuration backed by a private pure-decision core.
//! - **Metadata** ([`metadata`]): RFC 9728 OAuth Protected Resource Metadata builder/router
//!   (supporting root and path-bearing `resource` URLs) and header-safe
//!   `WWW-Authenticate: Bearer` formatting.
//! - **Gateway** ([`gateway`]): stateless Axum/Tower middleware rejecting ambient `Cookie` headers
//!   (`401` + `WWW-Authenticate: Bearer resource_metadata="..."`), enforcing `Host`/`:authority`
//!   and `Origin` allowlists (`403`), `64 KiB` body limits including chunked bodies (`413`), and
//!   unconditional `Cache-Control: no-store`.
//! - **Explicit Auth Boundary**: Bearer token verification and real application authorization are
//!   never approximated by header-presence checks; callers must inject a [`BearerVerifier`] via
//!   [`BearerAuthPolicy::Verified`] or explicitly choose [`BearerAuthPolicy::DelegatedToUpstream`]
//!   (which never auto-authenticates or fabricates [`VerifiedBearerPrincipal`]).
//! - **Audit Boundary**: [`svrkit_axum::security::SecurityAuditSink`] is observation-only;
//!   strong-consistency/persistent auditing remains the responsibility of the external
//!   [`BearerVerifier`] or application layer (return [`BearerAuthError::ServiceUnavailable`] to
//!   fail closed with `503`).
//! - **JSON-RPC Mapping** ([`jsonrpc`]): pure mapping from `svrkit_core::ApplicationError`
//!   (`ErrorKind` and `ErrorExposure`) to real `rmcp::ErrorData`, strictly redacting all internal,
//!   `ServiceNotReady`, and `DataIntegrityError` errors with zero internal diagnostics.

mod pure;

#[cfg(feature = "axum")]
pub mod gateway;
pub mod jsonrpc;
pub mod metadata;

/// Zero-I/O security policies, host/authority and origin evaluators, and opt-in MCP error
/// response policy types.
pub mod policy {
    pub use crate::pure::{
        AllowedHost, CookieRejectionSpec, DEFAULT_INTERNAL_ERROR_CODE,
        DEFAULT_INTERNAL_ERROR_TITLE, DEFAULT_MAX_BODY_BYTES, HostCheckError, HostValidationError,
        McpErrorPolicy, OriginPolicy, OriginRejectionJsonRpcSpec, evaluate_host_and_authority,
        evaluate_mcp_origin, parse_allowed_hosts,
    };
}

#[cfg(feature = "axum")]
pub use gateway::{
    AsyncBearerVerifier, BearerAuthError, BearerAuthPolicy, BearerVerificationRequest,
    BearerVerifier, ErasedBearerVerifier, McpConfigError, McpGatewayConfig, McpGatewayLayer,
    McpGatewayService, VerifiedBearerPrincipal, with_mcp_gateway, with_mcp_gateway_verifier,
};
pub use jsonrpc::{
    DEFAULT_INTERNAL_JSONRPC_MESSAGE, ErrorCode, ErrorData, map_application_error_to_jsonrpc,
    map_application_error_to_jsonrpc_with_policy,
};
pub use metadata::{
    DEFAULT_BEARER_METHOD, HeaderSafetyError, MetadataValidationError, ProtectedResourceMetadata,
    ProtectedResourceMetadataBuilder, WELL_KNOWN_OAUTH_PROTECTED_RESOURCE_PREFIX,
    build_www_authenticate_bearer, is_valid_scope_list,
};
#[cfg(feature = "axum")]
pub use metadata::{protected_resource_metadata_response, protected_resource_metadata_router};
pub use policy::{
    AllowedHost, CookieRejectionSpec, DEFAULT_INTERNAL_ERROR_CODE, DEFAULT_INTERNAL_ERROR_TITLE,
    DEFAULT_MAX_BODY_BYTES, HostCheckError, HostValidationError, McpErrorPolicy, OriginPolicy,
    OriginRejectionJsonRpcSpec, evaluate_host_and_authority, evaluate_mcp_origin,
    parse_allowed_hosts,
};
