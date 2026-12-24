#![forbid(unsafe_code)]
//! Composable, stateless Streamable HTTP MCP security gateway, RFC 9728 OAuth Protected Resource
//! Metadata builder/router, and fail-closed `rmcp::ErrorData` JSON-RPC error mapping for `svrkit`.
//!
//! # Architecture & Security Boundaries
//! - **Pure core** ([`pure`]): zero-I/O `Host`/`:authority` parsing, explicit `OriginPolicy`,
//!   RFC 9728 metadata builder (supporting root and path-bearing `resource` URLs), and header-safe
//!   `WWW-Authenticate: Bearer` formatting.
//! - **Gateway** ([`gateway`]): stateless Axum/Tower middleware rejecting ambient `Cookie` headers
//!   (`401` + `WWW-Authenticate: Bearer resource_metadata="..."`), enforcing `Host`/`:authority`
//!   and `Origin` allowlists (`403`), `64 KiB` body limits including chunked bodies (`413`), and
//!   unconditional `Cache-Control: no-store`.
//! - **Explicit Auth Boundary**: Bearer token verification and real application authorization are
//!   never approximated by header-presence checks; callers must inject a [`BearerVerifier`] via
//!   [`BearerAuthPolicy::Verified`] or explicitly choose [`BearerAuthPolicy::DelegatedToUpstream`]
//!   when an application-owned auth layer executes verification.
//! - **JSON-RPC Mapping** ([`jsonrpc`]): pure mapping from `svrkit_core::ApplicationError` to real
//!   `rmcp::ErrorData`, redacting all `5xx` and `CorruptFact` errors with zero internal diagnostics.

pub mod gateway;
pub mod jsonrpc;
pub mod metadata;
pub mod pure;

pub use gateway::{
    BearerAuthError, BearerAuthPolicy, BearerVerificationRequest, BearerVerifier, McpConfigError,
    McpGatewayConfig, McpGatewayLayer, McpGatewayService, VerifiedBearerPrincipal,
    with_mcp_gateway,
};
pub use jsonrpc::{
    DEFAULT_INTERNAL_JSONRPC_MESSAGE, ErrorCode, ErrorData, map_application_error_to_jsonrpc,
    map_application_error_to_jsonrpc_with_policy,
};
pub use metadata::{protected_resource_metadata_response, protected_resource_metadata_router};
pub use pure::{
    AllowedHost, CookieRejectionSpec, DEFAULT_BEARER_METHOD, DEFAULT_INTERNAL_ERROR_CODE,
    DEFAULT_INTERNAL_ERROR_TITLE, DEFAULT_MAX_BODY_BYTES, HeaderSafetyError, HostCheckError,
    HostValidationError, McpErrorPolicy, MetadataValidationError, OriginPolicy,
    OriginRejectionJsonRpcSpec, ProtectedResourceMetadata, ProtectedResourceMetadataBuilder,
    WELL_KNOWN_OAUTH_PROTECTED_RESOURCE_PREFIX, build_www_authenticate_bearer,
    evaluate_host_and_authority, evaluate_mcp_origin, is_valid_scope_list, parse_allowed_hosts,
};
