#![forbid(unsafe_code)]
//! Composable, stateless Streamable HTTP MCP security gateway, RFC 9728 OAuth Protected Resource
//! Metadata builder/router, strict tool input-schema normalizer, [`AiRiskTier`] enforcement, and
//! spec-compliant JSON-RPC 2.0 error mapping for `svrkit`.
//!
//! # Architecture & Security Boundaries
//! - **Policy** ([`policy`]): zero-I/O `Host`/`:authority` parsing, explicit [`OriginPolicy`],
//!   and [`McpErrorPolicy`] strictly adhering to JSON-RPC 2.0 `-32700..-32000` error codes and
//!   RFC 9457 HTTP transport rejections.
//! - **Metadata** ([`metadata`]): RFC 9728 OAuth Protected Resource Metadata builder/router
//!   (supporting root and path-bearing `resource` URLs) and header-safe
//!   `WWW-Authenticate: Bearer` formatting.
//! - **Risk Governance** ([`risk`]): four-tier [`AiRiskTier`] (`ReadOnly`, `ReversibleWrite`,
//!   `HighImpactWrite`, `HumanOnlyCommit`) and [`ToolRiskRegistry`] deterministically rejecting
//!   autonomous `tools/call` invocations targeting `HumanOnlyCommit` tools with
//!   `HUMAN_CONFIRMATION_REQUIRED` and a security audit event.
//! - **Strict Tool Schemas** ([`schema`]): recursive `"additionalProperties": false` normalizer
//!   and optional `utoipa` MCP Tool `inputSchema` generator (`feature = "utoipa"`).
//! - **Gateway** ([`gateway`], `feature = "axum"`): stateless Axum/Tower middleware rejecting
//!   ambient `Cookie` headers (`401` + `WWW-Authenticate`), enforcing `Host`/`:authority` and
//!   `Origin` allowlists (`403`), upfront `Content-Length` + streaming body limits (default
//!   `256 KiB`, `413`), optional [`ToolRiskRegistry`] blocking, and unconditional
//!   `Cache-Control: no-store`.
//! - **JSON-RPC Mapping** ([`jsonrpc`], `feature = "rmcp"`): pure mapping from
//!   `svrkit_core::ApplicationError` to `rmcp::ErrorData` and [`JsonRpcErrorEnvelope`] always
//!   including the mandatory JSON-RPC 2.0 §5 `"id"` member (`null` or echoed string/number).

#[cfg(feature = "axum")]
pub mod auth_bridge;
#[cfg(feature = "axum")]
pub mod gateway;
#[cfg(feature = "rmcp")]
pub mod jsonrpc;
pub mod metadata;
pub mod policy;
pub mod risk;
pub mod schema;

#[cfg(feature = "axum")]
pub use auth_bridge::AuthenticatorBearerVerifier;
#[cfg(feature = "axum")]
pub use gateway::{
    BearerAuthError, BearerAuthPolicy, BearerVerificationRequest, BearerVerifier,
    DynBearerVerifier, ErasedBearerVerifier, McpConfigError, McpGatewayConfig, McpGatewayLayer,
    McpGatewayService, VerifiedBearerPrincipal, with_mcp_gateway, with_mcp_gateway_verifier,
};
#[cfg(feature = "rmcp")]
pub use jsonrpc::{
    DEFAULT_INTERNAL_JSONRPC_MESSAGE, ErrorCode, ErrorData, HUMAN_CONFIRMATION_REQUIRED_ERROR_CODE,
    JsonRpcErrorEnvelope, map_application_error_to_jsonrpc,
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
    evaluate_host_and_authority, evaluate_mcp_origin, parse_allowed_hosts,
};
pub use risk::{
    AiRiskTier, HUMAN_CONFIRMATION_REQUIRED_CODE, HUMAN_CONFIRMATION_REQUIRED_JSONRPC_CODE,
    JsonRpcId, ToolRiskRegistry, ToolRiskRejection, ToolRiskViolation, evaluate_jsonrpc_tool_risk,
    extract_jsonrpc_id,
};
pub use schema::{ToolSchemaError, normalize_strict_tool_schema};
#[cfg(feature = "utoipa")]
pub use schema::{strict_tool_input_schema, strict_tool_input_schema_from_ref_or};
