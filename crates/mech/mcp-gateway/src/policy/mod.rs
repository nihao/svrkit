//! Pure, zero-I/O decision core for Streamable HTTP MCP security boundaries and RFC 9728
//! OAuth Protected Resource Metadata construction (`SK-AR-02`).

mod error;
mod host;
mod origin;

pub use error::{
    CookieRejectionSpec, DEFAULT_BEARER_METHOD, DEFAULT_INTERNAL_ERROR_CODE,
    DEFAULT_INTERNAL_ERROR_TITLE, DEFAULT_MAX_BODY_BYTES, HeaderSafetyError, McpErrorPolicy,
    MetadataValidationError, OriginRejectionJsonRpcSpec, ProtectedResourceMetadata,
    ProtectedResourceMetadataBuilder, WELL_KNOWN_OAUTH_PROTECTED_RESOURCE_PREFIX,
    build_www_authenticate_bearer, is_valid_scope_list,
};
pub use host::{
    AllowedHost, HostCheckError, HostValidationError, evaluate_host_and_authority,
    parse_allowed_hosts,
};
pub use origin::{OriginPolicy, evaluate_mcp_origin};
