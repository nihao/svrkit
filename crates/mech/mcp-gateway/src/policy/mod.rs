//! Pure, zero-I/O decision core for Streamable HTTP MCP security boundaries (`SK-AR-02`).

mod error;
mod host;
mod origin;

pub use error::{
    CookieRejectionSpec, DEFAULT_INTERNAL_ERROR_CODE, DEFAULT_INTERNAL_ERROR_TITLE,
    DEFAULT_MAX_BODY_BYTES, McpErrorPolicy,
};
pub use host::{
    AllowedHost, HostCheckError, HostValidationError, evaluate_host_and_authority,
    parse_allowed_hosts,
};
pub use origin::{OriginPolicy, evaluate_mcp_origin};
