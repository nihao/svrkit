//! Re-exports of `Host` / HTTP/2 `:authority` allowlist primitives hosted in [`svrkit_http::host`].

pub use svrkit_http::host::{
    AllowedHost, HostCheckError, HostValidationError, evaluate_host_and_authority,
    parse_allowed_hosts,
};
