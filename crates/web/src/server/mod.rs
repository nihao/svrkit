//! Hardened HTTP/1.1 + HTTP/2 Axum server host, `ServerConfig`, `RuntimeScope`, and
//! four-stage LIFO graceful shutdown.

pub mod config;
pub mod host;
pub mod shutdown;
pub mod startup;

#[cfg(test)]
mod tests;

pub use config::{
    DEFAULT_HTTP1_HEADER_READ_TIMEOUT, DEFAULT_HTTP1_MAX_BUF_SIZE,
    DEFAULT_HTTP2_INITIAL_CONNECTION_WINDOW_SIZE, DEFAULT_HTTP2_INITIAL_STREAM_WINDOW_SIZE,
    DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL, DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT,
    DEFAULT_HTTP2_MAX_CONCURRENT_STREAMS, DEFAULT_HTTP2_MAX_LOCAL_ERROR_RESET_STREAMS,
    MIN_HTTP1_MAX_BUF_SIZE, RuntimeEnv, ServerConfig,
};
pub use host::{BoxError, Server, ServerError};
pub use shutdown::{GRACEFUL_SHUTDOWN_TIMEOUT, ServeError, serve_with_graceful_shutdown};
pub use startup::{RuntimeScope, ServerParts, StartupContext};
