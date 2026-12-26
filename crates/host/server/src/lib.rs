#![forbid(unsafe_code)]
//! Graceful Axum HTTP server host and bootstrap context.
//!
//! Runtime primitives (`Lifecycle`, `ShutdownSignal`, `ReadinessRegistry`, `TaskSupervisor`,
//! `telemetry`, `tls`) live in `svrkit-runtime`, and standard `/health/live` & `/health/ready`
//! routes live in `svrkit-axum::health`.

pub mod config;
pub mod server;
pub mod shutdown;
pub mod startup;

#[cfg(test)]
mod tests;

pub use config::HttpServerConfig;
pub use server::{Server, ServerError};
pub use shutdown::{GRACEFUL_SHUTDOWN_TIMEOUT, ServeError, serve_with_graceful_shutdown};
pub use startup::{ServerParts, StartupContext};
