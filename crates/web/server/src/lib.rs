#![forbid(unsafe_code)]
//! Graceful Axum HTTP server, bootstrap context, and explicit telemetry / TLS helpers.
//!
//! Runtime primitives (`Lifecycle`, `ShutdownSignal`, `ReadinessRegistry`, `TaskSupervisor`)
//! live in `svrkit-runtime`, and standard `/health/live` & `/health/ready` routes live in
//! `svrkit-axum::health`.

pub mod server;
pub mod shutdown;
pub mod startup;
#[cfg(feature = "telemetry")]
pub mod telemetry;
#[cfg(feature = "rustls-ring")]
pub mod tls;

#[cfg(test)]
mod tests;

pub use server::{Server, ServerError};
pub use shutdown::{GRACEFUL_SHUTDOWN_TIMEOUT, ServeError, serve_with_graceful_shutdown};
pub use startup::{ServerParts, StartupContext};
