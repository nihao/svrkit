#![forbid(unsafe_code)]
//! Selective 15-item prelude for high-frequency `svrkit` primitives.
//!
//! Each item activates strictly alongside its Cargo feature so `--no-default-features` remains
//! zero-Tokio and avoids collisions with third-party crates such as `axum`.

pub use crate::config::RuntimeEnv;
pub use crate::core::{ApplicationError, IdempotencyKey};
pub use crate::runtime::CancellationToken;

#[cfg(feature = "runtime")]
pub use crate::runtime::{ReadinessRegistry, TaskSupervisor};

#[cfg(feature = "http")]
pub use crate::http::ProblemPolicy;

#[cfg(feature = "axum")]
pub use crate::axum::health::health_router;
#[cfg(feature = "axum")]
pub use crate::axum::response::ApiError;
#[cfg(feature = "axum")]
pub use crate::axum::routing::{RouteGroup, RouterBuilder};

#[cfg(feature = "server")]
pub use crate::server::{Server, ServerError, ServerParts, StartupContext};
