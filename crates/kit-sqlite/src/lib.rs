#![forbid(unsafe_code)]
//! Lean SQLite host assembly kit (`R7`) wiring [`SqliteTxContext`], [`SqliteAppModule`],
//! [`SqliteServiceApp`], [`svrkit_tower::RequestContextLayer`], [`svrkit_axum::RouterPolicyExt`],
//! and [`svrkit_server::Server`].
//!
//! # Non-Goals
//! - Zero normal dependencies on `crates/mech/*` or `crates/providers/*` (`R7` Lean Kit Rule).
//! - Extensions compose orthogonally at the application boundary via `svrkit_sqlite::SqliteTxEnv`
//!   blanket traits (such as `svrkit_outbox::SqliteOutboxTxExt`).

pub mod app;
pub mod prelude;
pub mod tx_context;

pub use app::{
    DEFAULT_SQLITE_PROBE_TIMEOUT, SqliteAppModule, SqliteKitError, SqliteServiceApp,
    manage_sqlite_pool,
};
pub use tx_context::SqliteTxContext;

pub use svrkit_axum as axum_http;
pub use svrkit_config as config;
pub use svrkit_core as core;
pub use svrkit_http as http;
pub use svrkit_openapi as openapi;
pub use svrkit_runtime as runtime;
pub use svrkit_server as server;
pub use svrkit_sqlite as sqlite;
pub use svrkit_tower as tower;
