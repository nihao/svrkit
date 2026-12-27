#![forbid(unsafe_code)]
//! Lean PostgreSQL host assembly kit (`R7`) wiring [`PgTxContext`], [`PgAppModule`],
//! [`PgServiceApp`], [`svrkit_tower::RequestContextLayer`], [`svrkit_axum::RouterPolicyExt`],
//! and [`svrkit_server::Server`].
//!
//! # Non-Goals
//! - Zero normal dependencies on `crates/mech/*` or `crates/providers/*` (`R7` Lean Kit Rule).
//! - Mechanisms compose orthogonally at the application boundary via `svrkit_pg::PgTxEnv` blanket
//!   extensions (e.g., `tx.workflow()`).

pub mod app;
pub mod prelude;
pub mod tx_context;

pub use app::{DEFAULT_PG_PROBE_TIMEOUT, PgAppModule, PgKitError, PgServiceApp, manage_pg_pool};
pub use tx_context::PgTxContext;

pub use svrkit_axum as axum_http;
pub use svrkit_config as config;
pub use svrkit_core as core;
pub use svrkit_http as http;
pub use svrkit_openapi as openapi;
pub use svrkit_pg as pg;
pub use svrkit_runtime as runtime;
pub use svrkit_server as server;
pub use svrkit_tower as tower;
