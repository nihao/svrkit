//! Curated high-frequency prelude (`<= 15` explicit exports, zero glob re-exports).

pub use crate::app::{SqliteAppModule, SqliteServiceApp};
pub use crate::tx_context::SqliteTxContext;
pub use svrkit_axum::{ApiError, HttpPolicyConfig, IntoApiResult, RouterPolicyExt};
pub use svrkit_core::{ApplicationError, PrincipalId};
pub use svrkit_sqlite::{
    SqliteError, SqliteMigration, SqliteOutboxTxExt, SqlitePoolConfig, SqlitePoolHandle,
    SqliteTxEnv,
};
