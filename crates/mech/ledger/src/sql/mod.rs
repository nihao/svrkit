//! Unified SQLite + PostgreSQL double-entry ledger adapter backed by `svrkit-db`.

mod codec;
mod ddl;
mod pool;
mod store;
#[cfg(all(test, feature = "sqlite"))]
mod tests;

pub use ddl::LEDGER_SCHEMA_DDL;
pub use pool::SqlLedgerPoolStore;
pub use store::{SqlLedgerError, SqlLedgerStore};
