//! Unified SQLite + PostgreSQL payment & refund intent adapter backed by `svrkit-db`.

mod codec;
mod ddl;
mod pool;
mod store;
#[cfg(all(test, feature = "sqlite"))]
mod tests;

pub use ddl::PAYMENT_SCHEMA_DDL;
pub use pool::SqlPaymentPoolStore;
pub use store::{SqlPaymentError, SqlPaymentStore};
