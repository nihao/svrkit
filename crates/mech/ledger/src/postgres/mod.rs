//! Schema-qualified PostgreSQL persistence adapter for double-entry ledgers and holds.

mod codec;
mod ddl;
mod pool;
mod store;

#[cfg(test)]
mod tests;

pub use pool::PgLedgerPoolStore;
pub use store::{PgLedgerError, PgLedgerStore};
