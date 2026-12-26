//! In-transaction SQLite persistence adapter for payment/refund intents and
//! atomic `provider_event_id` deduplication.
//!
//! Callers execute mutating methods inside `SqlitePool::write_tx` (`BEGIN IMMEDIATE`) so
//! three-phase lock-free RPC persistence, business domain updates, ledger entries, and outbox
//! jobs commit atomically without holding SQLite write locks during outbound network I/O.

mod codec;
mod ddl;
mod pool;
mod store;
#[cfg(test)]
mod tests;

pub use pool::SqlitePaymentPoolStore;
pub use store::{SqlitePaymentError, SqlitePaymentStore};
