//! Schema-qualified PostgreSQL persistence adapter for payment/refund intents and
//! atomic `provider_event_id` deduplication.
//!
//! All mutating methods require `&mut sqlx::Transaction<'_, Postgres>` and serialize concurrent
//! refund reservations with `SELECT ... FOR UPDATE` on `payment_intents` backed by SQL `CHECK`
//! constraints (`refunded_minor + pending_refund_minor <= captured_minor`).

mod codec;
mod ddl;
mod pool;
mod store;
#[cfg(test)]
mod tests;

pub use pool::PgPaymentPoolStore;
pub use store::{PgPaymentError, PgPaymentStore};
