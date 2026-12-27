//! Shared backend-agnostic database infrastructure (zero backend-erasing wrappers).

#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) mod idempotency;
pub mod outbox;
