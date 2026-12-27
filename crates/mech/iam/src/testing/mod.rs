//! In-memory reference IAM store and shared port contract suite.
//!
//! All storage backends (`MemoryIamStore`, `SqlIamStore`, `SqlIamPoolStore`, and downstream custom
//! adapters) must pass the same [`contract`] test functions.

#[cfg(any(feature = "identity", feature = "access"))]
pub mod contract;
mod memory;

#[cfg(all(test, any(feature = "identity", feature = "access")))]
mod tests;

pub use memory::MemoryIamStore;
