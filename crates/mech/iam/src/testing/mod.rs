//! In-memory reference IAM store and shared port contract suite.
//!
//! All storage backends (`MemoryIamStore`, `SqliteIamStore`, `PgIamStore`, and downstream custom
//! adapters) must pass the same [`contract`] test functions.

#[cfg(any(feature = "identity", feature = "access"))]
pub mod contract;
mod memory;

pub use memory::MemoryIamStore;

#[cfg(all(test, any(feature = "identity", feature = "access")))]
mod tests {
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    use super::MemoryIamStore;

    fn block_on_ready<F: Future>(future: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut future = pin!(future);
        loop {
            if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
                return out;
            }
        }
    }

    #[cfg(feature = "identity")]
    #[test]
    fn memory_store_passes_identity_contract() {
        let store = MemoryIamStore::new();
        block_on_ready(super::contract::run_identity_contract(&store, &store))
            .expect("memory store must pass identity contract");
    }

    #[cfg(feature = "access")]
    #[test]
    fn memory_store_passes_access_and_audit_contract() {
        let store = MemoryIamStore::new();
        block_on_ready(super::contract::run_audit_contract(&store))
            .expect("memory store must pass audit contract");
        block_on_ready(super::contract::run_grant_contract(&store, &store))
            .expect("memory store must pass grant contract");
    }

    #[cfg(all(feature = "identity", feature = "access"))]
    #[test]
    fn memory_store_passes_full_iam_contract() {
        let store = MemoryIamStore::new();
        block_on_ready(super::contract::run_all(&store))
            .expect("memory store must pass full IAM contract");
    }
}
