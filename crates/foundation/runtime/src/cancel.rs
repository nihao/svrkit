//! Cooperative cancellation primitives with a cheap atomic synchronous fast path
//! and optional async wakeup support under the `tokio` feature.
//!
//! Cancellation in `svrkit-runtime` is **cooperative**: invoking [`CancellationToken::cancel`]
//! (directly or via [`CancelOnDrop`]) flips an atomic flag and wakes async waiters,
//! notifying work to exit cleanly at [`CancellationToken::checkpoint`] or
//! [`CancellationToken::is_cancelled`] rather than forcibly terminating OS threads.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Error returned when a cooperative cancellation checkpoint observes cancellation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("operation cancelled")]
pub struct CancelledError;

struct CancelState {
    cancelled: AtomicBool,
    #[cfg(feature = "tokio")]
    async_token: tokio_util::sync::CancellationToken,
}

/// Cheaply cloneable cooperative cancellation token shared across tasks and threads.
///
/// Checking [`CancellationToken::is_cancelled`] or [`CancellationToken::checkpoint`] is a single
/// atomic load with zero Tokio dependency. When the `tokio` feature is enabled,
/// [`CancellationToken::cancelled`] provides a lost-wakeup-free async waiter backed by
/// `tokio_util::sync::CancellationToken`.
///
/// # Examples
///
/// ```
/// use svrkit_runtime::cancel::{CancellationToken, CancelledError};
///
/// let token = CancellationToken::new();
/// let worker_token = token.clone();
///
/// {
///     // Cancels `token` automatically if this scope exits early without disarming.
///     let _guard = token.drop_guard();
///     assert_eq!(worker_token.checkpoint(), Ok(()));
/// }
///
/// assert!(worker_token.is_cancelled());
/// assert_eq!(worker_token.checkpoint(), Err(CancelledError));
/// ```
#[derive(Clone)]
pub struct CancellationToken {
    state: Arc<CancelState>,
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for CancellationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancellationToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl CancellationToken {
    /// Creates a new non-cancelled token.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(CancelState {
                cancelled: AtomicBool::new(false),
                #[cfg(feature = "tokio")]
                async_token: tokio_util::sync::CancellationToken::new(),
            }),
        }
    }

    /// Marks this token (and all its clones) as cancelled and wakes any async waiters.
    pub fn cancel(&self) {
        self.state.cancelled.store(true, Ordering::Release);
        #[cfg(feature = "tokio")]
        self.state.async_token.cancel();
    }

    /// Returns `true` if [`CancellationToken::cancel`] has been called.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.state.cancelled.load(Ordering::Acquire)
    }

    /// Returns `Err(CancelledError)` if cancelled, or `Ok(())` otherwise.
    pub fn checkpoint(&self) -> Result<(), CancelledError> {
        if self.is_cancelled() {
            Err(CancelledError)
        } else {
            Ok(())
        }
    }

    /// Returns an RAII [`CancelOnDrop`] guard that cancels this token when dropped
    /// unless [`CancelOnDrop::disarm`] is called.
    #[must_use]
    pub fn drop_guard(&self) -> CancelOnDrop {
        CancelOnDrop::new(self.clone())
    }

    /// Resolves immediately if already cancelled, or awaits [`CancellationToken::cancel`].
    ///
    /// Uses the atomic fast path when already cancelled and awaits the underlying
    /// `tokio_util::sync::CancellationToken` otherwise, avoiding lost wakeups even
    /// when `cancel()` races with waiter registration across OS threads.
    #[cfg(feature = "tokio")]
    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        self.state.async_token.cancelled().await;
    }
}

/// RAII guard that triggers [`CancellationToken::cancel`] when dropped unless disarmed.
#[derive(Debug)]
pub struct CancelOnDrop {
    token: CancellationToken,
    armed: bool,
}

impl CancelOnDrop {
    /// Creates an armed guard bound to `token`.
    #[must_use]
    pub fn new(token: CancellationToken) -> Self {
        Self { token, armed: true }
    }

    /// Returns `true` if dropping this guard will cancel its token.
    #[must_use]
    pub const fn is_armed(&self) -> bool {
        self.armed
    }

    /// Returns a reference to the guarded [`CancellationToken`].
    #[must_use]
    pub const fn token(&self) -> &CancellationToken {
        &self.token
    }

    /// Disarms the guard so dropping it will not cancel the token, returning the token.
    #[must_use]
    pub fn disarm(mut self) -> CancellationToken {
        self.armed = false;
        self.token.clone()
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.token.cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancel_token_propagates_across_clones() {
        let token = CancellationToken::new();
        let peer = token.clone();

        assert!(!token.is_cancelled());
        assert_eq!(token.checkpoint(), Ok(()));

        token.cancel();

        assert!(token.is_cancelled());
        assert!(peer.is_cancelled());
        assert_eq!(peer.checkpoint(), Err(CancelledError));
        assert_eq!(CancelledError.to_string(), "operation cancelled");
        assert!(format!("{token:?}").contains("cancelled: true"));
    }

    #[test]
    fn cancel_on_drop_cancels_unless_disarmed() {
        let token = CancellationToken::new();
        {
            let guard = token.drop_guard();
            assert!(guard.is_armed());
            assert!(!guard.token().is_cancelled());
            let returned = guard.disarm();
            assert!(!returned.is_cancelled());
        }
        assert!(!token.is_cancelled());

        {
            let _guard = token.drop_guard();
            assert!(!token.is_cancelled());
        }
        assert!(token.is_cancelled());
        assert_eq!(token.checkpoint(), Err(CancelledError));
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn cancelled_future_resolves_immediately_and_wakes_multiple_waiters_without_lost_wakeups()
    {
        let already = CancellationToken::new();
        already.cancel();
        already.cancelled().await;

        let token = CancellationToken::new();
        let ready = Arc::new(tokio::sync::Barrier::new(3));

        let t1 = token.clone();
        let r1 = Arc::clone(&ready);
        let w1 = tokio::spawn(async move {
            r1.wait().await;
            t1.cancelled().await;
        });

        let t2 = token.clone();
        let r2 = Arc::clone(&ready);
        let w2 = tokio::spawn(async move {
            r2.wait().await;
            t2.cancelled().await;
        });

        ready.wait().await;
        // Trigger from a non-async OS thread to verify cross-thread wakeup safety.
        let canceller = token.clone();
        let thread = std::thread::spawn(move || {
            canceller.cancel();
        });
        thread.join().expect("canceller thread joins cleanly");

        w1.await.expect("waiter 1 completes");
        w2.await.expect("waiter 2 completes");
        assert!(token.is_cancelled());
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn cancelled_stress_race_never_loses_wakeup() {
        for _ in 0..128 {
            let token = CancellationToken::new();
            let waiter_token = token.clone();
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let thread_barrier = Arc::clone(&barrier);
            let canceller = token.clone();

            let handle = std::thread::spawn(move || {
                thread_barrier.wait();
                canceller.cancel();
            });

            let waiter = tokio::spawn(async move {
                waiter_token.cancelled().await;
            });
            barrier.wait();

            waiter.await.expect("waiter must not hang");
            handle.join().expect("canceller thread joins cleanly");
        }
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn cancelled_is_cancel_safe_and_repeated_cancel_is_idempotent() {
        let token = CancellationToken::new();
        {
            let pending = token.cancelled();
            tokio::pin!(pending);
            tokio::select! {
                () = &mut pending => panic!("token is not yet cancelled"),
                () = tokio::task::yield_now() => {}
            }
        }
        assert!(!token.is_cancelled());

        let waiter_token = token.clone();
        let waiter = tokio::spawn(async move {
            waiter_token.cancelled().await;
            assert!(waiter_token.is_cancelled());
            assert_eq!(waiter_token.checkpoint(), Err(CancelledError));
        });

        tokio::task::yield_now().await;
        token.cancel();
        token.cancel();

        waiter
            .await
            .expect("waiter wakes after prior dropped waiter");
        token.cancelled().await;
    }
}
