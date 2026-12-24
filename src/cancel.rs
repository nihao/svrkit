//! Cooperative cancellation token for bounded CPU/encoding work.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Error returned when a cooperative cancellation checkpoint observes cancellation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("operation cancelled")]
pub struct CancelledError;

/// Cheaply cloneable atomic cancellation flag shared across cooperating tasks.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    /// Creates a new non-cancelled token.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks this token (and all its clones) as cancelled.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Returns `true` if [`CancelToken::cancel`] has been called.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    /// Returns `Err(CancelledError)` if cancelled, or `Ok(())` otherwise.
    pub fn checkpoint(&self) -> Result<(), CancelledError> {
        if self.is_cancelled() {
            Err(CancelledError)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancel_token_propagates_across_clones() {
        let token = CancelToken::new();
        let peer = token.clone();

        assert!(!token.is_cancelled());
        assert_eq!(token.checkpoint(), Ok(()));

        token.cancel();

        assert!(token.is_cancelled());
        assert!(peer.is_cancelled());
        assert_eq!(peer.checkpoint(), Err(CancelledError));
        assert_eq!(CancelledError.to_string(), "operation cancelled");
    }
}
