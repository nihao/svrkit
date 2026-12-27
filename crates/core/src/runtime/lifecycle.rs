//! Process-wide shutdown lifecycle coordination and OS termination signal listeners.

use tokio::sync::watch;

use crate::runtime::cancel::CancellationToken;

/// Process-wide shutdown coordinator.
#[derive(Default, Debug)]
pub struct Lifecycle {
    token: CancellationToken,
}

/// Cloneable handle observed by servers, probes, and background tasks for graceful shutdown.
#[derive(Clone, Debug)]
pub struct ShutdownSignal {
    token: CancellationToken,
}

impl Lifecycle {
    /// Creates a new [`Lifecycle`] in the running state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a cloneable [`ShutdownSignal`] linked to this lifecycle.
    #[must_use]
    pub fn signal(&self) -> ShutdownSignal {
        ShutdownSignal {
            token: self.token.clone(),
        }
    }

    /// Returns `true` once [`Lifecycle::begin_shutdown`] has been invoked.
    #[must_use]
    pub fn is_shutting_down(&self) -> bool {
        self.token.is_cancelled()
    }

    /// Transitions the process into shutdown state and wakes all waiting tasks.
    pub fn begin_shutdown(&self) {
        self.token.cancel();
    }
}

impl ShutdownSignal {
    /// Returns `true` once [`Lifecycle::begin_shutdown`] has been invoked.
    #[must_use]
    pub fn is_shutting_down(&self) -> bool {
        self.token.is_cancelled()
    }

    /// Returns a [`CancellationToken`] linked to this shutdown signal.
    #[must_use]
    pub fn cancel_token(&self) -> CancellationToken {
        self.token.clone()
    }

    /// Resolves immediately if already shutting down, or awaits shutdown initiation.
    pub async fn cancelled(&self) {
        self.token.cancelled().await;
    }
}

/// OS signal listener (`SIGINT` and, on Unix, `SIGTERM`) for graceful shutdown.
pub struct ShutdownListener {
    rx: watch::Receiver<bool>,
}

impl ShutdownListener {
    /// Installs signal handlers and spawns a lightweight listener task.
    pub fn install() -> Result<Self, std::io::Error> {
        let (tx, rx) = watch::channel(false);
        #[cfg(unix)]
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::spawn(async move {
            #[cfg(unix)]
            tokio::select! {
                _ = tokio::signal::ctrl_c() => tracing::info!("received SIGINT; beginning graceful shutdown"),
                _ = sigterm.recv() => tracing::info!("received SIGTERM; beginning graceful shutdown"),
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
                tracing::info!("received SIGINT; beginning graceful shutdown");
            }
            let _ = tx.send(true);
        });
        Ok(Self { rx })
    }

    /// Awaits receipt of a termination signal.
    pub async fn wait(mut self) {
        if !*self.rx.borrow() {
            let _ = self.rx.wait_for(|t| *t).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lifecycle_shutdown_wakes_signal_and_linked_cancel_token() {
        let lifecycle = Lifecycle::default();
        let signal = lifecycle.signal();
        let token = signal.cancel_token();

        assert!(!signal.is_shutting_down());
        assert!(!token.is_cancelled());

        let s = signal.clone();
        let waiter = tokio::spawn(async move {
            s.cancelled().await;
        });

        lifecycle.begin_shutdown();
        waiter.await.expect("shutdown waiter resolves");

        assert!(signal.is_shutting_down());
        assert!(token.is_cancelled());
        signal.cancelled().await;
    }
}
