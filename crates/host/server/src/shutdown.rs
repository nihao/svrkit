//! Graceful connection draining, one-shot shutdown hooks, and `serve_with_graceful_shutdown`.

use std::fmt;
use std::future::{Future, IntoFuture as _};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use svrkit_runtime::Lifecycle;

/// Default graceful drain deadline for active HTTP connections and background tasks.
pub const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);

/// Errors returned by [`serve_with_graceful_shutdown`].
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("HTTP server I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("graceful shutdown timed out after {timeout_secs}s with active connections remaining")]
    DrainTimeout { timeout_secs: u64 },
}

type ShutdownHook = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

#[derive(Clone)]
pub(crate) struct OnceShutdownHook {
    inner: Arc<Mutex<Option<ShutdownHook>>>,
}

impl OnceShutdownHook {
    pub(crate) fn new<F, Fut>(hook: F) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self {
            inner: Arc::new(Mutex::new(Some(Box::new(move || Box::pin(hook()))))),
        }
    }

    fn take(&self) -> Option<ShutdownHook> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

impl fmt::Debug for OnceShutdownHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pending = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some();
        f.debug_struct("OnceShutdownHook")
            .field("pending", &pending)
            .finish()
    }
}

pub(crate) async fn run_shutdown_hooks(hooks: &[OnceShutdownHook]) {
    for hook in hooks {
        // Lock is acquired and released synchronously before `.await`.
        let maybe_fn = hook.take();
        if let Some(f) = maybe_fn {
            f().await;
        }
    }
}

/// Serves an Axum [`axum::Router`] on `listener` and drains active connections up to
/// `drain_timeout` once `shutdown_trigger` completes.
pub async fn serve_with_graceful_shutdown<F: Future<Output = ()> + Send + 'static>(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    lifecycle: Arc<Lifecycle>,
    shutdown_trigger: F,
    drain_timeout: Duration,
) -> Result<(), ServeError> {
    serve_with_graceful_shutdown_and_before_drain(
        listener,
        app,
        lifecycle,
        shutdown_trigger,
        Vec::new(),
        drain_timeout,
    )
    .await
}

pub(crate) async fn serve_with_graceful_shutdown_and_before_drain<F>(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    lifecycle: Arc<Lifecycle>,
    shutdown_trigger: F,
    before_drain: Vec<OnceShutdownHook>,
    drain_timeout: Duration,
) -> Result<(), ServeError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (drain_tx, drain_rx) = tokio::sync::oneshot::channel::<()>();
    let lifecycle_for_signal = Arc::clone(&lifecycle);
    let graceful = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_trigger.await;
            lifecycle_for_signal.begin_shutdown();
            let _ = drain_tx.send(());
        })
        .into_future();
    tokio::pin!(graceful);
    tokio::pin!(drain_rx);

    tokio::select! {
        res = &mut graceful => {
            lifecycle.begin_shutdown();
            let res = res.map_err(ServeError::Io);
            if !before_drain.is_empty() {
                let hook_res = tokio::time::timeout(
                    drain_timeout,
                    run_shutdown_hooks(&before_drain),
                )
                .await;
                if res.is_ok() && hook_res.is_err() {
                    tracing::warn!(
                        timeout_secs = drain_timeout.as_secs(),
                        "before_drain hook timed out during shutdown; forcing exit"
                    );
                    return Err(ServeError::DrainTimeout {
                        timeout_secs: drain_timeout.as_secs(),
                    });
                }
            }
            res
        }
        _ = &mut drain_rx => {
            let drain_deadline =
                svrkit_runtime::checked_deadline(tokio::time::Instant::now(), drain_timeout);
            match tokio::time::timeout_at(drain_deadline, async {
                let ((), res) = tokio::join!(
                    run_shutdown_hooks(&before_drain),
                    &mut graceful,
                );
                res
            })
            .await
            {
                Ok(res) => res.map_err(ServeError::Io),
                Err(_) => {
                    tracing::warn!(
                        timeout_secs = drain_timeout.as_secs(),
                        "graceful shutdown drain timeout exceeded; forcing exit"
                    );
                    Err(ServeError::DrainTimeout {
                        timeout_secs: drain_timeout.as_secs(),
                    })
                }
            }
        }
    }
}
