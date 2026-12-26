//! High-level HTTP [`Server`] host orchestrating bootstrap, readiness refresh, OS signal handling,
//! dual-phase graceful drain, and supervised task cleanup.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use svrkit_runtime::{
    DEFAULT_READINESS_MAX_AGE, DEFAULT_READINESS_REFRESH_INTERVAL, ShutdownListener,
    TaskSupervisionError,
};

use crate::shutdown::{
    GRACEFUL_SHUTDOWN_TIMEOUT, OnceShutdownHook, ServeError, run_shutdown_hooks,
    serve_with_graceful_shutdown_and_before_drain,
};
use crate::startup::{ServerParts, StartupContext};

/// Errors returned by [`Server::run`], [`Server::run_with_shutdown`],
/// [`Server::serve_with_shutdown`], and [`Server::serve`].
#[derive(Debug, thiserror::Error)]
pub enum ServerError<E = String> {
    #[error("server builder failed: {0}")]
    Build(E),
    #[error("HTTP server I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Serve(#[from] ServeError),
    #[error(transparent)]
    Task(#[from] TaskSupervisionError<E>),
    #[error("background tasks timed out after {timeout_secs}s during shutdown")]
    CleanupTimeout { timeout_secs: u64 },
}

/// High-level HTTP server orchestrating bootstrap, automatic
/// [`svrkit_runtime::ReadinessRegistry`] initial refresh and supervised periodic refresh, OS
/// signal handling, dual-phase graceful drain (`before_drain` / `after_drain`), bounded shutdown
/// budgets, and supervised task cleanup.
#[derive(Debug, Clone)]
pub struct Server {
    bind: SocketAddr,
    drain_timeout: Duration,
    cleanup_timeout: Option<Duration>,
    readiness_refresh_interval: Duration,
    readiness_max_age: Duration,
    before_drain: Vec<OnceShutdownHook>,
    after_drain: Vec<OnceShutdownHook>,
}

impl Server {
    /// Creates a new [`Server`] bound to `bind` with [`GRACEFUL_SHUTDOWN_TIMEOUT`].
    #[must_use]
    pub const fn new(bind: SocketAddr) -> Self {
        Self {
            bind,
            drain_timeout: GRACEFUL_SHUTDOWN_TIMEOUT,
            cleanup_timeout: None,
            readiness_refresh_interval: DEFAULT_READINESS_REFRESH_INTERVAL,
            readiness_max_age: DEFAULT_READINESS_MAX_AGE,
            before_drain: Vec::new(),
            after_drain: Vec::new(),
        }
    }

    /// Overrides the graceful connection drain timeout (also used as the default cleanup timeout
    /// unless [`Server::with_cleanup_timeout`] is set).
    #[must_use]
    pub const fn with_drain_timeout(mut self, timeout: Duration) -> Self {
        self.drain_timeout = timeout;
        self
    }

    /// Overrides the post-drain cleanup timeout covering `after_drain` hooks and
    /// `supervisor.join_all()`.
    ///
    /// When omitted, defaults to `drain_timeout`, giving an explicit worst-case total shutdown
    /// budget of `drain_timeout + cleanup_timeout`.
    #[must_use]
    pub const fn with_cleanup_timeout(mut self, timeout: Duration) -> Self {
        self.cleanup_timeout = Some(timeout);
        self
    }

    /// Overrides the readiness probe refresh interval and staleness window propagated to
    /// [`StartupContext::readiness`].
    #[must_use]
    pub const fn with_readiness_intervals(
        mut self,
        refresh_interval: Duration,
        max_age: Duration,
    ) -> Self {
        self.readiness_refresh_interval = refresh_interval;
        self.readiness_max_age = max_age;
        self
    }

    /// Appends a server-level `before_drain` hook executed immediately on shutdown trigger (after
    /// `lifecycle.begin_shutdown()`), before any [`ServerParts::with_before_drain`] hooks, within
    /// `drain_timeout`. Each hook executes at most once.
    #[must_use]
    pub fn with_before_drain<F, Fut>(mut self, hook: F) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.before_drain.push(OnceShutdownHook::new(hook));
        self
    }

    /// Appends a server-level `after_drain` hook executed after HTTP drain and [`ServerParts`]
    /// `after_drain` hooks, and BEFORE `supervisor.join_all()`, within the cleanup timeout budget.
    /// Each hook executes at most once.
    #[must_use]
    pub fn with_after_drain<F, Fut>(mut self, hook: F) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.after_drain.push(OnceShutdownHook::new(hook));
        self
    }

    /// Serves a stateless Axum [`axum::Router`] directly with OS signal listeners and graceful
    /// shutdown, without requiring a custom build closure or manual
    /// [`svrkit_runtime::TaskSupervisor`].
    pub async fn serve(self, router: axum::Router) -> Result<(), ServerError> {
        self.run(move |_ctx| async move { Ok(ServerParts::from_router(router)) })
            .await
    }

    /// Builds the application with a pre-created [`StartupContext`], installs OS signal listeners,
    /// binds `self.bind`, primes and supervises registered readiness probes, serves traffic, and
    /// cleanly drains supervised tasks on shutdown.
    pub async fn run<F, Fut, E>(self, build: F) -> Result<(), ServerError<E>>
    where
        F: FnOnce(StartupContext) -> Fut,
        Fut: Future<Output = Result<ServerParts<E>, E>>,
        E: Send + 'static,
    {
        let signals = ShutdownListener::install()?;
        self.run_with_shutdown(signals.wait(), build).await
    }

    /// Same as [`Server::run`], using a caller-provided `shutdown_trigger` future.
    pub async fn run_with_shutdown<F, Fut, S, E>(
        self,
        shutdown_trigger: S,
        build: F,
    ) -> Result<(), ServerError<E>>
    where
        F: FnOnce(StartupContext) -> Fut,
        Fut: Future<Output = Result<ServerParts<E>, E>>,
        S: Future<Output = ()> + Send + 'static,
        E: Send + 'static,
    {
        let listener = tokio::net::TcpListener::bind(self.bind).await?;
        self.serve_with_shutdown(listener, shutdown_trigger, build)
            .await
    }

    /// Serves a [`ServerParts`] using an already-bound [`tokio::net::TcpListener`] and custom
    /// shutdown trigger.
    pub async fn serve_with_shutdown<F, Fut, S, E>(
        self,
        listener: tokio::net::TcpListener,
        shutdown_trigger: S,
        build: F,
    ) -> Result<(), ServerError<E>>
    where
        F: FnOnce(StartupContext) -> Fut,
        Fut: Future<Output = Result<ServerParts<E>, E>>,
        S: Future<Output = ()> + Send + 'static,
        E: Send + 'static,
    {
        let local_addr = listener.local_addr()?;
        let ctx = StartupContext::with_readiness_intervals(
            self.readiness_refresh_interval,
            self.readiness_max_age,
        );
        let lifecycle = Arc::clone(&ctx.lifecycle);
        let readiness = ctx.readiness.clone();

        let ServerParts {
            router,
            mut supervisor,
            before_drain: build_before_drain,
            after_drain: build_after_drain,
        } = match build(ctx).await {
            Ok(parts) => parts,
            Err(err) => {
                lifecycle.begin_shutdown();
                return Err(ServerError::Build(err));
            }
        };

        supervisor.attach_lifecycle(Arc::clone(&lifecycle));

        let mut before_drain = self.before_drain;
        before_drain.extend(build_before_drain);

        let mut after_drain = build_after_drain;
        after_drain.extend(self.after_drain);

        let early_exit_fired = Arc::new(AtomicBool::new(false));
        let early_exit_flag = Arc::clone(&early_exit_fired);
        let early_exit = supervisor.early_exit();
        let mut trigger: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async move {
            tokio::select! {
                biased;
                () = early_exit => {
                    early_exit_flag.store(true, Ordering::Release);
                    tracing::warn!("supervised background task exited; beginning graceful shutdown");
                }
                () = shutdown_trigger => {}
            }
        });

        let mut shutdown_before_serve = false;
        if !readiness.is_empty() {
            let refresh_fut = readiness.refresh_all();
            tokio::pin!(refresh_fut);
            tokio::select! {
                biased;
                () = &mut trigger => {
                    shutdown_before_serve = true;
                    lifecycle.begin_shutdown();
                }
                _report = &mut refresh_fut => {}
            }
        }

        if !shutdown_before_serve {
            tokio::select! {
                biased;
                () = &mut trigger => {
                    shutdown_before_serve = true;
                    lifecycle.begin_shutdown();
                }
                () = std::future::ready(()) => {}
            }
        }

        if lifecycle.is_shutting_down() {
            shutdown_before_serve = true;
        }

        let serve_result = if shutdown_before_serve {
            drop(listener);
            lifecycle.begin_shutdown();
            if before_drain.is_empty() {
                Ok(())
            } else {
                match tokio::time::timeout(self.drain_timeout, run_shutdown_hooks(&before_drain))
                    .await
                {
                    Ok(()) => Ok(()),
                    Err(_) => {
                        tracing::warn!(
                            timeout_secs = self.drain_timeout.as_secs(),
                            "before_drain hook timed out during startup shutdown; forcing exit"
                        );
                        Err(ServeError::DrainTimeout {
                            timeout_secs: self.drain_timeout.as_secs(),
                        })
                    }
                }
            }
        } else {
            if !readiness.is_empty() {
                readiness.spawn_refresh(&mut supervisor);
            }
            tracing::info!(address = %local_addr, "HTTP server listening");

            serve_with_graceful_shutdown_and_before_drain(
                listener,
                router,
                Arc::clone(&lifecycle),
                trigger,
                before_drain,
                self.drain_timeout,
            )
            .await
        };

        lifecycle.begin_shutdown();

        let cleanup_timeout = self.cleanup_timeout.unwrap_or(self.drain_timeout);
        let cleanup_deadline =
            svrkit_runtime::checked_deadline(tokio::time::Instant::now(), cleanup_timeout);
        let cleanup_outcome: Result<Result<(), TaskSupervisionError<E>>, ServerError<E>> =
            match tokio::time::timeout_at(cleanup_deadline, async {
                run_shutdown_hooks(&after_drain).await;
                supervisor.join_all().await
            })
            .await
            {
                Ok(task_res) => Ok(task_res),
                Err(_) => {
                    tracing::warn!(
                        timeout_secs = cleanup_timeout.as_secs(),
                        "shutdown cleanup timeout exceeded; aborting remaining supervised tasks"
                    );
                    supervisor.abort_all();
                    Err(ServerError::CleanupTimeout {
                        timeout_secs: cleanup_timeout.as_secs(),
                    })
                }
            };

        if early_exit_fired.load(Ordering::Acquire)
            && let Ok(Err(task_err)) = cleanup_outcome
        {
            return Err(ServerError::Task(task_err));
        }

        serve_result?;
        cleanup_outcome??;
        Ok(())
    }
}
