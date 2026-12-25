#![forbid(unsafe_code)]
//! Graceful Axum HTTP server, bootstrap context, and explicit telemetry / TLS helpers.
//!
//! Runtime primitives (`Lifecycle`, `ShutdownSignal`, `ReadinessRegistry`, `TaskSupervisor`)
//! live in `svrkit-runtime`, and standard `/health/live` & `/health/ready` routes live in
//! `svrkit-axum::health`.

#[cfg(feature = "telemetry")]
pub mod telemetry;
#[cfg(feature = "rustls-ring")]
pub mod tls;

use std::fmt;
use std::future::{Future, IntoFuture as _};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use svrkit_runtime::{
    DEFAULT_READINESS_MAX_AGE, DEFAULT_READINESS_REFRESH_INTERVAL, Lifecycle, ReadinessRegistry,
    ShutdownListener, ShutdownSignal, TaskSupervisionError, TaskSupervisor,
};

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
struct OnceShutdownHook {
    inner: Arc<Mutex<Option<ShutdownHook>>>,
}

impl OnceShutdownHook {
    fn new<F, Fut>(hook: F) -> Self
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

async fn run_shutdown_hooks(hooks: &[OnceShutdownHook]) {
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

async fn serve_with_graceful_shutdown_and_before_drain<F>(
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

/// Lifecycle primitives pre-allocated by [`Server`] before application construction,
/// eliminating circular bootstrap dependencies between router state, readiness probes, and
/// background workers.
#[derive(Debug)]
pub struct StartupContext {
    pub lifecycle: Arc<Lifecycle>,
    pub shutdown: ShutdownSignal,
    pub readiness: ReadinessRegistry,
}

impl Default for StartupContext {
    fn default() -> Self {
        Self::new()
    }
}

impl StartupContext {
    /// Creates a [`StartupContext`] with default readiness intervals.
    #[must_use]
    pub fn new() -> Self {
        Self::with_readiness_intervals(
            DEFAULT_READINESS_REFRESH_INTERVAL,
            DEFAULT_READINESS_MAX_AGE,
        )
    }

    /// Creates a [`StartupContext`] with custom readiness intervals sharing the same
    /// [`ShutdownSignal`].
    #[must_use]
    pub fn with_readiness_intervals(refresh_interval: Duration, max_age: Duration) -> Self {
        let lifecycle = Arc::new(Lifecycle::default());
        let shutdown = lifecycle.signal();
        let readiness =
            ReadinessRegistry::with_intervals(shutdown.clone(), refresh_interval, max_age);
        Self {
            lifecycle,
            shutdown,
            readiness,
        }
    }
}

/// Output of an application build callback passed to [`Server::run`],
/// [`Server::run_with_shutdown`], and [`Server::serve_with_shutdown`], bundling the router,
/// [`TaskSupervisor`], and optional async `before_drain` / `after_drain` hooks.
pub struct ServerParts<E: 'static = String> {
    pub router: axum::Router,
    pub supervisor: TaskSupervisor<E>,
    before_drain: Vec<OnceShutdownHook>,
    after_drain: Vec<OnceShutdownHook>,
}

impl<E: 'static> fmt::Debug for ServerParts<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerParts")
            .field("supervisor_len", &self.supervisor.len())
            .field("before_drain_len", &self.before_drain.len())
            .field("after_drain_len", &self.after_drain.len())
            .finish()
    }
}

impl<E: 'static> ServerParts<E> {
    /// Creates a [`ServerParts`] from an Axum [`axum::Router`] and a [`TaskSupervisor`].
    #[must_use]
    pub fn new(router: axum::Router, supervisor: TaskSupervisor<E>) -> Self {
        Self {
            router,
            supervisor,
            before_drain: Vec::new(),
            after_drain: Vec::new(),
        }
    }

    /// Creates a [`ServerParts`] from an Axum [`axum::Router`] with an empty [`TaskSupervisor`],
    /// suitable for applications that do not spawn custom background tasks.
    #[must_use]
    pub fn from_router(router: axum::Router) -> Self {
        Self::new(router, TaskSupervisor::new())
    }

    /// Appends an async hook executed immediately once shutdown begins (signal or critical task
    /// exit), after `lifecycle.begin_shutdown()` marks readiness unready and concurrently with
    /// HTTP connection drain, within the server's `drain_timeout` budget.
    ///
    /// Use this to close active SSE hubs or long-lived streams so HTTP drain completes promptly
    /// without hitting [`ServeError::DrainTimeout`]. Multiple calls execute in registration order
    /// and each hook executes at most once.
    #[must_use]
    pub fn with_before_drain<F, Fut>(mut self, hook: F) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.before_drain.push(OnceShutdownHook::new(hook));
        self
    }

    /// Appends an async cleanup hook executed AFTER HTTP connection drain completes (or times out)
    /// and BEFORE `supervisor.join_all()`, inside the server's cleanup timeout budget.
    ///
    /// Multiple calls append in registration order without overwriting previous hooks, and each
    /// hook executes at most once.
    #[must_use]
    pub fn with_after_drain<F, Fut>(mut self, hook: F) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.after_drain.push(OnceShutdownHook::new(hook));
        self
    }
}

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

/// High-level HTTP server orchestrating bootstrap, automatic [`ReadinessRegistry`] initial
/// refresh and supervised periodic refresh, OS signal handling, dual-phase graceful drain
/// (`before_drain` / `after_drain`), bounded shutdown budgets, and supervised task cleanup.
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
    /// shutdown, without requiring a custom build closure or manual [`TaskSupervisor`].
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
    ///
    /// Lifecycle sequence:
    /// 1. Constructs [`StartupContext`] with a single [`ReadinessRegistry`] sharing the server's
    ///    [`ShutdownSignal`] and configured readiness intervals.
    /// 2. Runs `build(ctx)` so the application registers routes, background workers, and probes.
    /// 3. When probes are registered, performs a single initial [`ReadinessRegistry::refresh_all`]
    ///    (cancellable immediately by `shutdown_trigger` or [`TaskSupervisor::early_exit`]) and
    ///    then schedules [`ReadinessRegistry::spawn_refresh`] onto the [`TaskSupervisor`] (which
    ///    waits one full refresh interval before its first periodic tick, avoiding duplicate
    ///    startup probes). When no probes are registered, skips spawning a refresh task.
    /// 4. On signal or [`TaskSupervisor::early_exit`], calls `lifecycle.begin_shutdown()`
    ///    immediately so readiness snapshots report not-ready (`503 SERVICE_NOT_READY`) and any
    ///    in-flight probes abort promptly.
    /// 5. Within `drain_timeout`, runs `before_drain` hooks concurrently with HTTP graceful
    ///    connection drain.
    /// 6. Within `cleanup_timeout` (defaulting to `drain_timeout`), runs `after_drain` hooks FIRST
    ///    and `supervisor.join_all()` SECOND; aborts remaining tasks if the cleanup deadline
    ///    expires.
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

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use axum::Router;
    use axum::routing::get;
    use svrkit_runtime::ReadinessCode;
    use tokio::sync::{Notify, oneshot};

    use super::*;

    #[tokio::test]
    async fn server_runs_and_drains_gracefully_with_supervised_tasks_and_empty_readiness() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let worker_exited = Arc::new(AtomicBool::new(false));
        let worker_exited_clone = Arc::clone(&worker_exited);
        let (reg_tx, reg_rx) = oneshot::channel::<ReadinessRegistry>();

        let server = Server::new(addr).with_drain_timeout(Duration::from_secs(2));
        let server_task = tokio::spawn(async move {
            server
                .serve_with_shutdown(
                    listener,
                    async move {
                        let _ = stop_rx.await;
                    },
                    move |ctx| async move {
                        assert!(ctx.readiness.is_empty());
                        assert!(ctx.readiness.is_ready());
                        let _ = reg_tx.send(ctx.readiness.clone());

                        let readiness = ctx.readiness.clone();
                        let shutdown = ctx.shutdown.clone();
                        let mut supervisor =
                            TaskSupervisor::<String>::with_lifecycle(Arc::clone(&ctx.lifecycle));
                        supervisor.spawn_critical("worker", async move {
                            shutdown.cancelled().await;
                            worker_exited_clone.store(true, Ordering::Release);
                            Ok(())
                        });

                        let app = Router::new().route(
                            "/ready",
                            get(move || {
                                let r = readiness.clone();
                                async move { if r.is_ready() { "ready" } else { "not-ready" } }
                            }),
                        );
                        Ok(ServerParts::new(app, supervisor))
                    },
                )
                .await
        });

        let readiness = reg_rx.await.expect("registry received");
        assert!(readiness.is_ready());

        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = stop_tx.send(());
        server_task.await.expect("join").expect("serve ok");
        assert!(worker_exited.load(Ordering::Acquire));
        assert!(!readiness.is_ready());
        assert_eq!(readiness.snapshot().code, ReadinessCode::ShuttingDown);
    }

    #[tokio::test]
    async fn server_runs_after_drain_before_supervisor_join_all() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let hook_done = Arc::new(Notify::new());

        let events_for_build = Arc::clone(&events);
        let hook_done_for_build = Arc::clone(&hook_done);

        let server = Server::new(addr).with_drain_timeout(Duration::from_secs(2));
        let server_task = tokio::spawn(async move {
            server
                .serve_with_shutdown(
                    listener,
                    async move {
                        let _ = stop_rx.await;
                    },
                    move |ctx| async move {
                        let shutdown = ctx.shutdown.clone();
                        let events_worker = Arc::clone(&events_for_build);
                        let hook_done_worker = Arc::clone(&hook_done_for_build);

                        let mut supervisor =
                            TaskSupervisor::<String>::with_lifecycle(Arc::clone(&ctx.lifecycle));
                        supervisor.spawn_critical("worker", async move {
                            shutdown.cancelled().await;
                            // Wait until the after_drain hook signals completion, proving
                            // after_drain runs BEFORE supervisor.join_all() blocks on workers.
                            hook_done_worker.notified().await;
                            if let Ok(mut log) = events_worker.lock() {
                                log.push("worker_joined");
                            }
                            Ok(())
                        });

                        let events_hook = Arc::clone(&events_for_build);
                        let hook_done_signal = Arc::clone(&hook_done_for_build);
                        let router = Router::new().route("/ping", get(|| async { "pong" }));

                        Ok(
                            ServerParts::new(router, supervisor).with_after_drain(
                                async move || {
                                    if let Ok(mut log) = events_hook.lock() {
                                        log.push("after_drain");
                                    }
                                    hook_done_signal.notify_waiters();
                                },
                            ),
                        )
                    },
                )
                .await
        });

        tokio::time::sleep(Duration::from_millis(25)).await;
        let _ = stop_tx.send(());
        server_task.await.expect("join").expect("serve ok");

        let recorded = events.lock().expect("lock").clone();
        assert_eq!(recorded, vec!["after_drain", "worker_joined"]);
    }

    #[tokio::test]
    async fn server_auto_refreshes_once_on_startup_propagates_custom_interval_and_marks_unready_on_shutdown()
     {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let (reg_tx, reg_rx) = oneshot::channel::<ReadinessRegistry>();
        let probe_runs = Arc::new(AtomicUsize::new(0));
        let probe_runs_for_build = Arc::clone(&probe_runs);

        let custom_interval = Duration::from_millis(70);
        let server = Server::new(addr)
            .with_drain_timeout(Duration::from_secs(2))
            .with_readiness_intervals(custom_interval, Duration::from_secs(5));

        let server_task = tokio::spawn(async move {
            server
                .serve_with_shutdown(
                    listener,
                    async move {
                        let _ = stop_rx.await;
                    },
                    move |ctx| async move {
                        assert_eq!(ctx.readiness.refresh_interval(), custom_interval);
                        ctx.readiness
                            .register_critical("db", Duration::from_secs(1), move || {
                                let runs = Arc::clone(&probe_runs_for_build);
                                async move {
                                    runs.fetch_add(1, Ordering::AcqRel);
                                    Ok::<(), &'static str>(())
                                }
                            })
                            .expect("register db");
                        let _ = reg_tx.send(ctx.readiness.clone());

                        let router = Router::new().route("/ping", get(|| async { "pong" }));
                        Ok::<_, String>(ServerParts::from_router(router))
                    },
                )
                .await
        });

        let registry = reg_rx.await.expect("registry received");

        // Wait briefly for initial refresh_all to finish, then confirm NO duplicate initial tick.
        tokio::time::timeout(Duration::from_millis(300), async {
            while !registry.is_ready() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("initial refresh marks registry ready");

        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(
            probe_runs.load(Ordering::Acquire),
            1,
            "initial startup refresh must not be duplicated by spawn_refresh"
        );

        // Wait for custom periodic interval (70ms) to drive subsequent refreshes (far faster than 5s default).
        tokio::time::timeout(Duration::from_millis(400), async {
            while probe_runs.load(Ordering::Acquire) < 3 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("custom refresh interval must drive periodic probe executions");

        let _ = stop_tx.send(());
        server_task.await.expect("join").expect("serve ok");
        assert!(!registry.is_ready());
        assert_eq!(registry.snapshot().code, ReadinessCode::ShuttingDown);
    }

    #[tokio::test]
    async fn slow_startup_probe_aborts_promptly_when_shutdown_triggers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let (probe_started_tx, probe_started_rx) = oneshot::channel::<()>();
        let probe_started_tx = Arc::new(Mutex::new(Some(probe_started_tx)));

        let before_ran = Arc::new(AtomicBool::new(false));
        let after_ran = Arc::new(AtomicBool::new(false));
        let worker_exited = Arc::new(AtomicBool::new(false));
        let probe_dropped = Arc::new(AtomicBool::new(false));
        let before_flag = Arc::clone(&before_ran);
        let after_flag = Arc::clone(&after_ran);
        let worker_flag = Arc::clone(&worker_exited);
        let probe_dropped_flag = Arc::clone(&probe_dropped);

        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let server = Server::new(addr)
            .with_drain_timeout(Duration::from_millis(300))
            .with_cleanup_timeout(Duration::from_millis(300));

        let started = tokio::time::Instant::now();
        let server_task = tokio::spawn(async move {
            server
                .serve_with_shutdown(
                    listener,
                    async move {
                        let _ = stop_rx.await;
                    },
                    move |ctx| async move {
                        let started_tx = Arc::clone(&probe_started_tx);
                        let probe_dropped_flag = Arc::clone(&probe_dropped_flag);
                        ctx.readiness
                            .register_critical(
                                "slow-startup-dep",
                                Duration::from_secs(60),
                                move || {
                                    let started_tx = Arc::clone(&started_tx);
                                    let probe_dropped_flag = Arc::clone(&probe_dropped_flag);
                                    async move {
                                        let _guard = DropFlag(probe_dropped_flag);
                                        if let Some(tx) = started_tx.lock().expect("lock").take() {
                                            let _ = tx.send(());
                                        }
                                        std::future::pending::<Result<(), &'static str>>().await
                                    }
                                },
                            )
                            .expect("register slow probe");

                        let shutdown = ctx.shutdown.clone();
                        let mut supervisor =
                            TaskSupervisor::<String>::with_lifecycle(Arc::clone(&ctx.lifecycle));
                        supervisor.spawn_critical("bg-worker", async move {
                            shutdown.cancelled().await;
                            worker_flag.store(true, Ordering::Release);
                            Ok(())
                        });

                        let router = Router::new().route("/ping", get(|| async { "pong" }));
                        Ok(ServerParts::new(router, supervisor)
                            .with_before_drain(move || async move {
                                before_flag.store(true, Ordering::Release);
                            })
                            .with_after_drain(move || async move {
                                after_flag.store(true, Ordering::Release);
                            }))
                    },
                )
                .await
        });

        probe_started_rx
            .await
            .expect("slow startup probe entered in-flight");
        let _ = stop_tx.send(());

        tokio::time::timeout(Duration::from_millis(500), server_task)
            .await
            .expect("shutdown during slow startup probe must not hang")
            .expect("join")
            .expect("clean shutdown");

        assert!(started.elapsed() < Duration::from_millis(500));
        assert!(before_ran.load(Ordering::Acquire));
        assert!(after_ran.load(Ordering::Acquire));
        assert!(worker_exited.load(Ordering::Acquire));
        tokio::time::timeout(Duration::from_millis(300), async {
            while !probe_dropped.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("slow startup probe future must be aborted and dropped");
    }

    #[tokio::test]
    async fn build_failure_signals_shutdown_and_cleans_up_without_leaking_handles() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let (reg_tx, reg_rx) = oneshot::channel::<ReadinessRegistry>();
        let (bg_done_tx, bg_done_rx) = oneshot::channel::<()>();
        let bg_done_tx = Arc::new(Mutex::new(Some(bg_done_tx)));

        let err = Server::new(addr)
            .serve_with_shutdown(listener, std::future::pending::<()>(), move |ctx| {
                let bg_done_tx = Arc::clone(&bg_done_tx);
                async move {
                    let _ = reg_tx.send(ctx.readiness.clone());
                    let shutdown = ctx.shutdown.clone();
                    tokio::spawn(async move {
                        shutdown.cancelled().await;
                        if let Some(tx) = bg_done_tx.lock().expect("lock").take() {
                            let _ = tx.send(());
                        }
                    });
                    Err::<ServerParts<String>, String>("config failed".to_owned())
                }
            })
            .await
            .expect_err("build failure must propagate");

        assert!(matches!(err, ServerError::Build(ref msg) if msg == "config failed"));
        let registry = reg_rx.await.expect("registry captured");
        assert!(!registry.is_ready());
        assert_eq!(registry.snapshot().code, ReadinessCode::ShuttingDown);
        tokio::time::timeout(Duration::from_millis(300), bg_done_rx)
            .await
            .expect("build failure must cancel shutdown signal so background handles exit")
            .expect("bg done");
    }

    #[tokio::test]
    async fn early_exit_during_slow_startup_probe_aborts_probe_and_reports_root_cause() {
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let (probe_started_tx, probe_started_rx) = oneshot::channel::<()>();
        let probe_started_tx = Arc::new(Mutex::new(Some(probe_started_tx)));
        let (crash_tx, crash_rx) = oneshot::channel::<()>();
        let probe_dropped = Arc::new(AtomicBool::new(false));
        let probe_dropped_build = Arc::clone(&probe_dropped);

        let server = Server::new(addr)
            .with_drain_timeout(Duration::from_millis(300))
            .with_cleanup_timeout(Duration::from_millis(300));
        let server_task = tokio::spawn(async move {
            server
                .serve_with_shutdown(
                    listener,
                    std::future::pending::<()>(),
                    move |ctx| async move {
                        let started_tx = Arc::clone(&probe_started_tx);
                        let dropped_flag = Arc::clone(&probe_dropped_build);
                        ctx.readiness
                            .register_critical(
                                "hanging-startup",
                                Duration::from_secs(60),
                                move || {
                                    let started_tx = Arc::clone(&started_tx);
                                    let dropped_flag = Arc::clone(&dropped_flag);
                                    async move {
                                        let _guard = DropFlag(dropped_flag);
                                        if let Some(tx) = started_tx.lock().expect("lock").take() {
                                            let _ = tx.send(());
                                        }
                                        std::future::pending::<Result<(), &'static str>>().await
                                    }
                                },
                            )
                            .expect("register probe");

                        let mut supervisor =
                            TaskSupervisor::<String>::with_lifecycle(Arc::clone(&ctx.lifecycle));
                        supervisor.spawn_critical("startup-crasher", async move {
                            let _ = crash_rx.await;
                            Err("startup worker crashed".to_owned())
                        });

                        let router = Router::new().route("/ping", get(|| async { "pong" }));
                        Ok(ServerParts::new(router, supervisor))
                    },
                )
                .await
        });

        probe_started_rx.await.expect("slow probe started");
        let _ = crash_tx.send(());

        let err = tokio::time::timeout(Duration::from_millis(500), server_task)
            .await
            .expect("early_exit during slow startup probe must not hang")
            .expect("join")
            .expect_err("root cause task error must surface");
        assert!(matches!(
            err,
            ServerError::Task(TaskSupervisionError::Task(ref msg)) if msg == "startup worker crashed"
        ));
        tokio::time::timeout(Duration::from_millis(300), async {
            while !probe_dropped.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("hanging startup probe must be aborted on early_exit");
    }
}
