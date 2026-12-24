#![forbid(unsafe_code)]
//! Graceful Axum HTTP server host, bootstrap context, standard `/health/live` & `/health/ready`
//! routes, explicit telemetry helpers, and runtime lifecycle/readiness/supervision re-exports.

pub mod health;
pub mod telemetry;

use std::fmt;
use std::future::{Future, IntoFuture as _};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub use health::{
    HEALTH_CODE_LIVE, HEALTH_CODE_NOT_READY, HEALTH_CODE_READY, HEALTH_LIVE_PATH,
    HEALTH_READY_PATH, HealthInfo, HealthLiveResponse, HealthReadyResponse, HealthRoutes,
    ReadinessSource, health_router, liveness_response, liveness_router, readiness_response,
    readiness_router,
};
pub use svrkit_core::{
    OriginTlsPolicy, OriginValidationError, PureOrigin, parse_allowed_origins,
    validate_allowed_origins,
};
pub use svrkit_runtime::{
    CancelOnDrop, CancelToken, CancelledError, DEFAULT_READINESS_MAX_AGE,
    DEFAULT_READINESS_REFRESH_INTERVAL, EpochClock, Lifecycle, OneShotFailurePolicy, PeriodicTask,
    ProbeCheckResult, ProbeCriticality, ProbeDiagnostic, ProbeOutcome, ProbeSpec,
    PublicReadinessSnapshot, Readiness, ReadinessCode, ReadinessMonitor,
    ReadinessRegistrationError, ReadinessRegistry, ReadinessReport, ReadinessSnapshot,
    ReadinessState, ShutdownListener, ShutdownSignal, TaskSupervisionError, TaskSupervisor,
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
            let drain_deadline = tokio::time::Instant::now() + drain_timeout;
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

/// Lifecycle primitives pre-allocated by [`ServerHost`] before application construction,
/// eliminating circular bootstrap dependencies between router state and background monitors.
#[derive(Debug)]
pub struct HostContext {
    pub lifecycle: Arc<Lifecycle>,
    pub shutdown: ShutdownSignal,
    pub readiness: ReadinessMonitor,
}

impl Default for HostContext {
    fn default() -> Self {
        Self::new()
    }
}

impl HostContext {
    /// Creates a [`HostContext`] with default readiness intervals.
    #[must_use]
    pub fn new() -> Self {
        Self::with_readiness_intervals(
            DEFAULT_READINESS_REFRESH_INTERVAL,
            DEFAULT_READINESS_MAX_AGE,
        )
    }

    /// Creates a [`HostContext`] with custom readiness intervals.
    #[must_use]
    pub fn with_readiness_intervals(refresh_interval: Duration, max_age: Duration) -> Self {
        let lifecycle = Arc::new(Lifecycle::default());
        let shutdown = lifecycle.signal();
        let readiness =
            ReadinessMonitor::with_intervals(lifecycle.signal(), refresh_interval, max_age);
        Self {
            lifecycle,
            shutdown,
            readiness,
        }
    }
}

/// Output of an application build callback passed to [`ServerHost::run_build`] and
/// [`ServerHost::serve_build_with_shutdown`], bundling the router, [`TaskSupervisor`], and
/// optional async `before_drain` / `after_drain` (legacy `on_shutdown`) hooks.
pub struct HostBuild<E: 'static = String> {
    pub router: axum::Router,
    pub supervisor: TaskSupervisor<E>,
    before_drain: Vec<OnceShutdownHook>,
    after_drain: Vec<OnceShutdownHook>,
}

impl<E: 'static> fmt::Debug for HostBuild<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostBuild")
            .field("supervisor_len", &self.supervisor.len())
            .field("before_drain_len", &self.before_drain.len())
            .field("after_drain_len", &self.after_drain.len())
            .finish()
    }
}

impl<E: 'static> HostBuild<E> {
    /// Creates a [`HostBuild`] from an Axum [`axum::Router`] and a [`TaskSupervisor`].
    #[must_use]
    pub fn new(router: axum::Router, supervisor: TaskSupervisor<E>) -> Self {
        Self {
            router,
            supervisor,
            before_drain: Vec::new(),
            after_drain: Vec::new(),
        }
    }

    /// Appends an async hook executed immediately once shutdown begins (signal or critical task
    /// exit), after `lifecycle.begin_shutdown()` marks readiness unready and concurrently with
    /// HTTP connection drain, within the host's `drain_timeout` budget.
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
    /// and BEFORE `supervisor.join_all()`, inside the host's cleanup timeout budget.
    ///
    /// Multiple calls (including legacy [`HostBuild::with_on_shutdown`]) append in registration
    /// order without overwriting previous hooks, and each hook executes at most once.
    #[must_use]
    pub fn with_after_drain<F, Fut>(mut self, hook: F) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.after_drain.push(OnceShutdownHook::new(hook));
        self
    }

    /// Legacy `0.2` alias for [`HostBuild::with_after_drain`].
    ///
    /// Appends an async shutdown hook executed after `lifecycle.begin_shutdown()` and HTTP
    /// drain, and BEFORE `supervisor.join_all()`, inside the host cleanup timeout. Combining
    /// `with_on_shutdown` and `with_after_drain` preserves every registered hook in order.
    #[must_use]
    pub fn with_on_shutdown<F, Fut>(self, hook: F) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.with_after_drain(hook)
    }
}

/// Errors returned by [`ServerHost::run`] and [`ServerHost::run_build`].
#[derive(Debug, thiserror::Error)]
pub enum HostError<E = String> {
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

/// High-level HTTP server host orchestrating bootstrap, OS signal handling, dual-phase graceful
/// drain (`before_drain` / `after_drain`), bounded shutdown budgets, and supervised task cleanup.
#[derive(Debug, Clone)]
pub struct ServerHost {
    bind: SocketAddr,
    drain_timeout: Duration,
    cleanup_timeout: Option<Duration>,
    readiness_refresh_interval: Duration,
    readiness_max_age: Duration,
    before_drain: Vec<OnceShutdownHook>,
    after_drain: Vec<OnceShutdownHook>,
}

impl ServerHost {
    /// Creates a new [`ServerHost`] bound to `bind` with [`GRACEFUL_SHUTDOWN_TIMEOUT`].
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
    /// unless [`ServerHost::with_cleanup_timeout`] is set).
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

    /// Overrides the readiness probe refresh interval and staleness window.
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

    /// Appends a host-level `before_drain` hook executed immediately on shutdown trigger (after
    /// `lifecycle.begin_shutdown()`), before any [`HostBuild::with_before_drain`] hooks, within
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

    /// Appends a host-level `after_drain` hook executed after HTTP drain and [`HostBuild`]
    /// `after_drain` / `on_shutdown` hooks, and BEFORE `supervisor.join_all()`, within the
    /// cleanup timeout budget. Each hook executes at most once.
    #[must_use]
    pub fn with_after_drain<F, Fut>(mut self, hook: F) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.after_drain.push(OnceShutdownHook::new(hook));
        self
    }

    /// Builds the application with a pre-created [`HostContext`], installs OS signal listeners,
    /// binds `self.bind`, serves traffic, and cleanly drains supervised tasks on shutdown.
    pub async fn run<F, Fut, E>(self, build: F) -> Result<(), HostError<E>>
    where
        F: FnOnce(HostContext) -> Fut,
        Fut: Future<Output = Result<(axum::Router, TaskSupervisor<E>), E>>,
        E: Send + 'static,
    {
        let signals = ShutdownListener::install()?;
        self.run_with_shutdown(signals.wait(), build).await
    }

    /// Same as [`ServerHost::run`], using a caller-provided `shutdown_trigger` future.
    pub async fn run_with_shutdown<F, Fut, S, E>(
        self,
        shutdown_trigger: S,
        build: F,
    ) -> Result<(), HostError<E>>
    where
        F: FnOnce(HostContext) -> Fut,
        Fut: Future<Output = Result<(axum::Router, TaskSupervisor<E>), E>>,
        S: Future<Output = ()> + Send + 'static,
        E: Send + 'static,
    {
        let listener = tokio::net::TcpListener::bind(self.bind).await?;
        self.serve_listener_with_shutdown(listener, shutdown_trigger, build)
            .await
    }

    /// Serves using an already-bound [`tokio::net::TcpListener`] and custom shutdown trigger.
    pub async fn serve_listener_with_shutdown<F, Fut, S, E>(
        self,
        listener: tokio::net::TcpListener,
        shutdown_trigger: S,
        build: F,
    ) -> Result<(), HostError<E>>
    where
        F: FnOnce(HostContext) -> Fut,
        Fut: Future<Output = Result<(axum::Router, TaskSupervisor<E>), E>>,
        S: Future<Output = ()> + Send + 'static,
        E: Send + 'static,
    {
        self.serve_build_with_shutdown(listener, shutdown_trigger, move |ctx| async move {
            let (router, supervisor) = build(ctx).await?;
            Ok(HostBuild::new(router, supervisor))
        })
        .await
    }

    /// Same as [`ServerHost::run`], accepting a [`HostBuild`] with optional `before_drain`,
    /// `after_drain`, and `on_shutdown` hooks.
    pub async fn run_build<F, Fut, E>(self, build: F) -> Result<(), HostError<E>>
    where
        F: FnOnce(HostContext) -> Fut,
        Fut: Future<Output = Result<HostBuild<E>, E>>,
        E: Send + 'static,
    {
        let signals = ShutdownListener::install()?;
        self.run_build_with_shutdown(signals.wait(), build).await
    }

    /// Same as [`ServerHost::run_build`], using a caller-provided `shutdown_trigger` future.
    pub async fn run_build_with_shutdown<F, Fut, S, E>(
        self,
        shutdown_trigger: S,
        build: F,
    ) -> Result<(), HostError<E>>
    where
        F: FnOnce(HostContext) -> Fut,
        Fut: Future<Output = Result<HostBuild<E>, E>>,
        S: Future<Output = ()> + Send + 'static,
        E: Send + 'static,
    {
        let listener = tokio::net::TcpListener::bind(self.bind).await?;
        self.serve_build_with_shutdown(listener, shutdown_trigger, build)
            .await
    }

    /// Serves a [`HostBuild`] using an already-bound [`tokio::net::TcpListener`] and custom
    /// shutdown trigger.
    ///
    /// Shutdown sequence:
    /// 1. On signal or [`TaskSupervisor::early_exit`], calls `lifecycle.begin_shutdown()`
    ///    immediately so readiness probes report not-ready (`503 SERVICE_NOT_READY`).
    /// 2. Within `drain_timeout`, runs `before_drain` hooks (to close active SSE/long-lived
    ///    streams) concurrently with HTTP graceful connection drain.
    /// 3. Within `cleanup_timeout` (defaulting to `drain_timeout`), runs `after_drain` /
    ///    `on_shutdown` hooks FIRST and `supervisor.join_all()` SECOND; aborts remaining tasks if
    ///    the cleanup deadline expires.
    pub async fn serve_build_with_shutdown<F, Fut, S, E>(
        self,
        listener: tokio::net::TcpListener,
        shutdown_trigger: S,
        build: F,
    ) -> Result<(), HostError<E>>
    where
        F: FnOnce(HostContext) -> Fut,
        Fut: Future<Output = Result<HostBuild<E>, E>>,
        S: Future<Output = ()> + Send + 'static,
        E: Send + 'static,
    {
        let ctx = HostContext::with_readiness_intervals(
            self.readiness_refresh_interval,
            self.readiness_max_age,
        );
        let lifecycle = Arc::clone(&ctx.lifecycle);

        let HostBuild {
            router,
            mut supervisor,
            before_drain: build_before_drain,
            after_drain: build_after_drain,
        } = build(ctx).await.map_err(HostError::Build)?;
        let local_addr = listener.local_addr()?;
        tracing::info!(address = %local_addr, "HTTP server listening");

        let mut before_drain = self.before_drain;
        before_drain.extend(build_before_drain);

        let mut after_drain = build_after_drain;
        after_drain.extend(self.after_drain);

        let early_exit_fired = Arc::new(AtomicBool::new(false));
        let early_exit_flag = Arc::clone(&early_exit_fired);
        let early_exit = supervisor.early_exit();
        let trigger = async move {
            tokio::select! {
                biased;
                () = early_exit => {
                    early_exit_flag.store(true, Ordering::Release);
                    tracing::warn!("supervised background task exited; beginning graceful shutdown");
                }
                () = shutdown_trigger => {}
            }
        };

        let serve_result = serve_with_graceful_shutdown_and_before_drain(
            listener,
            router,
            Arc::clone(&lifecycle),
            trigger,
            before_drain,
            self.drain_timeout,
        )
        .await;

        lifecycle.begin_shutdown();

        let cleanup_timeout = self.cleanup_timeout.unwrap_or(self.drain_timeout);
        let cleanup_deadline = tokio::time::Instant::now() + cleanup_timeout;
        let cleanup_outcome: Result<Result<(), TaskSupervisionError<E>>, HostError<E>> =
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
                    Err(HostError::CleanupTimeout {
                        timeout_secs: cleanup_timeout.as_secs(),
                    })
                }
            };

        if early_exit_fired.load(Ordering::Acquire)
            && let Ok(Err(task_err)) = cleanup_outcome
        {
            return Err(HostError::Task(task_err));
        }

        serve_result?;
        cleanup_outcome??;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use axum::Router;
    use axum::routing::get;
    use tokio::sync::Notify;

    use super::*;

    #[tokio::test]
    async fn server_host_runs_and_drains_gracefully_with_supervised_tasks() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let worker_exited = Arc::new(AtomicBool::new(false));
        let worker_exited_clone = Arc::clone(&worker_exited);

        let host = ServerHost::new(addr).with_drain_timeout(Duration::from_secs(2));
        let server_task = tokio::spawn(async move {
            host.serve_listener_with_shutdown(
                listener,
                async move {
                    let _ = stop_rx.await;
                },
                move |ctx| async move {
                    ctx.readiness
                        .refresh_once(|| async { Ok::<(), &'static str>(()) })
                        .await
                        .expect("refresh");
                    let readiness = ctx.readiness.handle();
                    let shutdown = ctx.shutdown.clone();
                    let mut supervisor = TaskSupervisor::<String>::new();
                    supervisor.spawn_infallible(async move {
                        shutdown.cancelled().await;
                        worker_exited_clone.store(true, Ordering::Release);
                    });

                    let app = Router::new().route(
                        "/ready",
                        get(move || {
                            let r = readiness.clone();
                            async move { if r.is_ready() { "ready" } else { "not-ready" } }
                        }),
                    );
                    Ok((app, supervisor))
                },
            )
            .await
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ = stop_tx.send(());
        server_task.await.expect("join").expect("serve ok");
        assert!(worker_exited.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn host_build_runs_on_shutdown_before_supervisor_join_all() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let hook_done = Arc::new(Notify::new());

        let events_for_build = Arc::clone(&events);
        let hook_done_for_build = Arc::clone(&hook_done);

        let host = ServerHost::new(addr).with_drain_timeout(Duration::from_secs(2));
        let server_task = tokio::spawn(async move {
            host.serve_build_with_shutdown(
                listener,
                async move {
                    let _ = stop_rx.await;
                },
                move |ctx| async move {
                    let shutdown = ctx.shutdown.clone();
                    let events_worker = Arc::clone(&events_for_build);
                    let hook_done_worker = Arc::clone(&hook_done_for_build);

                    let mut supervisor = TaskSupervisor::<String>::new();
                    supervisor.spawn_infallible(async move {
                        shutdown.cancelled().await;
                        // Wait until the on_shutdown hook signals it has completed, proving
                        // on_shutdown runs BEFORE supervisor.join_all() blocks on workers.
                        hook_done_worker.notified().await;
                        if let Ok(mut log) = events_worker.lock() {
                            log.push("worker_joined");
                        }
                    });

                    let events_hook = Arc::clone(&events_for_build);
                    let hook_done_signal = Arc::clone(&hook_done_for_build);
                    let router = Router::new().route("/ping", get(|| async { "pong" }));

                    Ok(
                        HostBuild::new(router, supervisor).with_on_shutdown(async move || {
                            if let Ok(mut log) = events_hook.lock() {
                                log.push("on_shutdown");
                            }
                            hook_done_signal.notify_waiters();
                        }),
                    )
                },
            )
            .await
        });

        tokio::time::sleep(Duration::from_millis(25)).await;
        let _ = stop_tx.send(());
        server_task.await.expect("join").expect("serve build ok");

        let recorded = events.lock().expect("lock").clone();
        assert_eq!(recorded, vec!["on_shutdown", "worker_joined"]);
    }

    #[tokio::test]
    async fn readiness_spawn_supervised_triggers_early_host_exit_on_premature_termination() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");

        let host = ServerHost::new(addr)
            .with_drain_timeout(Duration::from_secs(2))
            .with_readiness_intervals(Duration::from_millis(10), Duration::from_secs(5));

        let err = host
            .serve_build_with_shutdown(listener, std::future::pending::<()>(), |ctx| async move {
                let mut supervisor = TaskSupervisor::<String>::new();
                let crashed = Arc::new(AtomicBool::new(false));
                ctx.readiness.spawn_supervised(
                    &mut supervisor,
                    move || {
                        let crashed = Arc::clone(&crashed);
                        async move {
                            assert!(
                                crashed.swap(true, Ordering::AcqRel),
                                "simulated readiness monitor crash"
                            );
                            Ok::<(), &'static str>(())
                        }
                    },
                    || "readiness monitor exited early".to_owned(),
                );
                let router = Router::new().route("/ping", get(|| async { "pong" }));
                Ok(HostBuild::new(router, supervisor))
            })
            .await
            .expect_err("premature readiness monitor exit must terminate host");

        assert!(matches!(
            err,
            HostError::Task(TaskSupervisionError::Join(_))
        ));
    }

    #[test]
    fn validate_allowed_origins_enforces_strict_origin_rules() {
        assert_eq!(
            validate_allowed_origins(&[], OriginTlsPolicy::RequireHttps),
            Err(OriginValidationError::Empty)
        );

        assert!(
            validate_allowed_origins(
                &[
                    "https://app.example.com".into(),
                    "https://app.example.com:8443".into(),
                    "https://127.0.0.1:8443".into(),
                    "https://[::1]:8443".into(),
                    "https://[::1]".into(),
                ],
                OriginTlsPolicy::RequireHttps,
            )
            .is_ok()
        );

        assert!(
            validate_allowed_origins(
                &[
                    "http://localhost:3000".into(),
                    "http://127.0.0.1:5173".into()
                ],
                OriginTlsPolicy::AllowHttp,
            )
            .is_ok()
        );

        assert_eq!(
            validate_allowed_origins(
                &["http://app.example.com".into()],
                OriginTlsPolicy::RequireHttps,
            ),
            Err(OriginValidationError::InsecureProductionOrigin {
                origin: "http://app.example.com".into(),
            })
        );

        for not_pure in [
            "https://user:pass@example.com",
            "https://user@example.com",
            "https://example.com/",
            "https://example.com/api",
            "https://example.com?a=1",
            "https://example.com#frag",
        ] {
            assert_eq!(
                validate_allowed_origins(&[not_pure.into()], OriginTlsPolicy::RequireHttps),
                Err(OriginValidationError::NotPureOrigin {
                    origin: not_pure.into(),
                }),
                "expected NotPureOrigin for {not_pure}"
            );
        }

        for invalid in [
            "not-a-url",
            "ftp://example.com",
            "https://",
            "https:///path",
            "https://example.com:",
            "https://example.com:0",
            "https://example.com:99999",
            "https://bad host.example.com",
            "https://[not-ipv6]",
            "https://::1",
            "https://999.999.999.999",
            "https://-leading-dash.example.com",
            "https://example..com",
            " https://example.com",
        ] {
            assert_eq!(
                validate_allowed_origins(&[invalid.into()], OriginTlsPolicy::AllowHttp),
                Err(OriginValidationError::InvalidUrl {
                    origin: invalid.into(),
                }),
                "expected InvalidUrl for {invalid}"
            );
        }
    }
}
