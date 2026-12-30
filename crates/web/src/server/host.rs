//! High-level HTTP [`Server`] host orchestrating bootstrap, fail-fast initial readiness checks,
//! OS signal handling, hardened HTTP/1.1 + HTTP/2 serving, dual-phase graceful drain, and
//! supervised task cleanup.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use svrkit_core::config::{ConfigIssues, ConfigValidationError, ValidateConfig as _};
use svrkit_core::runtime::{
    DEFAULT_READINESS_MAX_AGE, DEFAULT_READINESS_REFRESH_INTERVAL, EpochClock, ProbeCriticality,
    ReadinessCode, ShutdownListener, TaskSupervisionError, TelemetryConfig, TracingInitError,
    try_init_tracing,
};

use crate::server::config::{MIN_HTTP1_MAX_BUF_SIZE, ServerConfig};
use crate::server::shutdown::{
    GRACEFUL_SHUTDOWN_TIMEOUT, ProtocolLimits, ServeError, ShutdownHook, box_shutdown_hook,
    run_shutdown_hooks, serve_with_graceful_shutdown_and_before_drain,
};
use crate::server::startup::{RuntimeScope, ServerParts};

/// Erased sendable error type used as the default error parameter for [`ServerError`] and
/// [`ServerParts`].
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Errors returned by [`Server::run`], [`Server::run_with_shutdown`],
/// [`Server::serve_with_shutdown`], and [`Server::serve`].
#[derive(Debug, thiserror::Error)]
pub enum ServerError<E = BoxError> {
    #[error("server builder failed: {0}")]
    Build(E),
    #[error(
        "startup readiness check failed ({code}): failing critical probes: {}",
        failed_probes.join(", ")
    )]
    StartupFatal {
        code: ReadinessCode,
        failed_probes: Vec<String>,
    },
    #[error("HTTP server I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Serve(#[from] ServeError),
    #[error(transparent)]
    Task(#[from] TaskSupervisionError<E>),
    #[error("background tasks timed out after {timeout_secs}s during shutdown")]
    CleanupTimeout { timeout_secs: u64 },
    #[error("resource close hooks timed out after {timeout_secs}s during shutdown")]
    CloseTimeout { timeout_secs: u64 },
}

/// High-level HTTP server orchestrating bootstrap, fail-fast initial
/// [`svrkit_core::runtime::ReadinessRegistry`] verification, supervised periodic readiness refresh,
/// hardened HTTP/1.1 + HTTP/2 connection handling, OS signal handling, dual-phase graceful drain
/// (`before_drain` / `after_drain`), bounded shutdown budgets, and supervised task cleanup.
///
/// Intentionally non-`Clone` so owned single-use shutdown hooks cannot be shared or dropped
/// across cloned server handles.
pub struct Server {
    bind: SocketAddr,
    drain_timeout: Duration,
    cleanup_timeout: Option<Duration>,
    close_timeout: Option<Duration>,
    readiness_refresh_interval: Duration,
    readiness_max_age: Duration,
    clock: EpochClock,
    telemetry: TelemetryConfig,
    protocol_limits: ProtocolLimits,
    before_drain: Vec<ShutdownHook>,
    after_drain: Vec<ShutdownHook>,
    on_close: Vec<ShutdownHook>,
}

impl fmt::Debug for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Server")
            .field("bind", &self.bind)
            .field("drain_timeout", &self.drain_timeout)
            .field("cleanup_timeout", &self.cleanup_timeout)
            .field("close_timeout", &self.close_timeout)
            .field(
                "readiness_refresh_interval",
                &self.readiness_refresh_interval,
            )
            .field("readiness_max_age", &self.readiness_max_age)
            .field("protocol_limits", &self.protocol_limits)
            .field("before_drain_len", &self.before_drain.len())
            .field("after_drain_len", &self.after_drain.len())
            .field("on_close_len", &self.on_close.len())
            .finish()
    }
}

impl Server {
    /// Creates a new [`Server`] bound to `bind` with [`GRACEFUL_SHUTDOWN_TIMEOUT`] and hardened
    /// HTTP/1.1 + HTTP/2 protocol limits.
    #[must_use]
    pub fn new(bind: SocketAddr) -> Self {
        Self {
            bind,
            drain_timeout: GRACEFUL_SHUTDOWN_TIMEOUT,
            cleanup_timeout: None,
            close_timeout: None,
            readiness_refresh_interval: DEFAULT_READINESS_REFRESH_INTERVAL,
            readiness_max_age: DEFAULT_READINESS_MAX_AGE,
            clock: EpochClock::system(),
            telemetry: TelemetryConfig::default(),
            protocol_limits: ProtocolLimits::default(),
            before_drain: Vec::new(),
            after_drain: Vec::new(),
            on_close: Vec::new(),
        }
    }

    /// Validates `config` via [`svrkit_core::config::ValidateConfig::validate_all`] and creates a [`Server`]
    /// configured from it.
    pub fn from_config(config: &ServerConfig) -> Result<Self, ConfigValidationError> {
        config.validate_all()?;
        let addr = match config.parse_bind_addr() {
            Ok(addr) => addr,
            Err(err) => {
                let mut issues = ConfigIssues::new();
                issues.push("server.bind", err);
                issues.into_result()?;
                unreachable!("non-empty ConfigIssues always fails into_result")
            }
        };
        let mut server = Self::new(addr).with_drain_timeout(config.drain_timeout());
        if let Some(cleanup) = config.cleanup_timeout() {
            server = server.with_cleanup_timeout(cleanup);
        }
        if let Some(close) = config.close_timeout() {
            server = server.with_close_timeout(close);
        }
        server.telemetry = config.resolved_telemetry();
        server.protocol_limits = config.protocol_limits();
        Ok(server)
    }

    /// Overrides the [`EpochClock`] injected into [`RuntimeScope`] and its
    /// [`svrkit_core::runtime::ReadinessRegistry`] so the entire host shares a single clock source.
    #[must_use]
    pub fn with_clock(mut self, clock: EpochClock) -> Self {
        self.clock = clock;
        self
    }

    /// Overrides the [`TelemetryConfig`] used by [`Server::init_tracing`].
    #[must_use]
    pub fn with_telemetry(mut self, telemetry: TelemetryConfig) -> Self {
        self.telemetry = telemetry;
        self
    }

    /// Explicitly and idempotently initializes the global `tracing` subscriber using this server's
    /// resolved [`TelemetryConfig`] (`Compact` in dev/test, `Json` in production).
    pub fn init_tracing(self) -> Result<Self, TracingInitError> {
        let _ = try_init_tracing(&self.telemetry)?;
        Ok(self)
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
    /// budget of `drain_timeout + cleanup_timeout + close_timeout`.
    #[must_use]
    pub const fn with_cleanup_timeout(mut self, timeout: Duration) -> Self {
        self.cleanup_timeout = Some(timeout);
        self
    }

    /// Overrides the Stage 4 resource teardown timeout covering LIFO `on_close` hooks after all
    /// supervised workers have exited.
    ///
    /// When omitted, defaults to `cleanup_timeout` (which itself defaults to `drain_timeout`).
    #[must_use]
    pub const fn with_close_timeout(mut self, timeout: Duration) -> Self {
        self.close_timeout = Some(timeout);
        self
    }

    /// Overrides the readiness probe refresh interval and staleness window propagated to
    /// [`RuntimeScope::readiness`].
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

    /// Overrides the HTTP/1.1 header read timeout (Slowloris defense).
    #[must_use]
    pub const fn with_http1_header_read_timeout(mut self, timeout: Duration) -> Self {
        self.protocol_limits.http1_header_read_timeout = timeout;
        self
    }

    /// Overrides the HTTP/1.1 maximum per-connection buffer size (clamped to at least
    /// [`MIN_HTTP1_MAX_BUF_SIZE`]).
    #[must_use]
    pub const fn with_http1_max_buf_size(mut self, max_bytes: usize) -> Self {
        self.protocol_limits.http1_max_buf_size = if max_bytes < MIN_HTTP1_MAX_BUF_SIZE {
            MIN_HTTP1_MAX_BUF_SIZE
        } else {
            max_bytes
        };
        self
    }

    /// Overrides the HTTP/2 maximum concurrent streams per connection.
    #[must_use]
    pub const fn with_http2_max_concurrent_streams(mut self, max_streams: u32) -> Self {
        self.protocol_limits.http2_max_concurrent_streams = max_streams;
        self
    }

    /// Overrides the HTTP/2 maximum local-error reset streams before sending `GOAWAY`.
    #[must_use]
    pub const fn with_http2_max_local_error_reset_streams(mut self, max_resets: usize) -> Self {
        self.protocol_limits.http2_max_local_error_reset_streams = max_resets;
        self
    }

    /// Overrides the HTTP/2 keep-alive PING interval and acknowledgement timeout.
    #[must_use]
    pub const fn with_http2_keep_alive(
        mut self,
        interval: Option<Duration>,
        timeout: Duration,
    ) -> Self {
        self.protocol_limits.http2_keep_alive_interval = interval;
        self.protocol_limits.http2_keep_alive_timeout = timeout;
        self
    }

    /// Overrides the HTTP/2 initial stream and connection flow-control window sizes.
    #[must_use]
    pub const fn with_http2_initial_windows(
        mut self,
        stream_window_bytes: u32,
        connection_window_bytes: u32,
    ) -> Self {
        self.protocol_limits.http2_initial_stream_window_size = stream_window_bytes;
        self.protocol_limits.http2_initial_connection_window_size = connection_window_bytes;
        self
    }

    /// Appends a server-level `before_drain` hook executed immediately on shutdown trigger (after
    /// `lifecycle.begin_shutdown()`), before any [`ServerParts::with_before_drain`] hooks, within
    /// `drain_timeout`.
    #[must_use]
    pub fn with_before_drain<F, Fut>(mut self, hook: F) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.before_drain.push(box_shutdown_hook(hook));
        self
    }

    /// Appends a server-level `after_drain` hook executed after HTTP drain and [`ServerParts`]
    /// `after_drain` hooks, and BEFORE `supervisor.join_all()`, within the cleanup timeout budget.
    ///
    /// `after_drain` hooks run in deterministic reverse/LIFO teardown order (`ServerParts` hooks
    /// in reverse registration order -> `Server` hooks in reverse registration order).
    #[must_use]
    pub fn with_after_drain<F, Fut>(mut self, hook: F) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.after_drain.push(box_shutdown_hook(hook));
        self
    }

    /// Appends a server-level Stage 4 `on_close` hook executed AFTER HTTP drain AND AFTER
    /// `supervisor.join_all()` finishes, in deterministic LIFO order (`ServerParts` reverse ->
    /// `RuntimeScope` reverse -> `Server` reverse).
    #[must_use]
    pub fn with_on_close<F, Fut>(mut self, hook: F) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.on_close.push(box_shutdown_hook(hook));
        self
    }

    /// Serves a stateless Axum [`axum::Router`] directly with OS signal listeners and graceful
    /// shutdown, without requiring a custom build closure or manual
    /// [`svrkit_core::runtime::TaskSupervisor`].
    pub async fn serve(self, router: axum::Router) -> Result<(), ServerError> {
        self.run(move |ctx| async move { Ok(ServerParts::from_router(router, ctx.lifecycle)) })
            .await
    }

    /// Builds the application with a pre-created [`RuntimeScope`], installs OS signal listeners,
    /// binds `self.bind`, primes and verifies registered critical readiness probes before
    /// accepting traffic, serves hardened HTTP/1.1 + HTTP/2 traffic, and cleanly drains supervised
    /// tasks on shutdown.
    pub async fn run<F, Fut, E>(self, build: F) -> Result<(), ServerError<E>>
    where
        F: FnOnce(RuntimeScope) -> Fut,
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
        F: FnOnce(RuntimeScope) -> Fut,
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
        F: FnOnce(RuntimeScope) -> Fut,
        Fut: Future<Output = Result<ServerParts<E>, E>>,
        S: Future<Output = ()> + Send + 'static,
        E: Send + 'static,
    {
        let local_addr = listener.local_addr()?;
        let ctx = RuntimeScope::with_clock(
            self.clock,
            self.readiness_refresh_interval,
            self.readiness_max_age,
        );
        let lifecycle = Arc::clone(&ctx.lifecycle);
        let readiness = ctx.readiness.clone();
        let ctx_on_close = ctx.on_close_handle();
        let cleanup_timeout = self.cleanup_timeout.unwrap_or(self.drain_timeout);
        let close_timeout = self.close_timeout.unwrap_or(cleanup_timeout);

        let ServerParts {
            router,
            mut supervisor,
            before_drain: build_before_drain,
            after_drain: build_after_drain,
            on_close: build_on_close,
        } = match build(ctx).await {
            Ok(parts) => parts,
            Err(err) => {
                lifecycle.begin_shutdown();
                let mut hooks = self.on_close;
                if let Ok(mut registered) = ctx_on_close.lock() {
                    hooks.append(&mut registered);
                }
                hooks.reverse();
                if !hooks.is_empty() {
                    let close_deadline = svrkit_core::runtime::checked_deadline(
                        tokio::time::Instant::now(),
                        close_timeout,
                    );
                    if tokio::time::timeout_at(close_deadline, run_shutdown_hooks(hooks))
                        .await
                        .is_err()
                    {
                        tracing::warn!(
                            timeout_secs = close_timeout.as_secs(),
                            "on_close hooks timed out while rolling back failed startup"
                        );
                    }
                }
                return Err(ServerError::Build(err));
            }
        };

        // `before_drain` runs in registration order: server hooks -> parts hooks.
        let mut before_drain = self.before_drain;
        before_drain.extend(build_before_drain);

        // `after_drain` runs in deterministic reverse/LIFO teardown order:
        // parts hooks (reverse) -> server hooks (reverse).
        let mut after_drain = self.after_drain;
        after_drain.extend(build_after_drain);
        after_drain.reverse();

        // Stage 4 `on_close` runs in deterministic LIFO teardown order AFTER `supervisor.join_all()`:
        // parts hooks (reverse) -> startup-context hooks (reverse) -> server hooks (reverse).
        let mut on_close = self.on_close;
        if let Ok(mut registered) = ctx_on_close.lock() {
            on_close.append(&mut registered);
        }
        on_close.extend(build_on_close);
        on_close.reverse();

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
        let mut startup_fatal: Option<(ReadinessCode, Vec<String>)> = None;

        if !readiness.is_empty() {
            let refresh_fut = readiness.refresh_all();
            tokio::pin!(refresh_fut);
            tokio::select! {
                biased;
                () = &mut trigger => {
                    shutdown_before_serve = true;
                    lifecycle.begin_shutdown();
                }
                report = &mut refresh_fut => {
                    if !report.public.ready && !lifecycle.is_shutting_down() {
                        let failed_probes: Vec<String> = report
                            .probes
                            .iter()
                            .filter(|p| {
                                p.criticality == ProbeCriticality::Critical
                                    && p.code != ReadinessCode::Ready
                            })
                            .map(|p| p.name.clone())
                            .collect();
                        tracing::error!(
                            code = report.public.code.as_str(),
                            failed_probes = ?failed_probes,
                            "critical startup readiness probe failed; aborting startup before accepting traffic"
                        );
                        startup_fatal = Some((report.public.code, failed_probes));
                        lifecycle.begin_shutdown();
                    }
                }
            }
        }

        if startup_fatal.is_none() && !shutdown_before_serve {
            tokio::select! {
                biased;
                () = &mut trigger => {
                    shutdown_before_serve = true;
                    lifecycle.begin_shutdown();
                }
                () = std::future::ready(()) => {}
            }
        }

        if startup_fatal.is_none() && lifecycle.is_shutting_down() {
            shutdown_before_serve = true;
        }

        let serve_result = if startup_fatal.is_some() {
            drop(listener);
            lifecycle.begin_shutdown();
            Ok(())
        } else if shutdown_before_serve {
            drop(listener);
            lifecycle.begin_shutdown();
            if before_drain.is_empty() {
                Ok(())
            } else {
                match tokio::time::timeout(self.drain_timeout, run_shutdown_hooks(before_drain))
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
                self.protocol_limits,
            )
            .await
        };

        lifecycle.begin_shutdown();

        let cleanup_deadline =
            svrkit_core::runtime::checked_deadline(tokio::time::Instant::now(), cleanup_timeout);
        let cleanup_outcome: Result<Result<(), TaskSupervisionError<E>>, ServerError<E>> =
            match tokio::time::timeout_at(cleanup_deadline, async {
                run_shutdown_hooks(after_drain).await;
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

        let close_outcome: Result<(), ServerError<E>> = if on_close.is_empty() {
            Ok(())
        } else {
            let close_deadline =
                svrkit_core::runtime::checked_deadline(tokio::time::Instant::now(), close_timeout);
            match tokio::time::timeout_at(close_deadline, run_shutdown_hooks(on_close)).await {
                Ok(()) => Ok(()),
                Err(_) => {
                    tracing::warn!(
                        timeout_secs = close_timeout.as_secs(),
                        "Stage 4 on_close hooks timed out during shutdown"
                    );
                    Err(ServerError::CloseTimeout {
                        timeout_secs: close_timeout.as_secs(),
                    })
                }
            }
        };

        if early_exit_fired.load(Ordering::Acquire)
            && let Ok(Err(task_err)) = cleanup_outcome
        {
            return Err(ServerError::Task(task_err));
        }

        if let Some((code, failed_probes)) = startup_fatal {
            return Err(ServerError::StartupFatal {
                code,
                failed_probes,
            });
        }

        serve_result?;
        cleanup_outcome??;
        close_outcome?;
        Ok(())
    }
}
