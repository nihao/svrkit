//! Process lifecycle, readiness state machine, background task supervision,
//! pure-Rust origin validation, and graceful Axum HTTP server hosting.

use std::fmt;
use std::future::{Future, IntoFuture as _};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::{Notify, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{MissedTickBehavior, interval};

/// Default graceful drain deadline for active HTTP connections and background tasks.
pub const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);
/// Default interval between periodic readiness probe refreshes.
pub const DEFAULT_READINESS_REFRESH_INTERVAL: Duration = Duration::from_secs(5);
/// Default maximum age before a successful readiness snapshot becomes stale.
pub const DEFAULT_READINESS_MAX_AGE: Duration = Duration::from_secs(15);

/// Process-wide shutdown coordinator.
#[derive(Default, Debug)]
pub struct Lifecycle {
    shutting_down: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

/// Cloneable handle observed by servers, probes, and background tasks for graceful shutdown.
#[derive(Clone, Debug)]
pub struct ShutdownSignal {
    shutting_down: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl Lifecycle {
    /// Creates a cloneable [`ShutdownSignal`] linked to this lifecycle.
    #[must_use]
    pub fn signal(&self) -> ShutdownSignal {
        ShutdownSignal {
            shutting_down: Arc::clone(&self.shutting_down),
            notify: Arc::clone(&self.notify),
        }
    }

    /// Transitions the process into shutdown state and wakes all waiting tasks.
    pub fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }
}

impl ShutdownSignal {
    /// Returns `true` once [`Lifecycle::begin_shutdown`] has been invoked.
    #[must_use]
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    /// Resolves immediately if already shutting down, or awaits shutdown initiation.
    pub async fn cancelled(&self) {
        let notified = self.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !self.is_shutting_down() {
            notified.await;
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct ReadinessSnapshot {
    ready: bool,
    refreshed_at: Option<Instant>,
}

/// Cloneable handle queried by readiness endpoints.
///
/// Automatically reports unready while shutting down or when the last probe snapshot
/// is older than `max_age`.
#[derive(Clone, Debug)]
pub struct Readiness {
    snapshot: Arc<RwLock<ReadinessSnapshot>>,
    shutdown: ShutdownSignal,
    max_age: Duration,
}

impl Readiness {
    /// Returns `true` iff the service is not shutting down and has a fresh passing probe.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        let cur = *self
            .snapshot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        !self.shutdown.is_shutting_down()
            && cur.ready
            && cur
                .refreshed_at
                .is_some_and(|at| at.elapsed() <= self.max_age)
    }
}

/// Periodic readiness probe runner updating a shared [`Readiness`] snapshot.
#[derive(Debug)]
pub struct ReadinessMonitor {
    readiness: Readiness,
    refresh_interval: Duration,
}

impl ReadinessMonitor {
    /// Creates a [`ReadinessMonitor`] with default intervals (`5s` refresh, `15s` max age).
    #[must_use]
    pub fn new(shutdown: ShutdownSignal) -> Self {
        Self::with_intervals(
            shutdown,
            DEFAULT_READINESS_REFRESH_INTERVAL,
            DEFAULT_READINESS_MAX_AGE,
        )
    }

    /// Creates a [`ReadinessMonitor`] with custom refresh interval and staleness window.
    #[must_use]
    pub fn with_intervals(
        shutdown: ShutdownSignal,
        refresh_interval: Duration,
        max_age: Duration,
    ) -> Self {
        Self {
            readiness: Readiness {
                snapshot: Arc::new(RwLock::new(ReadinessSnapshot::default())),
                shutdown,
                max_age,
            },
            refresh_interval,
        }
    }

    /// Returns a cloneable [`Readiness`] handle suitable for HTTP health endpoints.
    #[must_use]
    pub fn handle(&self) -> Readiness {
        self.readiness.clone()
    }

    /// Executes `probe` once and updates the readiness snapshot.
    pub async fn refresh_once<F, Fut, E>(&self, probe: F) -> Result<(), E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(), E>>,
        E: fmt::Display,
    {
        let result = probe().await;
        *self
            .readiness
            .snapshot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = ReadinessSnapshot {
            ready: result.is_ok(),
            refreshed_at: Some(Instant::now()),
        };
        match &result {
            Ok(()) => tracing::debug!(
                event_code = "SERVICE_READINESS_SUCCEEDED",
                "service is ready"
            ),
            Err(err) => tracing::warn!(
                event_code = "SERVICE_READINESS_FAILED",
                error_code = %err,
                "service is not ready"
            ),
        }
        result
    }

    /// Spawns a background task that refreshes readiness until shutdown is signalled.
    #[must_use]
    pub fn spawn<F, Fut, E>(self, mut probe: F) -> JoinHandle<()>
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), E>> + Send + 'static,
        E: fmt::Display + Send + 'static,
    {
        tokio::spawn(async move {
            let mut ticker = interval(self.refresh_interval);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    () = self.readiness.shutdown.cancelled() => break,
                    _ = ticker.tick() => {
                        if self.readiness.shutdown.is_shutting_down() {
                            break;
                        }
                        let _ = self.refresh_once(&mut probe).await;
                    }
                }
            }
        })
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

/// Errors returned by [`serve_with_graceful_shutdown`].
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("HTTP server I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("graceful shutdown timed out after {timeout_secs}s with active connections remaining")]
    DrainTimeout { timeout_secs: u64 },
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
    let drain = Arc::new(Notify::new());
    let notify = Arc::clone(&drain);
    let graceful = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_trigger.await;
            lifecycle.begin_shutdown();
            notify.notify_waiters();
        })
        .into_future();
    tokio::pin!(graceful);
    tokio::select! {
        res = &mut graceful => res.map_err(ServeError::Io),
        () = drain.notified() => match tokio::time::timeout(drain_timeout, &mut graceful).await {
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

/// Error returned when a supervised background task fails or panics.
#[derive(Debug, thiserror::Error)]
pub enum TaskSupervisionError<E = String> {
    #[error("supervised background task failed: {0}")]
    Task(E),
    #[error("supervised background task panicked or was cancelled: {0}")]
    Join(#[from] tokio::task::JoinError),
}

/// Supervises background tasks using a [`JoinSet`] with early-exit notification and
/// automatic abort-on-drop semantics.
#[derive(Debug)]
pub struct TaskSupervisor<E: 'static = String> {
    tasks: JoinSet<Result<(), E>>,
    exited_tx: Arc<watch::Sender<bool>>,
    exited_rx: watch::Receiver<bool>,
}

impl<E: 'static> Default for TaskSupervisor<E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E: 'static> TaskSupervisor<E> {
    /// Creates an empty [`TaskSupervisor`].
    #[must_use]
    pub fn new() -> Self {
        let (exited_tx, exited_rx) = watch::channel(false);
        Self {
            tasks: JoinSet::new(),
            exited_tx: Arc::new(exited_tx),
            exited_rx,
        }
    }

    /// Returns `true` if no tasks are currently tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    /// Returns the number of tracked background tasks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tasks.len()
    }

    /// Returns a future that resolves as soon as any supervised task exits (including via panic).
    pub fn early_exit(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut rx = self.exited_rx.clone();
        async move {
            if !*rx.borrow() {
                let _ = rx.wait_for(|v| *v).await;
            }
        }
    }

    /// Aborts all remaining supervised tasks immediately.
    pub fn abort_all(&mut self) {
        self.tasks.abort_all();
    }
}

impl<E: Send + 'static> TaskSupervisor<E> {
    /// Spawns a fallible background task under supervision.
    pub fn spawn<F>(&mut self, future: F)
    where
        F: Future<Output = Result<(), E>> + Send + 'static,
    {
        let tx = Arc::clone(&self.exited_tx);
        self.tasks.spawn(async move {
            struct ExitNotifier(Arc<watch::Sender<bool>>);
            impl Drop for ExitNotifier {
                fn drop(&mut self) {
                    let _ = self.0.send(true);
                }
            }
            let _guard = ExitNotifier(tx);
            future.await
        });
    }

    /// Spawns an infallible background task under supervision.
    pub fn spawn_infallible<F>(&mut self, future: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.spawn(async move {
            future.await;
            Ok(())
        });
    }

    /// Waits for all supervised tasks to complete, returning the first task or join error if any.
    pub async fn join_all(&mut self) -> Result<(), TaskSupervisionError<E>> {
        let mut first_error: Option<TaskSupervisionError<E>> = None;
        while let Some(joined) = self.tasks.join_next().await {
            match joined {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    if first_error.is_none() {
                        first_error = Some(TaskSupervisionError::Task(err));
                    }
                }
                Err(join_err) => {
                    if first_error.is_none() {
                        first_error = Some(TaskSupervisionError::Join(join_err));
                    }
                }
            }
        }
        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

impl<E: 'static> Drop for TaskSupervisor<E> {
    fn drop(&mut self) {
        self.tasks.abort_all();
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

/// Errors returned by [`ServerHost::run`].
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

/// High-level HTTP server host orchestrating bootstrap, OS signal handling, graceful drain,
/// and supervised background task cleanup.
#[derive(Debug, Clone)]
pub struct ServerHost {
    bind: SocketAddr,
    drain_timeout: Duration,
    readiness_refresh_interval: Duration,
    readiness_max_age: Duration,
}

impl ServerHost {
    /// Creates a new [`ServerHost`] bound to `bind` with [`GRACEFUL_SHUTDOWN_TIMEOUT`].
    #[must_use]
    pub const fn new(bind: SocketAddr) -> Self {
        Self {
            bind,
            drain_timeout: GRACEFUL_SHUTDOWN_TIMEOUT,
            readiness_refresh_interval: DEFAULT_READINESS_REFRESH_INTERVAL,
            readiness_max_age: DEFAULT_READINESS_MAX_AGE,
        }
    }

    /// Overrides the graceful connection and task drain timeout.
    #[must_use]
    pub const fn with_drain_timeout(mut self, timeout: Duration) -> Self {
        self.drain_timeout = timeout;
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
        let ctx = HostContext::with_readiness_intervals(
            self.readiness_refresh_interval,
            self.readiness_max_age,
        );
        let lifecycle = Arc::clone(&ctx.lifecycle);

        let (app, mut supervisor) = build(ctx).await.map_err(HostError::Build)?;
        let local_addr = listener.local_addr()?;
        tracing::info!(address = %local_addr, "HTTP server listening");

        let early_exit = supervisor.early_exit();
        let trigger = async move {
            tokio::select! {
                () = shutdown_trigger => {},
                () = early_exit => {
                    tracing::warn!("supervised background task exited; beginning graceful shutdown");
                }
            }
        };

        let serve_result = serve_with_graceful_shutdown(
            listener,
            app,
            Arc::clone(&lifecycle),
            trigger,
            self.drain_timeout,
        )
        .await;

        lifecycle.begin_shutdown();

        let cleanup_result = tokio::time::timeout(self.drain_timeout, supervisor.join_all())
            .await
            .map_err(|_| HostError::CleanupTimeout {
                timeout_secs: self.drain_timeout.as_secs(),
            })?;

        serve_result?;
        cleanup_result?;
        Ok(())
    }
}

/// TLS requirement for allowed CORS / browser origins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginTlsPolicy {
    RequireHttps,
    AllowHttp,
}

/// Errors returned by [`validate_allowed_origins`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OriginValidationError {
    #[error("allowed origin list cannot be empty")]
    Empty,
    #[error("invalid origin URL `{origin}`")]
    InvalidUrl { origin: String },
    #[error("origin `{origin}` must not contain path, query, fragment, or userinfo")]
    NotPureOrigin { origin: String },
    #[error("production origin `{origin}` must use https://")]
    InsecureProductionOrigin { origin: String },
}

/// Strictly validates a list of pure browser origins (`scheme://host[:port]`) without
/// requiring an external URL parser crate.
pub fn validate_allowed_origins(
    origins: &[String],
    tls_policy: OriginTlsPolicy,
) -> Result<(), OriginValidationError> {
    if origins.is_empty() {
        return Err(OriginValidationError::Empty);
    }

    for origin in origins {
        validate_single_origin(origin, tls_policy)?;
    }
    Ok(())
}

fn validate_single_origin(
    origin: &str,
    tls_policy: OriginTlsPolicy,
) -> Result<(), OriginValidationError> {
    if origin.is_empty() || !origin.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(OriginValidationError::InvalidUrl {
            origin: origin.to_owned(),
        });
    }

    let Some((scheme, rest)) = origin.split_once("://") else {
        return Err(OriginValidationError::InvalidUrl {
            origin: origin.to_owned(),
        });
    };

    let is_https = if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        false
    } else {
        return Err(OriginValidationError::InvalidUrl {
            origin: origin.to_owned(),
        });
    };

    if rest.is_empty() {
        return Err(OriginValidationError::InvalidUrl {
            origin: origin.to_owned(),
        });
    }

    let (authority, suffix) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    let (has_userinfo, host_port) = match authority.rsplit_once('@') {
        Some((_, hp)) => (true, hp),
        None => (false, authority),
    };

    if !is_valid_host_port(host_port) {
        return Err(OriginValidationError::InvalidUrl {
            origin: origin.to_owned(),
        });
    }

    if has_userinfo || !suffix.is_empty() {
        return Err(OriginValidationError::NotPureOrigin {
            origin: origin.to_owned(),
        });
    }

    if matches!(tls_policy, OriginTlsPolicy::RequireHttps) && !is_https {
        return Err(OriginValidationError::InsecureProductionOrigin {
            origin: origin.to_owned(),
        });
    }

    Ok(())
}

fn is_valid_host_port(host_port: &str) -> bool {
    if host_port.is_empty() {
        return false;
    }

    if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((ipv6_str, remainder)) = after_open.split_once(']') else {
            return false;
        };
        if ipv6_str.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        return match remainder {
            "" => true,
            _ => remainder.strip_prefix(':').is_some_and(is_valid_port),
        };
    }

    let (host, port) = match host_port.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host_port, None),
    };

    if let Some(port_str) = port
        && !is_valid_port(port_str)
    {
        return false;
    }

    is_valid_host(host)
}

fn is_valid_port(port_str: &str) -> bool {
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|port| port > 0)
}

fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels
        .iter()
        .all(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()))
    {
        // Numeric dotted-quads that failed `Ipv4Addr` parsing (e.g., `999.0.0.1`) are invalid.
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric())
            && label
                .bytes()
                .last()
                .is_some_and(|b| b.is_ascii_alphanumeric())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use axum::Router;
    use axum::routing::get;

    use super::*;

    #[tokio::test]
    async fn readiness_transitions_across_probe_staleness_and_shutdown() {
        let lifecycle = Arc::new(Lifecycle::default());
        let monitor = ReadinessMonitor::with_intervals(
            lifecycle.signal(),
            Duration::from_millis(15),
            Duration::from_millis(40),
        );
        let handle = monitor.handle();
        assert!(!handle.is_ready());

        monitor
            .refresh_once(|| async { Ok::<(), &'static str>(()) })
            .await
            .unwrap();
        assert!(handle.is_ready());

        tokio::time::sleep(Duration::from_millis(55)).await;
        assert!(!handle.is_ready());

        let err = monitor
            .refresh_once(|| async { Err::<(), &'static str>("DB_DOWN") })
            .await
            .unwrap_err();
        assert_eq!(err, "DB_DOWN");
        assert!(!handle.is_ready());

        monitor
            .refresh_once(|| async { Ok::<(), &'static str>(()) })
            .await
            .unwrap();
        assert!(handle.is_ready());

        lifecycle.begin_shutdown();
        assert!(!handle.is_ready());
    }

    #[tokio::test]
    async fn readiness_monitor_spawn_stops_on_shutdown() {
        let lifecycle = Arc::new(Lifecycle::default());
        let monitor = ReadinessMonitor::with_intervals(
            lifecycle.signal(),
            Duration::from_millis(10),
            Duration::from_secs(5),
        );
        let handle = monitor.handle();
        let probes = Arc::new(AtomicUsize::new(0));
        let probes_clone = Arc::clone(&probes);

        let task = monitor.spawn(move || {
            let counter = Arc::clone(&probes_clone);
            async move {
                counter.fetch_add(1, Ordering::AcqRel);
                Ok::<(), &'static str>(())
            }
        });

        tokio::time::sleep(Duration::from_millis(35)).await;
        assert!(probes.load(Ordering::Acquire) >= 1);
        assert!(handle.is_ready());

        lifecycle.begin_shutdown();
        task.await.unwrap();
        assert!(!handle.is_ready());
    }

    #[tokio::test]
    async fn task_supervisor_notifies_early_exit_and_propagates_errors() {
        let mut supervisor = TaskSupervisor::<String>::new();
        assert!(supervisor.is_empty());

        let early = supervisor.early_exit();
        supervisor.spawn(async {
            tokio::time::sleep(Duration::from_millis(15)).await;
            Err("worker crashed".to_owned())
        });
        assert_eq!(supervisor.len(), 1);

        tokio::time::timeout(Duration::from_secs(2), early)
            .await
            .expect("early exit should fire when task fails");

        let err = supervisor.join_all().await.unwrap_err();
        assert!(matches!(err, TaskSupervisionError::Task(ref msg) if msg == "worker crashed"));
    }

    #[tokio::test]
    async fn server_host_runs_and_drains_gracefully_with_supervised_tasks() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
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
                        .unwrap();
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
        server_task.await.unwrap().unwrap();
        assert!(worker_exited.load(Ordering::Acquire));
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
