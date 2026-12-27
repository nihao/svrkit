//! Pre-allocated bootstrap [`StartupContext`] and application assembly output [`ServerParts`].

use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use svrkit_runtime::{
    DEFAULT_READINESS_MAX_AGE, DEFAULT_READINESS_REFRESH_INTERVAL, Lifecycle, ReadinessRegistry,
    ShutdownSignal, TaskSupervisor,
};

use crate::shutdown::{ShutdownHook, box_shutdown_hook};

/// Lifecycle primitives pre-allocated by [`crate::Server`] before application construction,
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

    /// Creates a [`TaskSupervisor`] already bound to this context's [`Lifecycle`].
    #[must_use]
    pub fn supervisor<E: 'static>(&self) -> TaskSupervisor<E> {
        TaskSupervisor::new(Arc::clone(&self.lifecycle))
    }
}

/// Output of an application build callback passed to [`crate::Server::run`],
/// [`crate::Server::run_with_shutdown`], and [`crate::Server::serve_with_shutdown`], bundling the
/// router, [`TaskSupervisor`], and optional async `before_drain` / `after_drain` hooks.
pub struct ServerParts<E: 'static = String> {
    pub router: axum::Router,
    pub supervisor: TaskSupervisor<E>,
    pub(crate) before_drain: Vec<ShutdownHook>,
    pub(crate) after_drain: Vec<ShutdownHook>,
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

    /// Creates a [`ServerParts`] from an Axum [`axum::Router`] and a shared [`Lifecycle`] with an
    /// empty [`TaskSupervisor`], suitable for applications that do not spawn custom background tasks.
    #[must_use]
    pub fn from_router(router: axum::Router, lifecycle: Arc<Lifecycle>) -> Self {
        Self::new(router, TaskSupervisor::new(lifecycle))
    }

    /// Appends an async hook executed immediately once shutdown begins (signal or critical task
    /// exit), after `lifecycle.begin_shutdown()` marks readiness unready and concurrently with
    /// HTTP connection drain, within the server's `drain_timeout` budget.
    ///
    /// Use this to close active SSE hubs or long-lived streams so HTTP drain completes promptly
    /// without hitting [`crate::ServeError::DrainTimeout`]. Multiple calls execute in registration
    /// order (`Server` hooks -> `ServerParts` hooks).
    #[must_use]
    pub fn with_before_drain<F, Fut>(mut self, hook: F) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.before_drain.push(box_shutdown_hook(hook));
        self
    }

    /// Appends an async cleanup hook executed AFTER HTTP connection drain completes (or times out)
    /// and BEFORE `supervisor.join_all()`, inside the server's cleanup timeout budget.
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
}
