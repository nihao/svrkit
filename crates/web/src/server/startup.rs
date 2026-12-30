//! Pre-allocated bootstrap [`RuntimeScope`] and application assembly output [`ServerParts`].

use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use svrkit_core::runtime::{
    DEFAULT_READINESS_MAX_AGE, DEFAULT_READINESS_REFRESH_INTERVAL, EpochClock, Lifecycle,
    ReadinessRegistrationError, ReadinessRegistry, ShutdownSignal, TaskSupervisor,
};

use crate::server::host::BoxError;
use crate::server::shutdown::{ShutdownHook, box_shutdown_hook};

/// Lifecycle primitives pre-allocated by [`crate::Server`] before application construction,
/// eliminating circular bootstrap dependencies between router state, readiness probes, and
/// background workers.
pub struct RuntimeScope {
    pub lifecycle: Arc<Lifecycle>,
    pub shutdown: ShutdownSignal,
    pub readiness: ReadinessRegistry,
    clock: EpochClock,
    on_close_hooks: Arc<Mutex<Vec<ShutdownHook>>>,
}

impl fmt::Debug for RuntimeScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let on_close_len = self.on_close_hooks.lock().map_or(0, |hooks| hooks.len());
        f.debug_struct("RuntimeScope")
            .field("lifecycle", &self.lifecycle)
            .field("shutdown", &self.shutdown)
            .field("readiness", &self.readiness)
            .field("on_close_len", &on_close_len)
            .finish()
    }
}

impl Default for RuntimeScope {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeScope {
    /// Creates a [`RuntimeScope`] with the system clock and default readiness intervals.
    #[must_use]
    pub fn new() -> Self {
        Self::with_clock(
            EpochClock::system(),
            DEFAULT_READINESS_REFRESH_INTERVAL,
            DEFAULT_READINESS_MAX_AGE,
        )
    }

    /// Creates a [`RuntimeScope`] with the system clock and custom readiness intervals sharing the
    /// same [`ShutdownSignal`].
    #[must_use]
    pub fn with_readiness_intervals(refresh_interval: Duration, max_age: Duration) -> Self {
        Self::with_clock(EpochClock::system(), refresh_interval, max_age)
    }

    /// Creates a [`RuntimeScope`] backed by an explicit [`EpochClock`] so `self.clock()` and
    /// `self.readiness` share the exact same clock source.
    #[must_use]
    pub fn with_clock(clock: EpochClock, refresh_interval: Duration, max_age: Duration) -> Self {
        let lifecycle = Arc::new(Lifecycle::default());
        let shutdown = lifecycle.signal();
        let readiness = ReadinessRegistry::with_clock(
            shutdown.clone(),
            clock.clone(),
            refresh_interval,
            max_age,
        );
        Self {
            lifecycle,
            shutdown,
            readiness,
            clock,
            on_close_hooks: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Returns the shared [`EpochClock`] backing this [`RuntimeScope`] and its [`ReadinessRegistry`].
    #[must_use]
    pub const fn clock(&self) -> &EpochClock {
        &self.clock
    }

    /// Creates a [`TaskSupervisor`] already bound to this context's [`Lifecycle`].
    #[must_use]
    pub fn supervisor<E: 'static>(&self) -> TaskSupervisor<E> {
        TaskSupervisor::new(Arc::clone(&self.lifecycle))
    }

    /// Registers an async Stage 4 resource teardown hook (such as closing a database pool) that
    /// executes in deterministic LIFO order AFTER all HTTP connections have drained and all
    /// supervised workers have exited — and ALSO executes in LIFO order if the startup `build`
    /// closure returns `Err(...)`, preventing half-initialized resource leaks.
    pub fn on_close<F, Fut>(&self, hook: F)
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        if let Ok(mut hooks) = self.on_close_hooks.lock() {
            hooks.push(box_shutdown_hook(hook));
        }
    }

    /// Manages a cloneable resource under the server lifecycle: registers a critical readiness
    /// probe and a Stage 4 LIFO `on_close` teardown hook, then returns the resource handle.
    ///
    /// If a subsequent step in `Server::run` fails with `?`, `close_fn` still executes in LIFO
    /// order so partially initialized resources never leak.
    pub fn manage<T, P, PFut, PErr, C, CFut>(
        &self,
        name: impl Into<String>,
        probe_timeout: Duration,
        resource: T,
        probe_fn: P,
        close_fn: C,
    ) -> Result<T, ReadinessRegistrationError>
    where
        T: Clone + Send + Sync + 'static,
        P: Fn(T) -> PFut + Send + Sync + 'static,
        PFut: Future<Output = Result<(), PErr>> + Send + 'static,
        PErr: fmt::Display + Send + 'static,
        C: FnOnce(T) -> CFut + Send + 'static,
        CFut: Future<Output = ()> + Send + 'static,
    {
        let probe_res = resource.clone();
        self.readiness
            .register_critical(name, probe_timeout, move || probe_fn(probe_res.clone()))?;
        let close_res = resource.clone();
        self.on_close(move || close_fn(close_res));
        Ok(resource)
    }

    /// Registers a cloneable resource's Stage 4 LIFO `on_close` hook without a readiness probe.
    #[must_use]
    pub fn manage_without_probe<T, C, CFut>(&self, resource: T, close_fn: C) -> T
    where
        T: Clone + Send + 'static,
        C: FnOnce(T) -> CFut + Send + 'static,
        CFut: Future<Output = ()> + Send + 'static,
    {
        let close_res = resource.clone();
        self.on_close(move || close_fn(close_res));
        resource
    }

    /// Spawns a cooperative background worker receiving a cloned [`ShutdownSignal`] onto
    /// `supervisor`.
    pub fn spawn_worker<E, F, Fut>(
        &self,
        supervisor: &mut TaskSupervisor<E>,
        name: &'static str,
        worker: F,
    ) where
        E: Send + 'static,
        F: FnOnce(ShutdownSignal) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let shutdown = self.shutdown.clone();
        supervisor.spawn_critical(name, async move {
            worker(shutdown).await;
            Ok(())
        });
    }

    pub(crate) fn on_close_handle(&self) -> Arc<Mutex<Vec<ShutdownHook>>> {
        Arc::clone(&self.on_close_hooks)
    }

    /// Executes all Stage 4 `on_close` hooks registered on this [`RuntimeScope`] in deterministic
    /// LIFO order, draining the hook list.
    ///
    /// Primarily useful for in-process test harnesses (such as `svrkit-testing::TestContext`)
    /// driving a [`RuntimeScope`] outside [`crate::Server::run`].
    pub async fn run_on_close_hooks(&self) {
        let mut hooks = match self.on_close_hooks.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        };
        hooks.reverse();
        crate::server::shutdown::run_shutdown_hooks(hooks).await;
    }
}

/// Output of an application build callback passed to [`crate::Server::run`],
/// [`crate::Server::run_with_shutdown`], and [`crate::Server::serve_with_shutdown`], bundling the
/// router, [`TaskSupervisor`], and optional async `before_drain` / `after_drain` / `on_close`
/// hooks.
pub struct ServerParts<E: 'static = BoxError> {
    pub router: axum::Router,
    pub supervisor: TaskSupervisor<E>,
    pub(crate) before_drain: Vec<ShutdownHook>,
    pub(crate) after_drain: Vec<ShutdownHook>,
    pub(crate) on_close: Vec<ShutdownHook>,
}

impl<E: 'static> fmt::Debug for ServerParts<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerParts")
            .field("supervisor_len", &self.supervisor.len())
            .field("before_drain_len", &self.before_drain.len())
            .field("after_drain_len", &self.after_drain.len())
            .field("on_close_len", &self.on_close.len())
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
            on_close: Vec::new(),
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

    /// Appends an async Stage 4 resource teardown hook executed AFTER HTTP connection drain AND
    /// AFTER `supervisor.join_all()` completes (or aborts on cleanup timeout), inside the server's
    /// `close_timeout` budget.
    ///
    /// Use this (or [`RuntimeScope::on_close`]) to close database pools (`pool.close().await`)
    /// so background workers flushing final writes during Stage 3 never observe `PoolClosed`.
    /// `on_close` hooks run in deterministic LIFO order (`ServerParts` reverse ->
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
}
