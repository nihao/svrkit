//! Hardened HTTP/1.1 + HTTP/2 connection serving (`hyper-util`), owned shutdown hooks, and
//! two-phase graceful connection draining.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use http::Request;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use svrkit_core::runtime::Lifecycle;
use tokio::task::JoinSet;
use tower::ServiceExt as _;

use crate::layer::PeerIp;
use crate::server::config::{
    DEFAULT_HTTP1_HEADER_READ_TIMEOUT, DEFAULT_HTTP1_MAX_BUF_SIZE,
    DEFAULT_HTTP2_INITIAL_CONNECTION_WINDOW_SIZE, DEFAULT_HTTP2_INITIAL_STREAM_WINDOW_SIZE,
    DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL, DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT,
    DEFAULT_HTTP2_MAX_CONCURRENT_STREAMS, DEFAULT_HTTP2_MAX_LOCAL_ERROR_RESET_STREAMS,
    MIN_HTTP1_MAX_BUF_SIZE,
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

/// Owned single-use async shutdown hook.
pub(crate) type ShutdownHook = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

pub(crate) fn box_shutdown_hook<F, Fut>(hook: F) -> ShutdownHook
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    Box::new(move || Box::pin(hook()))
}

pub(crate) async fn run_shutdown_hooks(hooks: Vec<ShutdownHook>) {
    for hook in hooks {
        hook().await;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProtocolLimits {
    pub(crate) http1_header_read_timeout: Duration,
    pub(crate) http1_max_buf_size: usize,
    pub(crate) http2_max_concurrent_streams: u32,
    pub(crate) http2_max_local_error_reset_streams: usize,
    pub(crate) http2_keep_alive_interval: Option<Duration>,
    pub(crate) http2_keep_alive_timeout: Duration,
    pub(crate) http2_initial_stream_window_size: u32,
    pub(crate) http2_initial_connection_window_size: u32,
}

impl Default for ProtocolLimits {
    fn default() -> Self {
        Self {
            http1_header_read_timeout: DEFAULT_HTTP1_HEADER_READ_TIMEOUT,
            http1_max_buf_size: DEFAULT_HTTP1_MAX_BUF_SIZE,
            http2_max_concurrent_streams: DEFAULT_HTTP2_MAX_CONCURRENT_STREAMS,
            http2_max_local_error_reset_streams: DEFAULT_HTTP2_MAX_LOCAL_ERROR_RESET_STREAMS,
            http2_keep_alive_interval: Some(DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL),
            http2_keep_alive_timeout: DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT,
            http2_initial_stream_window_size: DEFAULT_HTTP2_INITIAL_STREAM_WINDOW_SIZE,
            http2_initial_connection_window_size: DEFAULT_HTTP2_INITIAL_CONNECTION_WINDOW_SIZE,
        }
    }
}

impl ProtocolLimits {
    fn build_auto_builder(self) -> auto::Builder<TokioExecutor> {
        let mut builder = auto::Builder::new(TokioExecutor::new());
        let max_buf = self.http1_max_buf_size.max(MIN_HTTP1_MAX_BUF_SIZE);
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(self.http1_header_read_timeout)
            .max_buf_size(max_buf);

        let mut h2 = builder.http2();
        h2.timer(TokioTimer::new())
            .max_concurrent_streams(self.http2_max_concurrent_streams)
            .max_local_error_reset_streams(self.http2_max_local_error_reset_streams)
            .initial_stream_window_size(self.http2_initial_stream_window_size)
            .initial_connection_window_size(self.http2_initial_connection_window_size)
            .enable_connect_protocol();
        if let Some(interval) = self.http2_keep_alive_interval {
            h2.keep_alive_interval(interval)
                .keep_alive_timeout(self.http2_keep_alive_timeout);
        } else {
            h2.keep_alive_interval(None);
        }

        builder
    }
}

fn is_transient_accept_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
    )
}

/// Serves an Axum [`axum::Router`] on `listener` over hardened HTTP/1.1 + HTTP/2 and drains
/// active connections up to `drain_timeout` once `shutdown_trigger` completes.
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
        ProtocolLimits::default(),
    )
    .await
}

pub(crate) async fn serve_with_graceful_shutdown_and_before_drain<F>(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    lifecycle: Arc<Lifecycle>,
    shutdown_trigger: F,
    before_drain: Vec<ShutdownHook>,
    drain_timeout: Duration,
    limits: ProtocolLimits,
) -> Result<(), ServeError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let builder = Arc::new(limits.build_auto_builder());
    let graceful = GracefulShutdown::new();
    let mut connections: JoinSet<()> = JoinSet::new();

    tokio::pin!(shutdown_trigger);

    loop {
        while connections.try_join_next().is_some() {}

        tokio::select! {
            biased;
            () = &mut shutdown_trigger => {
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, remote_addr)) => {
                        let _ = stream.set_nodelay(true);
                        let io = TokioIo::new(stream);
                        let tower_service = app.clone().map_request(move |mut req: Request<Incoming>| {
                            req.extensions_mut().insert(ConnectInfo(remote_addr));
                            req.extensions_mut().insert(PeerIp(remote_addr.ip()));
                            req.map(Body::new)
                        });
                        let hyper_service = TowerToHyperService::new(tower_service);
                        let watcher = graceful.watcher();
                        let builder = Arc::clone(&builder);

                        connections.spawn(async move {
                            let conn = builder.serve_connection_with_upgrades(io, hyper_service);
                            if let Err(err) = watcher.watch(conn).await {
                                tracing::debug!(
                                    peer = %remote_addr,
                                    error = %err,
                                    "HTTP connection terminated"
                                );
                            }
                        });
                    }
                    Err(err) if is_transient_accept_error(&err) => {
                        tracing::debug!(error = %err, "ignoring transient TCP accept error");
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "TCP accept error; backing off briefly");
                        tokio::select! {
                            biased;
                            () = &mut shutdown_trigger => break,
                            () = tokio::time::sleep(Duration::from_millis(50)) => {}
                        }
                    }
                }
            }
        }
    }

    lifecycle.begin_shutdown();
    drop(listener);

    let drain_deadline =
        svrkit_core::runtime::checked_deadline(tokio::time::Instant::now(), drain_timeout);
    match tokio::time::timeout_at(drain_deadline, async {
        tokio::join!(run_shutdown_hooks(before_drain), graceful.shutdown());
    })
    .await
    {
        Ok(()) => {
            while connections.join_next().await.is_some() {}
            Ok(())
        }
        Err(_) => {
            tracing::warn!(
                timeout_secs = drain_timeout.as_secs(),
                active_connections = connections.len(),
                "graceful shutdown drain timeout exceeded; aborting remaining connections"
            );
            connections.abort_all();
            while connections.join_next().await.is_some() {}
            Err(ServeError::DrainTimeout {
                timeout_secs: drain_timeout.as_secs(),
            })
        }
    }
}
