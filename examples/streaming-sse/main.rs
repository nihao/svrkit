#![forbid(unsafe_code)]
//! Streaming SSE + bounded CPU bulkhead example demonstrating:
//! - Bounded backpressure SSE via `spawn_sse_response` + `SseConfig`
//! - Cooperative CPU offloading via `BlockingExecutor::run_with` + `BlockingContext::checkpoint`
//! - Client-disconnect cancellation propagation with zero leaked tasks or permits
//! - `Server::with_before_drain` closing active SSE streams cleanly during shutdown

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::extract::State;
use axum::response::Response;
use axum::routing::get;
use serde::Deserialize;
use serde_json::json;
use svrkit::axum::request::Query;
use svrkit::axum::response::{SseBackpressure, SseClock, SseConfig, SseFrame, spawn_sse_response};
use svrkit::prelude::*;
use svrkit::runtime::{BlockingContext, BlockingExecutor, BlockingOptions, CancelledError};
use tokio::sync::Notify;

#[derive(Clone)]
struct StreamState {
    cpu_pool: BlockingExecutor,
    shutdown_cancel: CancellationToken,
    sse_clock: SseClock,
    heartbeat: Duration,
    active_jobs: Arc<AtomicUsize>,
    job_exited: Arc<Notify>,
    step_gate: Option<Arc<Notify>>,
}

struct ActiveJobGuard {
    active_jobs: Arc<AtomicUsize>,
    job_exited: Arc<Notify>,
}

impl ActiveJobGuard {
    fn enter(active_jobs: Arc<AtomicUsize>, job_exited: Arc<Notify>) -> Self {
        active_jobs.fetch_add(1, Ordering::AcqRel);
        Self {
            active_jobs,
            job_exited,
        }
    }
}

impl Drop for ActiveJobGuard {
    fn drop(&mut self) {
        self.active_jobs.fetch_sub(1, Ordering::AcqRel);
        self.job_exited.notify_waiters();
    }
}

#[derive(Debug, Deserialize)]
struct ComputeQuery {
    steps: Option<usize>,
}

fn compute_step_checksum(ctrl: &BlockingContext, step: usize) -> Result<u64, CancelledError> {
    let mut acc = (step as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    for round in 0..256_u64 {
        ctrl.checkpoint()?;
        acc = acc
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(round);
    }
    Ok(acc)
}

async fn stream_compute(
    State(state): State<StreamState>,
    Query(query): Query<ComputeQuery>,
) -> Response {
    let steps = query.steps.unwrap_or(3).clamp(1, 32);
    let sse_cfg = SseConfig::with_capacity(4)
        .with_backpressure(SseBackpressure::Block)
        .with_heartbeat(state.heartbeat)
        .with_clock(state.sse_clock.clone());

    spawn_sse_response(sse_cfg, move |tx, conn_cancel| async move {
        let _guard = ActiveJobGuard::enter(
            Arc::clone(&state.active_jobs),
            Arc::clone(&state.job_exited),
        );

        let job_cancel = CancellationToken::new();
        let bridge_cancel = job_cancel.clone();
        let shutdown = state.shutdown_cancel.clone();
        let conn = conn_cancel.clone();
        let bridge = tokio::spawn(async move {
            tokio::select! {
                () = conn.cancelled() => bridge_cancel.cancel(),
                () = shutdown.cancelled() => bridge_cancel.cancel(),
            }
        });

        for step in 1..=steps {
            if job_cancel.is_cancelled() {
                break;
            }
            let opts = BlockingOptions::new().with_cancel(job_cancel.clone());
            let computed = state
                .cpu_pool
                .run_with(opts, move |ctrl| compute_step_checksum(ctrl, step))
                .await;

            let checksum = match computed {
                Ok(Ok(val)) => val,
                Ok(Err(_)) | Err(_) => break,
            };

            let payload = json!({ "step": step, "checksum": checksum }).to_string();
            let frame = SseFrame::event("chunk", payload).with_id(step.to_string());
            if tx.send(frame).await.is_err() {
                break;
            }

            if step < steps
                && let Some(gate) = &state.step_gate
            {
                tokio::select! {
                    () = job_cancel.cancelled() => break,
                    () = gate.notified() => {}
                }
            }
        }

        bridge.abort();
    })
}

fn configure_app(app: RouterBuilder<StreamState>) -> RouterBuilder<StreamState> {
    let sse_group = RouteGroup::new("/v1/stream")
        .with_request_timeout(None)
        .route("/compute", get(stream_compute));

    app.group(sse_group)
}

fn build_app(state: StreamState) -> axum::Router {
    configure_app(RouterBuilder::new()).build_with_state(state)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind: SocketAddr = "127.0.0.1:8082".parse()?;
    let shutdown_cancel = CancellationToken::new();
    let state = StreamState {
        cpu_pool: BlockingExecutor::new(4),
        shutdown_cancel: shutdown_cancel.clone(),
        sse_clock: SseClock::Tokio,
        heartbeat: Duration::from_secs(15),
        active_jobs: Arc::new(AtomicUsize::new(0)),
        job_exited: Arc::new(Notify::new()),
        step_gate: None,
    };

    Server::new(bind)
        .with_drain_timeout(Duration::from_secs(5))
        .with_before_drain(move || async move {
            shutdown_cancel.cancel();
        })
        .serve(build_app(state))
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    #[tokio::test]
    async fn before_drain_hook_cancels_active_sse_stream_for_clean_shutdown() {
        let cpu_pool = BlockingExecutor::new(2);
        let shutdown_cancel = CancellationToken::new();
        let active_jobs = Arc::new(AtomicUsize::new(0));
        let job_exited = Arc::new(Notify::new());
        let step_gate = Arc::new(Notify::new());

        let state = StreamState {
            cpu_pool: cpu_pool.clone(),
            shutdown_cancel: shutdown_cancel.clone(),
            sse_clock: SseClock::Tokio,
            heartbeat: Duration::from_secs(30),
            active_jobs: Arc::clone(&active_jobs),
            job_exited: Arc::clone(&job_exited),
            step_gate: Some(Arc::clone(&step_gate)),
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            Server::new(addr)
                .with_drain_timeout(Duration::from_secs(2))
                .with_before_drain(move || async move {
                    shutdown_cancel.cancel();
                })
                .serve_with_shutdown(
                    listener,
                    async move {
                        let _ = stop_rx.await;
                    },
                    move |_ctx| async move {
                        Ok::<_, String>(ServerParts::from_router(build_app(state)))
                    },
                )
                .await
        });

        let mut conn = tokio::net::TcpStream::connect(addr).await.expect("connect");
        conn.write_all(
            b"GET /v1/stream/compute?steps=8 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write request");

        // Read until the first SSE frame arrives so the stream is active and gated on `step_gate`.
        let mut buf = Vec::new();
        let mut chunk = [0_u8; 512];
        tokio::time::timeout(Duration::from_secs(1), async {
            while !String::from_utf8_lossy(&buf).contains("id: 1") {
                let n = conn.read(&mut chunk).await.expect("read chunk");
                assert!(n > 0, "stream closed before first frame");
                buf.extend_from_slice(&chunk[..n]);
            }
        })
        .await
        .expect("receive first SSE frame");
        assert_eq!(active_jobs.load(Ordering::Acquire), 1);

        // Trigger server shutdown: `before_drain` cancels `shutdown_cancel`, closing the stream cleanly.
        let _ = stop_tx.send(());
        tokio::time::timeout(Duration::from_secs(2), async {
            while conn.read(&mut chunk).await.expect("read until eof") > 0 {}
        })
        .await
        .expect("active SSE stream must close promptly on shutdown");

        server
            .await
            .expect("join server")
            .expect("graceful drain without timeout");
        assert_eq!(active_jobs.load(Ordering::Acquire), 0);
        assert_eq!(cpu_pool.available_permits(), 2);
    }

    #[cfg(feature = "testing")]
    #[tokio::test]
    async fn finite_sse_stream_computes_chunks_and_releases_all_permits() {
        use axum::http::StatusCode;
        use serde_json::Value;
        use svrkit::testing::TestContext;

        let cpu_pool = BlockingExecutor::new(2);
        let active_jobs = Arc::new(AtomicUsize::new(0));
        let job_exited = Arc::new(Notify::new());
        let state = StreamState {
            cpu_pool: cpu_pool.clone(),
            shutdown_cancel: CancellationToken::new(),
            sse_clock: SseClock::Tokio,
            heartbeat: Duration::from_secs(30),
            active_jobs: Arc::clone(&active_jobs),
            job_exited: Arc::clone(&job_exited),
            step_gate: None,
        };

        let ctx = TestContext::new(1_760_000_000_000);
        let client = ctx.build_app(|_ctx, app| (state, configure_app(app)));

        let resp = client.get("/v1/stream/compute?steps=3").send().await;
        resp.assert_status(StatusCode::OK);
        let frames = resp.sse_frames().expect("parse sse frames");
        assert_eq!(frames.len(), 3);
        for (idx, frame) in frames.iter().enumerate() {
            assert_eq!(frame.event.as_deref(), Some("chunk"));
            let data: Value = serde_json::from_str(&frame.data).expect("chunk json");
            assert_eq!(data["step"], idx + 1);
            assert!(data["checksum"].is_u64());
        }

        if active_jobs.load(Ordering::Acquire) > 0 {
            tokio::time::timeout(Duration::from_secs(1), job_exited.notified())
                .await
                .expect("producer exited cleanly");
        }
        assert_eq!(active_jobs.load(Ordering::Acquire), 0);
        assert_eq!(cpu_pool.available_permits(), 2);
    }

    #[cfg(feature = "testing")]
    #[tokio::test]
    async fn client_disconnect_cancels_producer_and_leaks_zero_tasks_or_permits() {
        use axum::http::StatusCode;
        use svrkit::axum::response::ManualSseClock;
        use svrkit::testing::{SseItem, SseReadLimits, TestContext};

        let cpu_pool = BlockingExecutor::new(2);
        let active_jobs = Arc::new(AtomicUsize::new(0));
        let job_exited = Arc::new(Notify::new());
        let step_gate = Arc::new(Notify::new());
        let manual_clock = ManualSseClock::fixed_millis(1_760_000_000_000);

        let state = StreamState {
            cpu_pool: cpu_pool.clone(),
            shutdown_cancel: CancellationToken::new(),
            sse_clock: SseClock::Manual(manual_clock.clone()),
            heartbeat: Duration::from_secs(5),
            active_jobs: Arc::clone(&active_jobs),
            job_exited: Arc::clone(&job_exited),
            step_gate: Some(Arc::clone(&step_gate)),
        };

        let ctx = TestContext::new(1_760_000_000_000);
        let client = ctx.build_app(|_ctx, app| (state, configure_app(app)));

        let mut stream = client.get("/v1/stream/compute?steps=8").send_stream().await;
        stream.assert_status(StatusCode::OK);

        // Read first frame synchronously without waiting for EOF.
        let first = stream
            .read_sse_frames(SseReadLimits::new(1, 4096, Duration::from_secs(1)))
            .await
            .expect("first frame");
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].id.as_deref(), Some("1"));
        assert_eq!(active_jobs.load(Ordering::Acquire), 1);

        // Verify deterministic heartbeat via ManualSseClock while stream stays open.
        let wake = tokio::spawn({
            let clock = manual_clock.clone();
            async move {
                tokio::task::yield_now().await;
                clock.advance(Duration::from_secs(5));
            }
        });
        let hb = stream
            .next_sse_item(Duration::from_secs(1))
            .await
            .expect("heartbeat");
        assert_eq!(hb, Some(SseItem::Comment("keep-alive".to_owned())));
        wake.await.expect("wake");

        // Drop client stream -> producer cancel token fires deterministically with zero leaks.
        let exited = job_exited.notified();
        tokio::pin!(exited);
        exited.as_mut().enable();
        drop(stream);

        tokio::time::timeout(Duration::from_secs(1), exited)
            .await
            .expect("producer must exit promptly after client disconnect");
        assert_eq!(active_jobs.load(Ordering::Acquire), 0);
        assert_eq!(cpu_pool.available_permits(), 2);
    }
}
