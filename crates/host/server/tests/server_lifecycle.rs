#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test suite assertions and helpers"
)]
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::routing::get;
use serde_json::Value;
use svrkit_axum::health::{HealthRoutes, health_router};
use svrkit_axum::observation::ObservationConfig;
use svrkit_axum::response::{
    SequencedSseHub, SseConfig, SseFrame, spawn_sequenced_sse_response, spawn_sse_response,
};
use svrkit_axum::routing::{HttpPolicyConfig, RouterPolicyExt as _};
use svrkit_runtime::{
    CancellationToken, ReadinessCode, ReadinessRegistry, TaskSupervisionError, TaskSupervisor,
};
use svrkit_server::{ServeError, Server, ServerError, ServerParts};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::{Notify, oneshot};

async fn send_raw_http_get(addr: SocketAddr, path: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write req");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read response");
    let text = String::from_utf8(raw).expect("utf8 response");
    let (head, body) = text.split_once("\r\n\r\n").expect("http header separator");
    let status_line = head.lines().next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    (status, head.to_owned(), body.to_owned())
}

async fn read_until_contains(stream: &mut TcpStream, needle: &str, timeout: Duration) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 1024];
    tokio::time::timeout(timeout, async {
        loop {
            let n = stream.read(&mut chunk).await.expect("read chunk");
            assert!(n > 0, "unexpected EOF before receiving `{needle}`");
            buf.extend_from_slice(&chunk[..n]);
            let text = String::from_utf8_lossy(&buf);
            if text.contains(needle) {
                return text.into_owned();
            }
        }
    })
    .await
    .expect("timed out waiting for expected stream bytes")
}

#[tokio::test]
async fn active_direct_sse_drains_cleanly_via_before_drain_without_drain_timeout() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let sse_shutdown = CancellationToken::new();
    let sse_shutdown_for_route = sse_shutdown.clone();
    let sse_shutdown_for_hook = sse_shutdown.clone();
    let producer_exited = Arc::new(AtomicBool::new(false));
    let producer_exited_route = Arc::clone(&producer_exited);

    let server = Server::new(addr).with_drain_timeout(Duration::from_millis(600));
    let server_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(
                listener,
                async move {
                    let _ = stop_rx.await;
                },
                move |ctx| async move {
                    let router = Router::new().route(
                        "/events",
                        get(move || {
                            let shutdown = sse_shutdown_for_route.clone();
                            let exited = Arc::clone(&producer_exited_route);
                            async move {
                                let cfg = SseConfig::with_capacity(8).with_shutdown(shutdown);
                                spawn_sse_response(cfg, move |tx, cancel| async move {
                                    let _ = tx.send(SseFrame::event("ready", "connected")).await;
                                    cancel.cancelled().await;
                                    exited.store(true, Ordering::Release);
                                })
                            }
                        }),
                    );

                    Ok::<_, String>(
                        ServerParts::from_router(router, ctx.lifecycle).with_before_drain(
                            move || async move {
                                sse_shutdown_for_hook.cancel();
                            },
                        ),
                    )
                },
            )
            .await
    });

    let mut client = TcpStream::connect(addr).await.expect("connect sse");
    client
        .write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write sse req");

    let initial =
        read_until_contains(&mut client, "data: connected\n\n", Duration::from_secs(2)).await;
    assert!(initial.contains("200 OK"));
    assert!(initial.to_ascii_lowercase().contains("text/event-stream"));

    let started = Instant::now();
    let _ = stop_tx.send(());

    // Active SSE stream must reach clean EOF promptly because before_drain cancelled it.
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_millis(400), client.read_to_end(&mut rest))
        .await
        .expect("SSE client must observe EOF promptly")
        .expect("read eof");

    let result = server_task.await.expect("join server");
    assert!(
        result.is_ok(),
        "expected clean graceful drain without DrainTimeout, got {result:?}"
    );
    assert!(started.elapsed() < Duration::from_millis(450));
    assert!(producer_exited.load(Ordering::Acquire));
}

#[tokio::test]
async fn active_sequenced_sse_hub_drains_cleanly_via_before_drain_and_times_out_without_it() {
    // 1. With before_drain closing SequencedSseHub -> drains cleanly, no DrainTimeout.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let hub = SequencedSseHub::new(8);
    let hub_route = hub.clone();
    let hub_hook = hub.clone();

    let server = Server::new(addr).with_drain_timeout(Duration::from_millis(500));
    let server_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(
                listener,
                async move {
                    let _ = stop_rx.await;
                },
                move |ctx| async move {
                    let router = Router::new().route(
                        "/stream",
                        get(move || {
                            let hub = hub_route.clone();
                            async move {
                                let cfg = SseConfig::with_capacity(8);
                                let sub = hub.subscribe(None, &cfg);
                                spawn_sequenced_sse_response(cfg, sub)
                            }
                        }),
                    );
                    Ok::<_, String>(
                        ServerParts::from_router(router, ctx.lifecycle).with_before_drain(
                            move || async move {
                                hub_hook.close();
                            },
                        ),
                    )
                },
            )
            .await
    });

    let mut client = TcpStream::connect(addr).await.expect("connect stream");
    client
        .write_all(b"GET /stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write stream req");

    // Wait until subscriber is attached, then publish first sequenced frame.
    tokio::time::timeout(Duration::from_secs(2), async {
        while hub.subscriber_count() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("subscriber attached");
    assert_eq!(hub.publish(Some("tick"), "seq-1"), 1);

    let initial = read_until_contains(&mut client, "data: seq-1\n\n", Duration::from_secs(2)).await;
    assert!(initial.contains("id: 1"));

    let _ = stop_tx.send(());
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_millis(400), client.read_to_end(&mut rest))
        .await
        .expect("hub close ends SSE stream")
        .expect("eof");
    server_task.await.expect("join").expect("clean drain");

    // 2. Contrast: same active SSE WITHOUT closing it in before_drain -> DrainTimeout.
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind2");
    let addr2 = listener2.local_addr().expect("addr2");
    let (stop2_tx, stop2_rx) = oneshot::channel::<()>();
    let hub2 = SequencedSseHub::new(4);
    let hub2_route = hub2.clone();

    let server2 = Server::new(addr2).with_drain_timeout(Duration::from_millis(80));
    let server_task2 = tokio::spawn(async move {
        server2
            .serve_with_shutdown(
                listener2,
                async move {
                    let _ = stop2_rx.await;
                },
                move |ctx| async move {
                    let router = Router::new().route(
                        "/stream",
                        get(move || {
                            let hub = hub2_route.clone();
                            async move {
                                let cfg = SseConfig::with_capacity(4);
                                let sub = hub.subscribe(None, &cfg);
                                spawn_sequenced_sse_response(cfg, sub)
                            }
                        }),
                    );
                    Ok::<_, String>(ServerParts::from_router(router, ctx.lifecycle))
                },
            )
            .await
    });

    let mut client2 = TcpStream::connect(addr2).await.expect("connect stream2");
    client2
        .write_all(b"GET /stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write req2");
    tokio::time::timeout(Duration::from_secs(2), async {
        while hub2.subscriber_count() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("sub2 attached");
    hub2.publish(None, "still-open");
    let _ = read_until_contains(&mut client2, "data: still-open\n\n", Duration::from_secs(2)).await;

    let _ = stop2_tx.send(());
    let err = server_task2
        .await
        .expect("join2")
        .expect_err("unclosed SSE must trigger DrainTimeout");
    assert!(matches!(
        err,
        ServerError::Serve(ServeError::DrainTimeout { .. })
    ));
    hub2.close();
    drop(client2);
}

#[tokio::test]
async fn dual_phase_hooks_preserve_order_single_execution_and_immediate_not_ready() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (stop_tx, stop_rx) = oneshot::channel::<()>();

    let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let hook_runs = Arc::new(AtomicUsize::new(0));
    let before_saw_shutdown = Arc::new(AtomicBool::new(false));
    let before_saw_unready = Arc::new(AtomicBool::new(false));
    let after_done = Arc::new(Notify::new());
    let sse_cancel = CancellationToken::new();

    let events_server_before = Arc::clone(&events);
    let runs_server_before = Arc::clone(&hook_runs);
    let events_server_after = Arc::clone(&events);
    let runs_server_after = Arc::clone(&hook_runs);
    let after_done_server = Arc::clone(&after_done);

    let events_build = Arc::clone(&events);
    let runs_build = Arc::clone(&hook_runs);
    let before_saw_shutdown_build = Arc::clone(&before_saw_shutdown);
    let before_saw_unready_build = Arc::clone(&before_saw_unready);
    let after_done_build = Arc::clone(&after_done);
    let sse_cancel_build = sse_cancel.clone();

    let server = Server::new(addr)
        .with_drain_timeout(Duration::from_secs(2))
        .with_before_drain(move || async move {
            runs_server_before.fetch_add(1, Ordering::AcqRel);
            events_server_before
                .lock()
                .expect("lock")
                .push("server_before_drain");
        })
        .with_after_drain(move || async move {
            runs_server_after.fetch_add(1, Ordering::AcqRel);
            events_server_after
                .lock()
                .expect("lock")
                .push("server_after_drain");
            after_done_server.notify_waiters();
        });

    let server_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(
                listener,
                async move {
                    let _ = stop_rx.await;
                },
                move |ctx| async move {
                    ctx.readiness
                        .register_critical("db", Duration::from_secs(1), || async {
                            Ok::<(), &'static str>(())
                        })
                        .expect("register db");

                    let mut supervisor = TaskSupervisor::<String>::new(Arc::clone(&ctx.lifecycle));
                    let worker_shutdown = ctx.shutdown.clone();
                    let events_worker = Arc::clone(&events_build);
                    let after_done_worker = Arc::clone(&after_done_build);
                    supervisor.spawn_critical("worker", async move {
                        worker_shutdown.cancelled().await;
                        // Proves all after_drain hooks finish BEFORE join_all completes.
                        after_done_worker.notified().await;
                        events_worker.lock().expect("lock").push("worker_joined");
                        Ok(())
                    });

                    let events_sse = Arc::clone(&events_build);
                    let sse_cancel_route = sse_cancel_build.clone();
                    let router = Router::new().route(
                        "/sse",
                        get(move || {
                            let cancel_tok = sse_cancel_route.clone();
                            let events_sse = Arc::clone(&events_sse);
                            async move {
                                let cfg = SseConfig::with_capacity(4).with_shutdown(cancel_tok);
                                spawn_sse_response(cfg, move |tx, cancel| async move {
                                    let _ = tx.send(SseFrame::data("live")).await;
                                    cancel.cancelled().await;
                                    events_sse.lock().expect("lock").push("sse_drained");
                                })
                            }
                        }),
                    );

                    let shutdown_check = ctx.shutdown.clone();
                    let registry_check = ctx.readiness.clone();
                    let events_b1 = Arc::clone(&events_build);
                    let runs_b1 = Arc::clone(&runs_build);
                    let events_a1 = Arc::clone(&events_build);
                    let runs_a1 = Arc::clone(&runs_build);
                    let events_a2 = Arc::clone(&events_build);
                    let runs_a2 = Arc::clone(&runs_build);

                    Ok(ServerParts::new(router, supervisor)
                        .with_before_drain(move || async move {
                            runs_b1.fetch_add(1, Ordering::AcqRel);
                            before_saw_shutdown_build
                                .store(shutdown_check.is_shutting_down(), Ordering::Release);
                            before_saw_unready_build
                                .store(!registry_check.is_ready(), Ordering::Release);
                            events_b1.lock().expect("lock").push("build_before_drain");
                            sse_cancel_build.cancel();
                        })
                        .with_after_drain(move || async move {
                            runs_a1.fetch_add(1, Ordering::AcqRel);
                            events_a1.lock().expect("lock").push("build_after_drain_1");
                        })
                        .with_after_drain(move || async move {
                            runs_a2.fetch_add(1, Ordering::AcqRel);
                            events_a2.lock().expect("lock").push("build_after_drain_2");
                        }))
                },
            )
            .await
    });

    let mut client = TcpStream::connect(addr).await.expect("connect sse");
    client
        .write_all(b"GET /sse HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write");
    let _ = read_until_contains(&mut client, "data: live\n\n", Duration::from_secs(2)).await;

    let _ = stop_tx.send(());
    let mut rest = Vec::new();
    let _ = client.read_to_end(&mut rest).await;
    server_task.await.expect("join").expect("serve ok");

    assert!(before_saw_shutdown.load(Ordering::Acquire));
    assert!(before_saw_unready.load(Ordering::Acquire));
    assert_eq!(hook_runs.load(Ordering::Acquire), 5);

    let recorded = events.lock().expect("lock").clone();
    assert_eq!(
        recorded,
        vec![
            "server_before_drain",
            "build_before_drain",
            "sse_drained",
            "build_after_drain_1",
            "build_after_drain_2",
            "server_after_drain",
            "worker_joined",
        ]
    );
}

#[tokio::test]
async fn hung_before_drain_hook_times_out_within_budget_and_still_cleans_up_tasks() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let after_ran = Arc::new(AtomicBool::new(false));
    let worker_exited = Arc::new(AtomicBool::new(false));
    let after_ran_build = Arc::clone(&after_ran);
    let worker_exited_build = Arc::clone(&worker_exited);

    let server = Server::new(addr)
        .with_drain_timeout(Duration::from_millis(80))
        .with_cleanup_timeout(Duration::from_millis(120));

    let started = Instant::now();
    let server_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(
                listener,
                async move {
                    let _ = stop_rx.await;
                },
                move |ctx| async move {
                    let shutdown = ctx.shutdown.clone();
                    let mut supervisor = TaskSupervisor::<String>::new(Arc::clone(&ctx.lifecycle));
                    supervisor.spawn_critical("clean-worker", async move {
                        shutdown.cancelled().await;
                        worker_exited_build.store(true, Ordering::Release);
                        Ok(())
                    });

                    let router = Router::new().route("/ping", get(|| async { "pong" }));
                    Ok(ServerParts::new(router, supervisor)
                        .with_before_drain(|| async {
                            std::future::pending::<()>().await;
                        })
                        .with_after_drain(move || async move {
                            after_ran_build.store(true, Ordering::Release);
                        }))
                },
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = stop_tx.send(());

    let err = server_task
        .await
        .expect("join")
        .expect_err("hung before_drain must return DrainTimeout");
    assert!(matches!(
        err,
        ServerError::Serve(ServeError::DrainTimeout { .. })
    ));
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(after_ran.load(Ordering::Acquire));
    assert!(worker_exited.load(Ordering::Acquire));
}

#[tokio::test]
async fn hung_after_drain_and_hung_worker_timeout_within_cleanup_budget_and_abort_tasks() {
    struct AbortGuard(Arc<AtomicBool>);
    impl Drop for AbortGuard {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    // 1. Hung after_drain hook times out and aborts remaining supervised tasks.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let aborted = Arc::new(AtomicBool::new(false));
    let aborted_worker = Arc::clone(&aborted);

    let server = Server::new(addr)
        .with_drain_timeout(Duration::from_millis(80))
        .with_cleanup_timeout(Duration::from_millis(80));
    let started = Instant::now();
    let server_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(
                listener,
                async move {
                    let _ = stop_rx.await;
                },
                move |ctx| async move {
                    let mut supervisor = TaskSupervisor::<String>::new(Arc::clone(&ctx.lifecycle));
                    supervisor.spawn_critical("hung-worker-after-drain", async move {
                        let _guard = AbortGuard(aborted_worker);
                        std::future::pending().await
                    });
                    let router = Router::new().route("/ping", get(|| async { "pong" }));
                    Ok(
                        ServerParts::new(router, supervisor).with_after_drain(|| async {
                            std::future::pending::<()>().await;
                        }),
                    )
                },
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = stop_tx.send(());
    let err = server_task
        .await
        .expect("join")
        .expect_err("hung after_drain must time out");
    assert!(matches!(err, ServerError::CleanupTimeout { .. }));
    assert!(started.elapsed() < Duration::from_secs(1));

    // Give runtime a tick to finish dropping the aborted task future.
    tokio::time::timeout(Duration::from_millis(300), async {
        while !aborted.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("aborted task drop guard must fire");

    // 2. Healthy after_drain + hung background worker -> CleanupTimeout + abort.
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind2");
    let addr2 = listener2.local_addr().expect("addr2");
    let (stop2_tx, stop2_rx) = oneshot::channel::<()>();
    let aborted2 = Arc::new(AtomicBool::new(false));
    let aborted2_worker = Arc::clone(&aborted2);

    let server2 = Server::new(addr2)
        .with_drain_timeout(Duration::from_millis(80))
        .with_cleanup_timeout(Duration::from_millis(80));
    let server_task2 = tokio::spawn(async move {
        server2
            .serve_with_shutdown(
                listener2,
                async move {
                    let _ = stop2_rx.await;
                },
                move |ctx| async move {
                    let mut supervisor = TaskSupervisor::<String>::new(Arc::clone(&ctx.lifecycle));
                    supervisor.spawn_critical("hung-worker", async move {
                        let _guard = AbortGuard(aborted2_worker);
                        std::future::pending().await
                    });
                    let router = Router::new().route("/ping", get(|| async { "pong" }));
                    Ok(ServerParts::new(router, supervisor).with_after_drain(|| async {}))
                },
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = stop2_tx.send(());
    let err2 = server_task2
        .await
        .expect("join2")
        .expect_err("hung worker must time out");
    assert!(matches!(err2, ServerError::CleanupTimeout { .. }));
    tokio::time::timeout(Duration::from_millis(300), async {
        while !aborted2.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("hung worker must be aborted on cleanup timeout");
}

#[tokio::test]
async fn critical_task_panic_and_error_trigger_immediate_shutdown_drain_sse_and_report_root_cause()
{
    // 1. Critical task panic closes active SSE via before_drain and reports TaskSupervisionError::Join(panic).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (crash_tx, crash_rx) = oneshot::channel::<()>();
    let sse_cancel = CancellationToken::new();
    let sse_cancel_route = sse_cancel.clone();
    let sse_cancel_hook = sse_cancel.clone();
    let after_ran = Arc::new(AtomicBool::new(false));
    let after_ran_build = Arc::clone(&after_ran);

    let server = Server::new(addr).with_drain_timeout(Duration::from_millis(600));
    let server_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(
                listener,
                std::future::pending::<()>(),
                move |ctx| async move {
                    let mut supervisor = TaskSupervisor::<String>::new(Arc::clone(&ctx.lifecycle));
                    supervisor.spawn_critical("panicking-worker", async move {
                        let _ = crash_rx.await;
                        panic!("critical worker exploded");
                    });

                    let router = Router::new().route(
                        "/events",
                        get(move || {
                            let cancel_tok = sse_cancel_route.clone();
                            async move {
                                let cfg = SseConfig::with_capacity(4).with_shutdown(cancel_tok);
                                spawn_sse_response(cfg, |tx, cancel| async move {
                                    let _ = tx.send(SseFrame::data("hello")).await;
                                    cancel.cancelled().await;
                                })
                            }
                        }),
                    );

                    Ok(ServerParts::new(router, supervisor)
                        .with_before_drain(move || async move {
                            sse_cancel_hook.cancel();
                        })
                        .with_after_drain(move || async move {
                            after_ran_build.store(true, Ordering::Release);
                        }))
                },
            )
            .await
    });

    let mut client = TcpStream::connect(addr).await.expect("connect");
    client
        .write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write");
    let _ = read_until_contains(&mut client, "data: hello\n\n", Duration::from_secs(2)).await;

    let _ = crash_tx.send(());
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_millis(400), client.read_to_end(&mut rest))
        .await
        .expect("SSE closed on panic early_exit")
        .expect("eof");

    let err = server_task
        .await
        .expect("join")
        .expect_err("panic must propagate");
    assert!(matches!(
        err,
        ServerError::Task(TaskSupervisionError::Join(ref je)) if je.is_panic()
    ));
    assert!(after_ran.load(Ordering::Acquire));

    // 2. Critical task error + stuck HTTP connection (DrainTimeout) STILL surfaces root-cause error.
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind2");
    let addr2 = listener2.local_addr().expect("addr2");
    let (entered_tx, entered_rx) = oneshot::channel::<()>();
    let (crash2_tx, crash2_rx) = oneshot::channel::<()>();
    let entered = Arc::new(Mutex::new(Some(entered_tx)));

    let server2 = Server::new(addr2).with_drain_timeout(Duration::from_millis(60));
    let server_task2 = tokio::spawn(async move {
        server2
            .serve_with_shutdown(
                listener2,
                std::future::pending::<()>(),
                move |ctx| async move {
                    let mut supervisor = TaskSupervisor::<String>::new(Arc::clone(&ctx.lifecycle));
                    supervisor.spawn_critical("fatal-worker", async move {
                        let _ = crash2_rx.await;
                        Err("fatal upstream loss".to_owned())
                    });
                    let router = Router::new().route(
                        "/hang",
                        get(move || {
                            let entered = Arc::clone(&entered);
                            async move {
                                if let Some(tx) = entered.lock().expect("lock").take() {
                                    let _ = tx.send(());
                                }
                                std::future::pending::<&'static str>().await
                            }
                        }),
                    );
                    Ok(ServerParts::new(router, supervisor))
                },
            )
            .await
    });

    let mut stuck_client = TcpStream::connect(addr2).await.expect("connect stuck");
    stuck_client
        .write_all(b"GET /hang HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write hang");
    entered_rx.await.expect("entered /hang");
    let _ = crash2_tx.send(());

    let err2 = server_task2
        .await
        .expect("join2")
        .expect_err("root cause task error must surface");
    assert!(matches!(
        err2,
        ServerError::Task(TaskSupervisionError::Task(ref msg)) if msg == "fatal upstream loss"
    ));
    drop(stuck_client);
}

#[tokio::test]
async fn real_loopback_health_routes_use_startup_context_readiness_with_auto_refresh() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let (reg_tx, reg_rx) = oneshot::channel::<ReadinessRegistry>();
    let db_ready = Arc::new(AtomicBool::new(false));
    let db_ready_probe = Arc::clone(&db_ready);
    let probe_calls = Arc::new(AtomicUsize::new(0));
    let probe_calls_build = Arc::clone(&probe_calls);

    let server = Server::new(addr)
        .with_drain_timeout(Duration::from_secs(2))
        .with_readiness_intervals(Duration::from_millis(60), Duration::from_secs(5));
    let server_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(
                listener,
                async move {
                    let _ = stop_rx.await;
                },
                move |ctx| async move {
                    ctx.readiness
                        .register_critical("database", Duration::from_secs(1), move || {
                            let flag = Arc::clone(&db_ready_probe);
                            let calls = Arc::clone(&probe_calls_build);
                            async move {
                                calls.fetch_add(1, Ordering::AcqRel);
                                if flag.load(Ordering::Acquire) {
                                    Ok(())
                                } else {
                                    Err("postgres://root:leaked-pass@db.internal:5432/app down")
                                }
                            }
                        })
                        .expect("register database");
                    let _ = reg_tx.send(ctx.readiness.clone());

                    let router = HealthRoutes::new("orders-api", "2.4.1", ctx.readiness)
                        .into_router()
                        .with_http_policy(
                            HttpPolicyConfig::default()
                                .with_request_context(Some(ObservationConfig::new())),
                        );
                    Ok::<_, String>(ServerParts::from_router(router, ctx.lifecycle))
                },
            )
            .await
    });

    let registry = reg_rx.await.expect("registry received");

    // 1. /health/live -> 200 SERVICE_LIVE
    let (status, head, body) = send_raw_http_get(addr, "/health/live").await;
    assert_eq!(status, 200);
    assert!(
        head.to_ascii_lowercase()
            .contains("cache-control: no-store")
    );
    let live: Value = serde_json::from_str(&body).expect("live json");
    assert_eq!(live["code"], "SERVICE_LIVE");
    assert_eq!(live["service"], "orders-api");
    assert_eq!(live["version"], "2.4.1");

    // 2. /health/ready immediately reflects automatic initial refresh_all -> 503 SERVICE_NOT_READY, no leak.
    let (status, head, body) = send_raw_http_get(addr, "/health/ready").await;
    assert_eq!(status, 503);
    assert!(
        head.to_ascii_lowercase()
            .contains("content-type: application/problem+json")
    );
    assert!(
        head.to_ascii_lowercase()
            .contains("cache-control: no-store")
    );
    let not_ready: Value = serde_json::from_str(&body).expect("problem json");
    assert_eq!(not_ready["status"], 503);
    assert_eq!(not_ready["code"], "SERVICE_NOT_READY");
    assert_eq!(not_ready["title"], "Service not ready");
    assert!(not_ready.get("detail").is_none());
    assert!(!body.contains("leaked-pass"));
    assert!(!body.contains("db.internal"));

    // 3. Flip probe healthy -> automatic supervised periodic refresh (60ms interval) promotes to 200 SERVICE_READY.
    db_ready.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_millis(500), async {
        while !registry.is_ready() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("supervised periodic refresh observes healthy probe");

    let (status, _, body) = send_raw_http_get(addr, "/health/ready").await;
    assert_eq!(status, 200);
    let ready: Value = serde_json::from_str(&body).expect("ready json");
    assert_eq!(ready["code"], "SERVICE_READY");
    assert_eq!(ready["service"], "orders-api");
    assert_eq!(ready["version"], "2.4.1");
    assert_eq!(ready["degraded"], false);
    assert!(probe_calls.load(Ordering::Acquire) >= 2);

    let _ = stop_tx.send(());
    server_task.await.expect("join").expect("serve ok");
    assert!(!registry.is_ready());
    assert_eq!(registry.snapshot().code, ReadinessCode::ShuttingDown);
}

#[tokio::test]
async fn slow_in_flight_periodic_probe_and_long_worker_do_not_block_shutdown_or_sse_drain() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let (slow_tick_tx, slow_tick_rx) = oneshot::channel::<()>();
    let slow_tick_tx = Arc::new(Mutex::new(Some(slow_tick_tx)));
    let tick_num = Arc::new(AtomicUsize::new(0));
    let worker_exited = Arc::new(AtomicBool::new(false));
    let worker_exited_build = Arc::clone(&worker_exited);
    let sse_cancel = CancellationToken::new();
    let sse_cancel_route = sse_cancel.clone();
    let sse_cancel_hook = sse_cancel.clone();

    let server = Server::new(addr)
        .with_drain_timeout(Duration::from_millis(500))
        .with_cleanup_timeout(Duration::from_millis(500))
        .with_readiness_intervals(Duration::from_millis(50), Duration::from_secs(5));

    let server_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(
                listener,
                async move {
                    let _ = stop_rx.await;
                },
                move |ctx| async move {
                    let slow_tx = Arc::clone(&slow_tick_tx);
                    let tick_counter = Arc::clone(&tick_num);
                    ctx.readiness
                        .register_critical(
                            "slow-on-second-tick",
                            Duration::from_secs(60),
                            move || {
                                let slow_tx = Arc::clone(&slow_tx);
                                let tick_counter = Arc::clone(&tick_counter);
                                async move {
                                    let n = tick_counter.fetch_add(1, Ordering::AcqRel) + 1;
                                    if n == 1 {
                                        Ok::<(), &'static str>(())
                                    } else {
                                        if let Some(tx) = slow_tx.lock().expect("lock").take() {
                                            let _ = tx.send(());
                                        }
                                        std::future::pending::<Result<(), &'static str>>().await
                                    }
                                }
                            },
                        )
                        .expect("register probe");

                    let shutdown = ctx.shutdown.clone();
                    let mut supervisor = TaskSupervisor::<String>::new(Arc::clone(&ctx.lifecycle));
                    supervisor.spawn_critical("long-worker", async move {
                        shutdown.cancelled().await;
                        worker_exited_build.store(true, Ordering::Release);
                        Ok(())
                    });

                    let router = Router::new()
                        .merge(health_router("drain-api", "0.3.0", ctx.readiness))
                        .route(
                            "/events",
                            get(move || {
                                let cancel_tok = sse_cancel_route.clone();
                                async move {
                                    let cfg = SseConfig::with_capacity(4).with_shutdown(cancel_tok);
                                    spawn_sse_response(cfg, |tx, cancel| async move {
                                        let _ = tx.send(SseFrame::data("open")).await;
                                        cancel.cancelled().await;
                                    })
                                }
                            }),
                        );

                    Ok(
                        ServerParts::new(router, supervisor).with_before_drain(
                            move || async move {
                                sse_cancel_hook.cancel();
                            },
                        ),
                    )
                },
            )
            .await
    });

    // Attach active SSE client.
    let mut client = TcpStream::connect(addr).await.expect("connect sse");
    client
        .write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write");
    let _ = read_until_contains(&mut client, "data: open\n\n", Duration::from_secs(2)).await;

    // Wait until the periodic refresh has entered the 60s hanging probe.
    tokio::time::timeout(Duration::from_millis(500), slow_tick_rx)
        .await
        .expect("second periodic tick started")
        .expect("oneshot ok");

    // Trigger shutdown while both SSE stream AND 60s probe AND long worker are active.
    let started = Instant::now();
    let _ = stop_tx.send(());

    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_millis(400), client.read_to_end(&mut rest))
        .await
        .expect("SSE drains promptly")
        .expect("eof");

    tokio::time::timeout(Duration::from_millis(500), server_task)
        .await
        .expect("slow periodic probe must not block shutdown")
        .expect("join")
        .expect("clean shutdown");

    assert!(started.elapsed() < Duration::from_millis(500));
    assert!(worker_exited.load(Ordering::Acquire));
}
