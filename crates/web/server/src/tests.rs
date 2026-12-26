use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::routing::get;
use svrkit_runtime::{ReadinessCode, ReadinessRegistry, TaskSupervisionError, TaskSupervisor};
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
                        ServerParts::new(router, supervisor).with_after_drain(async move || {
                            if let Ok(mut log) = events_hook.lock() {
                                log.push("after_drain");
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
                        .register_critical("slow-startup-dep", Duration::from_secs(60), move || {
                            let started_tx = Arc::clone(&started_tx);
                            let probe_dropped_flag = Arc::clone(&probe_dropped_flag);
                            async move {
                                let _guard = DropFlag(probe_dropped_flag);
                                if let Some(tx) = started_tx.lock().expect("lock").take() {
                                    let _ = tx.send(());
                                }
                                std::future::pending::<Result<(), &'static str>>().await
                            }
                        })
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
                        .register_critical("hanging-startup", Duration::from_secs(60), move || {
                            let started_tx = Arc::clone(&started_tx);
                            let dropped_flag = Arc::clone(&dropped_flag);
                            async move {
                                let _guard = DropFlag(dropped_flag);
                                if let Some(tx) = started_tx.lock().expect("lock").take() {
                                    let _ = tx.send(());
                                }
                                std::future::pending::<Result<(), &'static str>>().await
                            }
                        })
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
