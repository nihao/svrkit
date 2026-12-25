use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use svrkit_axum::observation::ObservationConfig;
use svrkit_axum::response::{SseConfig, SseFrame, spawn_sse_response};
use svrkit_axum::routing::{RouteGroup, RouterBuilder};
use svrkit_axum::stack::HttpDefaults;
use tower::ServiceExt as _;

thread_local! {
    static ENTERED_STACK: RefCell<Vec<tracing::span::Id>> = const { RefCell::new(Vec::new()) };
}

struct GlobalSpanCounter {
    next_id: AtomicU64,
    http_request_spans: AtomicUsize,
    sse_probe_parent: Mutex<Option<&'static str>>,
    metas: Mutex<HashMap<u64, &'static tracing::Metadata<'static>>>,
}

impl tracing::Subscriber for GlobalSpanCounter {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn max_level_hint(&self) -> Option<tracing::metadata::LevelFilter> {
        Some(tracing::metadata::LevelFilter::TRACE)
    }

    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let meta = span.metadata();
        if meta.name() == "http.request" {
            self.http_request_spans.fetch_add(1, Ordering::SeqCst);
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = self.metas.lock() {
            map.insert(id, meta);
        }
        tracing::span::Id::from_u64(id)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        if event.metadata().target() == "sse_probe" {
            let top = ENTERED_STACK.with(|s| s.borrow().last().cloned());
            let name = top.and_then(|id| {
                self.metas
                    .lock()
                    .ok()
                    .and_then(|map| map.get(&id.into_u64()).map(|m| m.name()))
            });
            if let Ok(mut slot) = self.sse_probe_parent.lock() {
                *slot = name;
            }
        }
    }

    fn enter(&self, span: &tracing::span::Id) {
        ENTERED_STACK.with(|s| s.borrow_mut().push(span.clone()));
    }

    fn exit(&self, _span: &tracing::span::Id) {
        ENTERED_STACK.with(|s| {
            s.borrow_mut().pop();
        });
    }

    fn current_span(&self) -> tracing_core::span::Current {
        let top = ENTERED_STACK.with(|s| s.borrow().last().cloned());
        let Some(id) = top else {
            return tracing_core::span::Current::none();
        };
        let meta = self
            .metas
            .lock()
            .ok()
            .and_then(|map| map.get(&id.into_u64()).copied());
        match meta {
            Some(m) => tracing_core::span::Current::new(id, m),
            None => tracing_core::span::Current::none(),
        }
    }
}

fn counter() -> &'static Arc<GlobalSpanCounter> {
    static COUNTER: OnceLock<Arc<GlobalSpanCounter>> = OnceLock::new();
    COUNTER.get_or_init(|| {
        let c = Arc::new(GlobalSpanCounter {
            next_id: AtomicU64::new(1),
            http_request_spans: AtomicUsize::new(0),
            sse_probe_parent: Mutex::new(None),
            metas: Mutex::new(HashMap::new()),
        });
        let _ = tracing::subscriber::set_global_default(Arc::clone(&c));
        c
    })
}

#[tokio::test]
async fn router_builder_emits_at_most_one_http_request_span_across_new_default_bare_and_sse() {
    let c = counter();

    // 1. RouterBuilder::new() and ::default() enable single http.request trace out of the box.
    for app in [
        RouterBuilder::new()
            .route("/ping", get(|| async { "pong" }))
            .build(),
        RouterBuilder::default()
            .route("/ping", get(|| async { "pong" }))
            .build(),
    ] {
        c.http_request_spans.store(0, Ordering::SeqCst);
        let r = app
            .oneshot(Request::builder().uri("/ping").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(c.http_request_spans.load(Ordering::SeqCst), 1);
    }

    // 2. RouterBuilder::bare() emits 0 http.request spans by default.
    let app_bare = RouterBuilder::bare()
        .route("/ping", get(|| async { "pong" }))
        .build();

    c.http_request_spans.store(0, Ordering::SeqCst);
    let r = app_bare
        .oneshot(Request::builder().uri("/ping").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(c.http_request_spans.load(Ordering::SeqCst), 0);

    // 3. Both HttpDefaults::default() (trace: true) AND ObservationConfig::with_http_trace(true):
    // MUST emit EXACTLY ONE `http.request` span!
    let app_both = RouterBuilder::new()
        .group(RouteGroup::new("/api").route("/ping", get(|| async { "pong" })))
        .with_defaults(HttpDefaults::default())
        .with_observation(ObservationConfig::new().with_http_trace(true))
        .build();

    c.http_request_spans.store(0, Ordering::SeqCst);
    let r = app_both
        .oneshot(
            Request::builder()
                .uri("/api/ping")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(c.http_request_spans.load(Ordering::SeqCst), 1);

    // 4. RouterBuilder::new() + ObservationConfig::new() (without explicit with_http_trace):
    // inherits defaults trace and emits EXACTLY ONE `http.request` span.
    let app_new_with_obs = RouterBuilder::new()
        .route("/ping", get(|| async { "pong" }))
        .with_observation(ObservationConfig::new())
        .build();

    c.http_request_spans.store(0, Ordering::SeqCst);
    let r = app_new_with_obs
        .oneshot(Request::builder().uri("/ping").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(c.http_request_spans.load(Ordering::SeqCst), 1);

    // 5. Disabling trace via HttpDefaults::default().with_trace(false) (with or without
    // ObservationConfig) emits 0 `http.request` spans.
    for app in [
        RouterBuilder::new()
            .route("/ping", get(|| async { "pong" }))
            .with_defaults(HttpDefaults::default().with_trace(false))
            .build(),
        RouterBuilder::new()
            .route("/ping", get(|| async { "pong" }))
            .with_defaults(HttpDefaults::default().with_trace(false))
            .with_observation(ObservationConfig::new().with_http_trace(false))
            .build(),
        RouterBuilder::bare()
            .route("/ping", get(|| async { "pong" }))
            .with_observation(ObservationConfig::new())
            .build(),
    ] {
        c.http_request_spans.store(0, Ordering::SeqCst);
        let r = app
            .oneshot(Request::builder().uri("/ping").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(c.http_request_spans.load(Ordering::SeqCst), 0);
    }

    // 6. Opt-in observation trace on bare() or trace(false) defaults emits EXACTLY ONE span.
    for app in [
        RouterBuilder::bare()
            .route("/ping", get(|| async { "pong" }))
            .with_observation(ObservationConfig::new().with_http_trace(true))
            .build(),
        RouterBuilder::new()
            .route("/ping", get(|| async { "pong" }))
            .with_defaults(HttpDefaults::default().with_trace(false))
            .with_observation(ObservationConfig::new().with_http_trace(true))
            .build(),
    ] {
        c.http_request_spans.store(0, Ordering::SeqCst);
        let r = app
            .oneshot(Request::builder().uri("/ping").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(c.http_request_spans.load(Ordering::SeqCst), 1);
    }

    // 7. SSE producer inherits the active single `http.request` tracing::Span!
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let done_tx = Arc::new(Mutex::new(Some(done_tx)));
    let app_sse = RouterBuilder::new()
        .route(
            "/sse",
            get(move || {
                let done_tx = Arc::clone(&done_tx);
                async move {
                    spawn_sse_response(SseConfig::with_capacity(2), move |tx, _cancel| async move {
                        tracing::info!(target: "sse_probe", "producer running");
                        if let Ok(mut slot) = done_tx.lock()
                            && let Some(ch) = slot.take()
                        {
                            let _ = ch.send(());
                        }
                        let _ = tx.send(SseFrame::data("hi")).await;
                    })
                }
            }),
        )
        .with_observation(ObservationConfig::new().with_http_trace(true))
        .build();

    c.http_request_spans.store(0, Ordering::SeqCst);
    let resp = app_sse
        .oneshot(Request::builder().uri("/sse").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    done_rx.await.unwrap();
    assert_eq!(*c.sse_probe_parent.lock().unwrap(), Some("http.request"));
    assert_eq!(c.http_request_spans.load(Ordering::SeqCst), 1);
    drop(resp);
}
