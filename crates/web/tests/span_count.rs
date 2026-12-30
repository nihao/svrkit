use std::cell::RefCell;
use std::collections::HashMap;
use std::future::{Ready, ready};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use axum::Router;
use axum::body::Body;
use axum::http::request::Parts;
use axum::http::{Request, StatusCode, header};
use axum::routing::get;
use svrkit_web::extract::{AuthClaims, Authenticator};
use svrkit_web::layer::RequestContextConfig;
use svrkit_web::protocol::SseFrame;
use svrkit_web::response::{ApiError, SseConfig, spawn_sse_response};
use svrkit_web::routing::{HttpPolicyConfig, RouterPolicyExt as _};
use tower::ServiceExt as _;

thread_local! {
    static ENTERED_STACK: RefCell<Vec<tracing::span::Id>> = const { RefCell::new(Vec::new()) };
}

struct EnduserVisitor(Option<String>);

impl tracing::field::Visit for EnduserVisitor {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "enduser.id" {
            self.0 = Some(value.to_owned());
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "enduser.id" {
            self.0 = Some(format!("{value:?}"));
        }
    }
}

struct GlobalSpanCounter {
    next_id: AtomicU64,
    http_request_spans: AtomicUsize,
    server_error_events: AtomicUsize,
    sse_probe_parent: Mutex<Option<&'static str>>,
    recorded_enduser_id: Mutex<Option<String>>,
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

    fn record(&self, span: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        let is_http_request = self
            .metas
            .lock()
            .ok()
            .and_then(|map| map.get(&span.into_u64()).map(|m| m.name()))
            == Some("http.request");
        if is_http_request {
            let mut visitor = EnduserVisitor(None);
            values.record(&mut visitor);
            if let Some(sub) = visitor.0
                && let Ok(mut slot) = self.recorded_enduser_id.lock()
            {
                *slot = Some(sub);
            }
        }
    }
    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        if *event.metadata().level() == tracing::Level::ERROR
            && event.metadata().target() == "svrkit_web::layer::request_context"
        {
            self.server_error_events.fetch_add(1, Ordering::SeqCst);
        }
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
            server_error_events: AtomicUsize::new(0),
            sse_probe_parent: Mutex::new(None),
            recorded_enduser_id: Mutex::new(None),
            metas: Mutex::new(HashMap::new()),
        });
        let _ = tracing::subscriber::set_global_default(Arc::clone(&c));
        c
    })
}

struct StaticSubjectAuth;

impl Authenticator for StaticSubjectAuth {
    type Claims = String;
    type Future = Ready<Result<String, ApiError>>;

    fn authenticate(&self, parts: &Parts) -> Self::Future {
        let ok = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            == Some("Bearer alice-tok");
        if ok {
            ready(Ok("user-alice-42".to_owned()))
        } else {
            ready(Err(ApiError::unauthenticated(
                "UNAUTHENTICATED",
                "Authentication required",
            )))
        }
    }

    fn subject_id(claims: &Self::Claims) -> Option<&str> {
        Some(claims.as_str())
    }
}

#[tokio::test]
async fn router_policy_ext_emits_at_most_one_http_request_span_and_propagates_to_sse()
-> Result<(), Box<dyn std::error::Error>> {
    let c = counter();

    // 1. HttpPolicyConfig::default() emits exactly one http.request span.
    let app_default = Router::new()
        .route("/ping", get(|| async { "pong" }))
        .with_http_policy(HttpPolicyConfig::default());
    c.http_request_spans.store(0, Ordering::SeqCst);
    let r = app_default
        .oneshot(Request::builder().uri("/ping").body(Body::empty())?)
        .await?;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(c.http_request_spans.load(Ordering::SeqCst), 1);

    // 2. Bare router emits 0 http.request spans.
    let app_bare = Router::new().route("/ping", get(|| async { "pong" }));
    c.http_request_spans.store(0, Ordering::SeqCst);
    let r = app_bare
        .oneshot(Request::builder().uri("/ping").body(Body::empty())?)
        .await?;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(c.http_request_spans.load(Ordering::SeqCst), 0);

    // 3. Disabling trace via with_trace(false) emits 0 spans.
    let mut no_trace = HttpPolicyConfig::default();
    if let Some(ctx) = no_trace.request_context.as_mut() {
        ctx.http_trace = false;
    }
    let app_no_trace = Router::new()
        .route("/ping", get(|| async { "pong" }))
        .with_http_policy(no_trace);
    c.http_request_spans.store(0, Ordering::SeqCst);
    let r = app_no_trace
        .oneshot(Request::builder().uri("/ping").body(Body::empty())?)
        .await?;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(c.http_request_spans.load(Ordering::SeqCst), 0);

    // 4. SSE producer inherits the active single `http.request` tracing::Span!
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let done_tx = Arc::new(Mutex::new(Some(done_tx)));
    let app_sse = Router::new()
        .route(
            "/sse",
            get(move || {
                let done_tx = Arc::clone(&done_tx);
                async move {
                    spawn_sse_response(SseConfig::new(2), move |tx, _cancel| async move {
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
        .with_request_context({
            let mut ctx = RequestContextConfig::new();
            ctx.http_trace = true;
            ctx
        });

    c.http_request_spans.store(0, Ordering::SeqCst);
    let resp = app_sse
        .oneshot(Request::builder().uri("/sse").body(Body::empty())?)
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    done_rx.await?;
    let parent = *c.sse_probe_parent.lock().map_err(|_| "lock poisoned")?;
    assert_eq!(parent, Some("http.request"));
    assert_eq!(c.http_request_spans.load(Ordering::SeqCst), 1);
    drop(resp);

    // 5. Authenticated request records `enduser.id` onto the single `http.request` span.
    let app_auth = Router::new()
        .route(
            "/me",
            get(|AuthClaims(user): AuthClaims<String>| async move { user }),
        )
        .with_auth(StaticSubjectAuth)
        .with_http_policy(HttpPolicyConfig::default());

    c.http_request_spans.store(0, Ordering::SeqCst);
    if let Ok(mut slot) = c.recorded_enduser_id.lock() {
        *slot = None;
    }
    let authed = app_auth
        .oneshot(
            Request::builder()
                .uri("/me")
                .header(header::AUTHORIZATION, "Bearer alice-tok")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(authed.status(), StatusCode::OK);
    assert_eq!(c.http_request_spans.load(Ordering::SeqCst), 1);
    let recorded_sub = c
        .recorded_enduser_id
        .lock()
        .map_err(|_| "lock poisoned")?
        .clone();
    assert_eq!(recorded_sub.as_deref(), Some("user-alice-42"));

    // 6. Stacking ProblemPolicyLayer inside RequestContextLayer logs 5xx exactly once.
    use svrkit_web::protocol::ProblemPolicy;
    use svrkit_web::response::ProblemPolicyLayer;

    let stacked = Router::new()
        .route(
            "/boom",
            get(|| async { ApiError::internal("BOOM", "internal failure") }),
        )
        .layer(ProblemPolicyLayer::new(ProblemPolicy::new("urn:inner:")))
        .with_http_policy(HttpPolicyConfig::default());

    c.server_error_events.store(0, Ordering::SeqCst);
    let boom = stacked
        .oneshot(Request::builder().uri("/boom").body(Body::empty())?)
        .await?;
    assert_eq!(boom.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        c.server_error_events.load(Ordering::SeqCst),
        1,
        "stacked ProblemPolicyLayer + RequestContextLayer must log 5xx exactly once"
    );
    Ok(())
}
