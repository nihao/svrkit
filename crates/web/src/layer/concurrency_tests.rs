use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, Ordering};

use http::StatusCode;
use http_body::{Body as _, Frame};
use http_body_util::{BodyExt as _, Full};
use tower::{ServiceBuilder, ServiceExt as _};

use super::*;

struct HoldBody {
    step: u8,
    release: Arc<AtomicBool>,
}

impl From<Bytes> for HoldBody {
    fn from(_: Bytes) -> Self {
        Self {
            step: 2,
            release: Arc::new(AtomicBool::new(true)),
        }
    }
}

impl http_body::Body for HoldBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.step {
            0 => {
                self.step = 1;
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"data: 1\n\n")))))
            }
            1 => {
                if self.release.load(Ordering::Acquire) {
                    self.step = 2;
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"data: 2\n\n")))))
                } else {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
            _ => Poll::Ready(None),
        }
    }
}

#[tokio::test]
async fn dual_budget_prevents_sse_streams_from_starving_short_requests_and_exempts_health()
-> Result<(), Box<dyn std::error::Error>> {
    let req_budget = RequestConcurrencyBudget::new(1);
    let stream_budget = StreamSubscriptionBudget::new(1);
    let release = Arc::new(AtomicBool::new(false));
    let release_svc = Arc::clone(&release);

    let svc = ServiceBuilder::new()
        .layer(ConcurrencyLimitBodyLayer::new(
            req_budget.clone(),
            stream_budget.clone(),
        ))
        .service_fn(move |req: Request<Full<Bytes>>| {
            let release = Arc::clone(&release_svc);
            async move {
                let mut resp = Response::new(HoldBody { step: 0, release });
                if req.uri().path() == "/events" {
                    resp.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/event-stream; charset=utf-8"),
                    );
                }
                Ok::<_, Infallible>(resp)
            }
        });

    // 1. Open an SSE subscription saturating `stream_budget` (1/1).
    let sse_resp = svc
        .clone()
        .oneshot(
            Request::builder()
                .uri("/events")
                .header(header::ACCEPT, "text/event-stream")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert_eq!(stream_budget.available_permits(), 0);
    assert_eq!(req_budget.available_permits(), 1);

    // 2. A second SSE subscription is immediately rejected with 503 + Retry-After: 1.
    let sse_shed = svc
        .clone()
        .oneshot(
            Request::builder()
                .uri("/events")
                .header(header::ACCEPT, "text/event-stream")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(sse_shed.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        sse_shed.headers().get(header::RETRY_AFTER),
        Some(&HeaderValue::from_static("1"))
    );

    // 3. Short REST endpoint STILL SUCCEEDS while stream budget is 100% saturated!
    let rest_resp = svc
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/orders")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(rest_resp.status(), StatusCode::OK);
    assert_eq!(req_budget.available_permits(), 0);

    // 4. Health probes STILL SUCCEED while BOTH budgets are 100% saturated!
    let live = svc
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health/live")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(live.status(), StatusCode::OK);

    let ready = svc
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health/ready")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(ready.status(), StatusCode::OK);

    // 5. Dropping SSE body mid-stream immediately releases stream permit!
    drop(sse_resp);
    assert_eq!(stream_budget.available_permits(), 1);
    assert_eq!(req_budget.available_permits(), 0);

    // 6. Draining REST body to EOF releases short-request permit!
    release.store(true, Ordering::Release);
    let collected = rest_resp.into_body().collect().await?.to_bytes();
    assert_eq!(collected.as_ref(), b"data: 1\n\ndata: 2\n\n");
    assert_eq!(req_budget.available_permits(), 1);
    Ok(())
}

#[tokio::test]
async fn sse_response_without_accept_header_promotes_to_stream_budget()
-> Result<(), Box<dyn std::error::Error>> {
    let req_budget = RequestConcurrencyBudget::new(1);
    let stream_budget = StreamSubscriptionBudget::new(1);
    let release = Arc::new(AtomicBool::new(false));
    let release_svc = Arc::clone(&release);

    let svc = ServiceBuilder::new()
        .layer(ConcurrencyLimitBodyLayer::new(
            req_budget.clone(),
            stream_budget.clone(),
        ))
        .service_fn(move |_req: Request<Full<Bytes>>| {
            let release = Arc::clone(&release_svc);
            async move {
                let mut resp = Response::new(HoldBody { step: 0, release });
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/event-stream"),
                );
                Ok::<_, Infallible>(resp)
            }
        });

    // Client omits `Accept: text/event-stream`, yet response is SSE -> promoted to stream budget!
    let resp = svc
        .oneshot(
            Request::builder()
                .uri("/events")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(req_budget.available_permits(), 1);
    assert_eq!(stream_budget.available_permits(), 0);
    drop(resp);
    assert_eq!(stream_budget.available_permits(), 1);
    Ok(())
}

#[tokio::test]
async fn bounded_waiter_timeout_and_cancel_safety_release_all_permits()
-> Result<(), Box<dyn std::error::Error>> {
    let budget = ConcurrencyBudget::with_max_waiters(1, 2);
    let held = budget.try_acquire()?;

    let svc = ServiceBuilder::new()
        .layer(
            ConcurrencyLimitBodyLayer::from_budget(budget.clone())
                .with_acquire_timeout(Some(Duration::from_millis(50))),
        )
        .service_fn(|_req: Request<Full<Bytes>>| async {
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
        });

    // Timeout returns 503 + Retry-After: 1 and frees waiter slot.
    let timed_out = svc
        .clone()
        .oneshot(Request::builder().uri("/x").body(Full::new(Bytes::new()))?)
        .await?;
    assert_eq!(timed_out.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(budget.available_waiters(), 2);

    // Drop future mid-wait -> waiter slot is released cleanly.
    let mut svc_wait = svc.clone();
    let fut = svc_wait
        .ready()
        .await?
        .call(Request::builder().uri("/y").body(Full::new(Bytes::new()))?);
    assert_eq!(budget.available_waiters(), 1);
    drop(fut);
    assert_eq!(budget.available_waiters(), 2);

    // Releasing held permit wakes queued waiter and completes request!
    let svc_c = svc.clone();
    let handle = tokio::spawn(async move {
        svc_c
            .oneshot(
                Request::builder()
                    .uri("/z")
                    .body(Full::new(Bytes::new()))
                    .ok()?,
            )
            .await
            .ok()
    });
    while budget.available_waiters() == 2 {
        tokio::task::yield_now().await;
    }
    drop(held);
    let resp = handle.await?.ok_or("expected response")?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(!resp.body().is_end_stream());
    drop(resp);
    assert_eq!(budget.available_permits(), 1);
    assert_eq!(budget.available_waiters(), 2);
    Ok(())
}

async fn wait_for_queued(b: &ConcurrencyBudget, max_waiters: usize) {
    while b.available_waiters() == max_waiters {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn concurrency_budget_timeout_cancellation_queue_cap_and_close()
-> Result<(), Box<dyn std::error::Error>> {
    use std::error::Error as _;

    let b = ConcurrencyBudget::with_max_waiters(1, 2);
    let s1 = b.try_acquire()?;
    let bc = b.clone();
    let w = tokio::spawn(async move { bc.acquire_timeout(Duration::from_secs(2)).await });
    wait_for_queued(&b, 2).await;
    assert_eq!(b.available_waiters(), 1);
    drop(s1);
    let s2 = w.await??;
    assert_eq!((b.available_permits(), b.available_waiters()), (0, 2));
    drop(s2);
    assert_eq!((b.available_permits(), b.available_waiters()), (1, 2));

    let s1 = b.try_acquire()?;
    let win = Duration::from_millis(30);
    let Err(err) = b.acquire_timeout(win).await else {
        return Err("expected timeout".into());
    };
    assert!(matches!(err, BudgetAcquireError::Timeout { timeout, .. } if timeout == win));
    assert!(err.source().is_some() && b.available_waiters() == 2);
    drop(s1);
    assert!(b.available_permits() == 1 && b.try_acquire().is_ok());

    let b = ConcurrencyBudget::with_max_waiters(1, 1);
    let s1 = b.try_acquire()?;
    let bc = b.clone();
    let h = tokio::spawn(async move { bc.acquire_timeout(Duration::from_secs(5)).await });
    wait_for_queued(&b, 1).await;
    h.abort();
    let _ = h.await;
    assert_eq!(b.available_waiters(), 1);
    drop(s1);
    assert!(b.available_permits() == 1 && b.try_acquire().is_ok());

    let _s1 = b.try_acquire()?;
    let bc = b.clone();
    let q = tokio::spawn(async move { bc.acquire_timeout(Duration::from_secs(5)).await });
    wait_for_queued(&b, 1).await;
    assert!(matches!(
        b.acquire_timeout(Duration::from_secs(5)).await,
        Err(BudgetAcquireError::QueueFull { max_waiters: 1 })
    ));
    b.close();
    assert!(matches!(q.await?, Err(BudgetAcquireError::Closed)));
    assert_eq!(b.available_waiters(), 1);
    assert!(matches!(
        b.acquire_timeout(Duration::from_secs(5)).await,
        Err(BudgetAcquireError::Closed)
    ));
    Ok(())
}
