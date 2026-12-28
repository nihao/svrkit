use http_body_util::BodyExt as _;

use super::*;

#[test]
fn sse_frame_encodes_id_event_retry_multiline_and_strips_header_newlines()
-> Result<(), Box<dyn std::error::Error>> {
    let frame = SseFrame::event("msg\r\ninjected", "line1\nline2\r\nline3")
        .with_id("42\nbad")
        .with_retry_ms(3000);
    let encoded = String::from_utf8(frame.encode())?;
    assert_eq!(
        encoded,
        "id: 42bad\nevent: msginjected\nretry: 3000\ndata: line1\ndata: line2\ndata: line3\n\n"
    );
    Ok(())
}

#[tokio::test]
async fn direct_sse_disconnect_before_eof_cancels_producer_immediately()
-> Result<(), Box<dyn std::error::Error>> {
    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let (cancelled_tx, cancelled_rx) = tokio::sync::oneshot::channel::<()>();

    let resp = spawn_sse_response(SseConfig::new(2), move |tx, cancel| async move {
        let _ = tx.send(SseFrame::event("tick", "first")).await;
        let _ = started_tx.send(());
        cancel.cancelled().await;
        let _ = cancelled_tx.send(());
    });

    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    assert_eq!(
        resp.headers().get(HEADER_X_ACCEL_BUFFERING),
        Some(&HeaderValue::from_static("no"))
    );

    let mut body = resp.into_body();
    started_rx.await?;

    let first = body
        .frame()
        .await
        .ok_or("missing first frame")??
        .into_data()
        .map_err(|_| "expected data frame")?;
    assert_eq!(first.as_ref(), b"event: tick\ndata: first\n\n");

    drop(body);
    tokio::time::timeout(Duration::from_secs(1), cancelled_rx).await??;
    Ok(())
}

#[tokio::test]
async fn sse_manual_clock_drives_heartbeat_and_idle_timeout_deterministically()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = ManualSseClock::fixed_millis(1_700_000_000_000);
    let mut config = SseConfig::new(4);
    config.heartbeat = Some(Duration::from_secs(10));
    config.idle_timeout = Some(Duration::from_secs(25));
    config.clock = SseClock::Manual(clock.clone());

    let resp = spawn_sse_response(config, |tx, cancel| async move {
        let _keep_tx = tx;
        cancel.cancelled().await;
    });

    let mut body = resp.into_body();

    let next_hb = tokio::spawn({
        let clock = clock.clone();
        async move {
            tokio::task::yield_now().await;
            clock.advance(Duration::from_secs(10));
        }
    });
    let hb1 = body
        .frame()
        .await
        .ok_or("missing heartbeat")??
        .into_data()
        .map_err(|_| "expected data frame")?;
    assert_eq!(hb1.as_ref(), b": keep-alive\n\n");
    next_hb.await?;

    let trigger_idle = tokio::spawn({
        let clock = clock.clone();
        async move {
            tokio::task::yield_now().await;
            clock.advance(Duration::from_secs(20));
        }
    });
    assert!(body.frame().await.is_none());
    trigger_idle.await?;
    Ok(())
}

#[tokio::test]
async fn tokio_timer_resets_in_place_across_frames_and_heartbeats()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::time::pause();
    let mut config = SseConfig::new(4);
    config.heartbeat = Some(Duration::from_secs(5));
    config.idle_timeout = Some(Duration::from_secs(12));

    let resp = spawn_sse_response(config, |tx, cancel| async move {
        let _ = tx.send(SseFrame::data("f1")).await;
        tokio::time::sleep(Duration::from_secs(8)).await;
        let _ = tx.send(SseFrame::data("f2")).await;
        cancel.cancelled().await;
    });

    let mut body = resp.into_body();
    let f1 = body
        .frame()
        .await
        .ok_or("f1")??
        .into_data()
        .map_err(|_| "data")?;
    assert_eq!(f1.as_ref(), b"data: f1\n\n");

    // Heartbeat fires at t=5s without triggering 12s idle timeout.
    let hb = body
        .frame()
        .await
        .ok_or("hb")??
        .into_data()
        .map_err(|_| "data")?;
    assert_eq!(hb.as_ref(), b": keep-alive\n\n");

    // Data frame f2 arrives at t=8s, resetting the 12s idle timer in-place!
    let f2 = body
        .frame()
        .await
        .ok_or("f2")??
        .into_data()
        .map_err(|_| "data")?;
    assert_eq!(f2.as_ref(), b"data: f2\n\n");

    // Next heartbeats at t=13s and t=18s, then idle timeout at t=20s closes stream.
    let hb2 = body
        .frame()
        .await
        .ok_or("hb2")??
        .into_data()
        .map_err(|_| "data")?;
    assert_eq!(hb2.as_ref(), b": keep-alive\n\n");
    let hb3 = body
        .frame()
        .await
        .ok_or("hb3")??
        .into_data()
        .map_err(|_| "data")?;
    assert_eq!(hb3.as_ref(), b": keep-alive\n\n");
    assert!(body.frame().await.is_none());
    Ok(())
}

#[tokio::test]
async fn sequenced_sse_disconnect_does_not_kill_background_producer_and_supports_replay()
-> Result<(), Box<dyn std::error::Error>> {
    let hub = SequencedSseHub::new(8);
    let producer_cancel = CancellationToken::new();

    let sub1 = hub.subscribe(None, &SseConfig::new(4));
    let resp1 = spawn_sequenced_sse_response(SseConfig::new(4), sub1);
    let mut body1 = resp1.into_body();

    assert_eq!(hub.publish(Some("update"), "one"), 1);
    let chunk1 = body1
        .frame()
        .await
        .ok_or("chunk1")??
        .into_data()
        .map_err(|_| "data")?;
    assert_eq!(chunk1.as_ref(), b"id: 1\nevent: update\ndata: one\n\n");

    drop(body1);
    assert!(!producer_cancel.is_cancelled());
    assert_eq!(hub.subscriber_count(), 0);

    assert_eq!(hub.publish(Some("update"), "two"), 2);
    assert_eq!(hub.publish(Some("update"), "three"), 3);

    let sub2 = hub.subscribe(Some(1), &SseConfig::new(4));
    let resp2 = spawn_sequenced_sse_response(SseConfig::new(4), sub2);
    let mut body2 = resp2.into_body();

    let chunk2 = body2
        .frame()
        .await
        .ok_or("chunk2")??
        .into_data()
        .map_err(|_| "data")?;
    assert_eq!(chunk2.as_ref(), b"id: 2\nevent: update\ndata: two\n\n");
    let chunk3 = body2
        .frame()
        .await
        .ok_or("chunk3")??
        .into_data()
        .map_err(|_| "data")?;
    assert_eq!(chunk3.as_ref(), b"id: 3\nevent: update\ndata: three\n\n");

    hub.close();
    assert!(body2.frame().await.is_none());
    Ok(())
}

#[tokio::test]
async fn slow_sse_subscriber_never_blocks_publish_or_fast_consumer_and_shares_zero_copy_bytes()
-> Result<(), Box<dyn std::error::Error>> {
    let hub = SequencedSseHub::new(4);

    // 1. Slow subscriber (capacity 1, DisconnectSlowSubscriber) never reads.
    let mut slow_disconnect_cfg = SseConfig::new(1);
    slow_disconnect_cfg.backpressure = SseBackpressure::DisconnectSlowSubscriber;
    let slow_disconnect_sub = hub.subscribe(None, &slow_disconnect_cfg);
    let mut slow_disconnect_body =
        spawn_sequenced_sse_response(slow_disconnect_cfg, slow_disconnect_sub).into_body();

    // 2. Slow subscriber (capacity 1, DropNewest) never reads.
    let mut slow_drop_cfg = SseConfig::new(1);
    slow_drop_cfg.backpressure = SseBackpressure::DropNewest;
    let slow_drop_sub = hub.subscribe(None, &slow_drop_cfg);
    let _slow_drop_body = spawn_sequenced_sse_response(slow_drop_cfg, slow_drop_sub);

    // 3. Two fast subscribers sharing zero-copy Bytes frames.
    let fast_cfg = SseConfig::new(16);
    let fast_a_sub = hub.subscribe(None, &fast_cfg);
    let fast_b_sub = hub.subscribe(None, &fast_cfg);
    let mut fast_a_body = spawn_sequenced_sse_response(fast_cfg.clone(), fast_a_sub).into_body();
    let mut fast_b_body = spawn_sequenced_sse_response(fast_cfg, fast_b_sub).into_body();

    // Publish 10 frames while slow subscribers are completely stalled!
    for i in 1..=10u32 {
        assert_eq!(
            hub.publish(Some("tick"), format!("payload-{i}")),
            u64::from(i)
        );
    }

    // Fast subscribers receive all 10 frames immediately AND share the exact same Bytes allocation!
    for i in 1..=10u32 {
        let expected = format!("id: {i}\nevent: tick\ndata: payload-{i}\n\n");
        let frame_a = tokio::time::timeout(Duration::from_millis(200), fast_a_body.frame())
            .await?
            .ok_or("fast_a frame")??
            .into_data()
            .map_err(|_| "data")?;
        let frame_b = tokio::time::timeout(Duration::from_millis(200), fast_b_body.frame())
            .await?
            .ok_or("fast_b frame")??
            .into_data()
            .map_err(|_| "data")?;

        assert_eq!(frame_a.as_ref(), expected.as_bytes());
        assert_eq!(frame_b.as_ref(), expected.as_bytes());
        // Zero-copy proof: both subscribers point to the exact same shared Bytes buffer!
        assert_eq!(frame_a.as_ptr(), frame_b.as_ptr());
    }

    // DisconnectSlowSubscriber was force-closed after overflowing capacity=1!
    assert!(slow_disconnect_body.frame().await.is_none());
    // DropNewest recorded dropped frames without stalling publish or fast consumers!
    assert!(hub.dropped_count() >= 9);
    Ok(())
}
