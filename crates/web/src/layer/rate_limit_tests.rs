use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr};

use http::{HeaderMap, StatusCode};
use http_body_util::{BodyExt as _, Full};
use proptest::prelude::*;
use tower::{ServiceBuilder, ServiceExt as _};

use svrkit_core::runtime::ManualMonotonicClock;

use crate::layer::proxy::{CidrRange, HEADER_X_FORWARDED_FOR};

use super::*;

#[test]
fn gcra_integer_burst_refill_and_retry_after() -> Result<(), Box<dyn std::error::Error>> {
    let clock = Arc::new(ManualMonotonicClock::new(10_000_000_000));
    let cfg = RateLimitPolicy::from_emission_interval(
        Duration::from_secs(2),
        NonZeroU32::new(2).ok_or("nonzero")?,
    )?
    .with_clock(clock.clone());
    let limiter = ShardedGcraRateLimiter::new(cfg, RateLimitKeyExtractor::Global);

    assert_eq!(
        limiter.check_key("k1"),
        RateLimitDecision::Allowed {
            remaining: 1,
            limit: 2
        }
    );
    assert_eq!(
        limiter.check_key("k1"),
        RateLimitDecision::Allowed {
            remaining: 0,
            limit: 2
        }
    );
    assert_eq!(
        limiter.check_key("k1"),
        RateLimitDecision::Limited {
            retry_after_secs: 2,
            limit: 2
        }
    );

    // Advance 1.5s -> still 0.5s short -> Retry-After ceil(0.5s) = 1.
    clock.advance(Duration::from_millis(1500));
    assert_eq!(
        limiter.check_key("k1"),
        RateLimitDecision::Limited {
            retry_after_secs: 1,
            limit: 2
        }
    );

    // Advance remaining 0.5s (total 2.0s = T) -> 1 request admitted.
    clock.advance(Duration::from_millis(500));
    assert_eq!(
        limiter.check_key("k1"),
        RateLimitDecision::Allowed {
            remaining: 0,
            limit: 2
        }
    );
    Ok(())
}

#[test]
fn trusted_proxy_policy_right_hand_extraction_defeats_spoofing()
-> Result<(), Box<dyn std::error::Error>> {
    let proxy_cidr = CidrRange::parse("10.0.0.0/8")?;
    let policy_1hop = TrustedProxyPolicy::new(vec![proxy_cidr], 1);
    let policy_2hop = TrustedProxyPolicy::new(vec![proxy_cidr], 2);

    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static(HEADER_X_FORWARDED_FOR),
        HeaderValue::from_static("1.2.3.4, 5.6.7.8, 203.0.113.99, 10.0.0.1"),
    );

    // Direct policy NEVER trusts X-Forwarded-For.
    assert_eq!(
        TrustedProxyPolicy::direct()
            .extract_client_ip(&headers, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
    );

    // Untrusted peer spoofing X-Forwarded-For -> returns direct peer IP.
    assert_eq!(
        policy_2hop.extract_client_ip(&headers, Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))),
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
    );

    // 2 trusted hops (10.0.0.2 peer + 10.0.0.1 edge proxy) -> extracts real client 203.0.113.99!
    assert_eq!(
        policy_2hop.extract_client_ip(&headers, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))),
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)))
    );

    // 1 trusted hop -> stops at rightmost XFF entry (10.0.0.1) without walking deeper.
    assert_eq!(
        policy_1hop.extract_client_ip(&headers, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
    );

    // Missing peer IP fails closed to None.
    assert_eq!(policy_2hop.extract_client_ip(&headers, None), None);
    Ok(())
}

#[tokio::test]
async fn tower_layer_enforces_429_problem_details_and_headers()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = Arc::new(ManualMonotonicClock::new(1_000_000));
    let cfg = RateLimitPolicy::try_new(
        NonZeroU32::new(1).ok_or("nonzero")?,
        NonZeroU32::new(1).ok_or("nonzero")?,
    )?
    .with_clock(clock);
    let policy = TrustedProxyPolicy::new(vec![CidrRange::parse("10.0.0.0/8")?], 1);
    let limiter = ShardedGcraRateLimiter::new(cfg, RateLimitKeyExtractor::client_ip(policy));

    let svc = ServiceBuilder::new()
        .layer(ShardedGcraRateLimitLayer::new(limiter))
        .service_fn(|_req: Request<Full<Bytes>>| async {
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
        });

    let mut req1 = Request::builder()
        .uri("/api")
        .header(HEADER_X_FORWARDED_FOR, "9.9.9.9, 203.0.113.5")
        .body(Full::new(Bytes::new()))?;
    req1.extensions_mut()
        .insert(PeerIp(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    let r1 = svc.clone().oneshot(req1).await?;
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(
        r1.headers().get(HEADER_RATELIMIT_LIMIT),
        Some(&HeaderValue::from_static("1"))
    );
    assert_eq!(
        r1.headers().get(HEADER_RATELIMIT_REMAINING),
        Some(&HeaderValue::from_static("0"))
    );

    // Same real client (203.0.113.5) with DIFFERENT spoofed leftmost XFF IP -> STILL 429!
    let mut req2 = Request::builder()
        .uri("/api")
        .header(HEADER_X_FORWARDED_FOR, "8.8.8.8, 7.7.7.7, 203.0.113.5")
        .body(Full::new(Bytes::new()))?;
    req2.extensions_mut()
        .insert(PeerIp(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    let r2 = svc.oneshot(req2).await?;
    assert_eq!(r2.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        r2.headers().get(header::RETRY_AFTER),
        Some(&HeaderValue::from_static("1"))
    );
    let bytes = r2.into_body().collect().await?.to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&bytes)?;
    assert_eq!(
        json.get("code").and_then(|v| v.as_str()),
        Some("RATE_LIMITED")
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn prop_gcra_never_exceeds_burst_plus_elapsed_over_t(
        rate in 1u32..=200u32,
        burst in 1u32..=25u32,
        deltas_ms in proptest::collection::vec(0u64..=300u64, 1..=120),
        jitter_back_ms in proptest::collection::vec(0u64..=15u64, 1..=120),
    ) {
        let Some(rate_nz) = NonZeroU32::new(rate) else {
            return Err(TestCaseError::fail("nonzero rate"));
        };
        let Some(burst_nz) = NonZeroU32::new(burst) else {
            return Err(TestCaseError::fail("nonzero burst"));
        };
        let Ok(cfg) = RateLimitPolicy::try_new(rate_nz, burst_nz) else {
            return Err(TestCaseError::fail("valid config"));
        };
        let t_ns = u128::from(cfg.emission_interval_ns());
        let limiter = ShardedGcraRateLimiter::new(cfg, RateLimitKeyExtractor::Global);

        let start_ns: u128 = 1_000_000_000_000;
        let mut mono_ns = start_ns;
        let mut max_seen_ns = start_ns;
        let mut admitted: u128 = 0;

        for (idx, delta_ms) in deltas_ms.into_iter().enumerate() {
            mono_ns = mono_ns.saturating_add(u128::from(delta_ms) * 1_000_000);
            // Apply occasional backward jitter to prove fail-closed monotonicity.
            let jitter = jitter_back_ms.get(idx).copied().unwrap_or(0);
            let sample_ns = if idx % 7 == 0 {
                mono_ns.saturating_sub(u128::from(jitter) * 1_000_000)
            } else {
                mono_ns
            };
            if sample_ns > max_seen_ns {
                max_seen_ns = sample_ns;
            }
            if matches!(limiter.check_key_at("prop-key", sample_ns), RateLimitDecision::Allowed { .. }) {
                admitted += 1;
            }
            let elapsed_ns = max_seen_ns.saturating_sub(start_ns);
            let theoretical_max = u128::from(burst) + (elapsed_ns / t_ns);
            prop_assert!(
                admitted <= theoretical_max,
                "admitted={admitted} exceeded theoretical_max={theoretical_max} (burst={burst}, t_ns={t_ns}, elapsed_ns={elapsed_ns})"
            );
        }
    }

    #[test]
    fn prop_random_key_flood_never_resets_active_offender_quota(
        offender_seed in 0u64..1000u64,
        burst in 1u32..=5u32,
    ) {
        let Some(rate_nz) = NonZeroU32::new(1) else {
            return Err(TestCaseError::fail("nonzero rate"));
        };
        let Some(burst_nz) = NonZeroU32::new(burst) else {
            return Err(TestCaseError::fail("nonzero burst"));
        };
        let Some(max_keys) = NonZeroUsize::new(128) else {
            return Err(TestCaseError::fail("nonzero max_keys"));
        };
        let Ok(cfg) = RateLimitPolicy::try_new(rate_nz, burst_nz) else {
            return Err(TestCaseError::fail("valid config"));
        };
        let cfg = cfg.with_max_keys(max_keys);
        let cap = cfg.max_keys();
        let limiter = ShardedGcraRateLimiter::new(cfg, RateLimitKeyExtractor::Global);
        let offender = format!("offender-{offender_seed}");
        let now_ns: u128 = 50_000_000_000;

        // Exhaust offender burst.
        for _ in 0..burst {
            let is_allowed = matches!(
                limiter.check_key_at(&offender, now_ns),
                RateLimitDecision::Allowed { .. }
            );
            prop_assert!(is_allowed);
        }
        let initially_limited = matches!(
            limiter.check_key_at(&offender, now_ns),
            RateLimitDecision::Limited { .. }
        );
        prop_assert!(initially_limited);

        // Flood 10,000 distinct random attacker keys at the same timestamp.
        for i in 0..10_000u32 {
            let _ = limiter.check_key_at(&format!("flood-{offender_seed}-{i}"), now_ns);
        }

        // Bounds hold and offender is STILL throttled (never evicted or reset)!
        prop_assert!(limiter.tracked_keys() <= cap);
        let still_limited = matches!(
            limiter.check_key_at(&offender, now_ns),
            RateLimitDecision::Limited { .. }
        );
        prop_assert!(still_limited);
    }

    #[test]
    fn prop_spoofed_leftmost_xff_cannot_bypass_trusted_proxy_limit(
        client_octet in 1u8..=254u8,
        spoofed_octets in proptest::collection::vec(1u8..=254u8, 1..=8),
    ) {
        let Ok(cidr) = CidrRange::parse("10.0.0.0/8") else {
            return Err(TestCaseError::fail("cidr parse"));
        };
        let policy = TrustedProxyPolicy::new(vec![cidr], 1);
        let Some(one) = NonZeroU32::new(1) else {
            return Err(TestCaseError::fail("nonzero"));
        };
        let clock = Arc::new(ManualMonotonicClock::new(10_000_000_000));
        let Ok(cfg) = RateLimitPolicy::try_new(one, one) else {
            return Err(TestCaseError::fail("config"));
        };
        let limiter = ShardedGcraRateLimiter::new(
            cfg.with_clock(clock),
            RateLimitKeyExtractor::client_ip(policy),
        );

        let real_client = format!("203.0.113.{client_octet}");
        let mut admitted = 0u32;

        for (attempt, spoof) in spoofed_octets.into_iter().enumerate() {
            let spoofed_chain = format!("198.51.100.{spoof}, 192.0.2.{}, {real_client}", (attempt % 250) + 1);
            let Ok(hv) = HeaderValue::from_str(&spoofed_chain) else {
                return Err(TestCaseError::fail("header value"));
            };
            let Ok(req) = Request::builder()
                .uri("/login")
                .header(HEADER_X_FORWARDED_FOR, hv)
                .body(())
            else {
                return Err(TestCaseError::fail("request"));
            };
            let (mut parts, ()) = req.into_parts();
            parts.extensions.insert(PeerIp(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
            if matches!(limiter.check_parts(&parts), RateLimitDecision::Allowed { .. }) {
                admitted += 1;
            }
        }

        // Regardless of how many leftmost XFF IPs the attacker rotates, burst=1 allows only 1!
        prop_assert_eq!(admitted, 1);
    }
}
