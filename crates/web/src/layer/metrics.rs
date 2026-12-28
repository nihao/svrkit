//! Lock-free atomic [`HttpMetricsCollector`] implementing [`crate::layer::RequestContextHook`]
//! with high-cardinality route label protection (`__unmatched__`) and health-probe exemption from
//! business route metrics counters.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::layer::context::{UNMATCHED_ROUTE_LABEL, is_health_probe_path};
use crate::layer::request_context::{RequestCompletion, RequestContextHook, RequestOutcome};

/// Hard cap on distinct route templates retained in per-route business metrics.
///
/// Any unexpected label beyond this cap collapses into [`UNMATCHED_ROUTE_LABEL`] to guarantee
/// strictly bounded memory even under misconfigured dynamic routes.
pub const MAX_TRACKED_ROUTE_LABELS: usize = 1024;

/// Fixed latency histogram buckets (milliseconds) captured by [`HttpMetricsCollector`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LatencyBuckets {
    pub le_5ms: u64,
    pub le_25ms: u64,
    pub le_100ms: u64,
    pub le_500ms: u64,
    pub le_2000ms: u64,
    pub gt_2000ms: u64,
}

/// Per-route business metrics snapshot recorded by [`HttpMetricsCollector`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouteMetricsSnapshot {
    pub requests: u64,
    pub status_2xx: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    pub dropped: u64,
    pub latency_ms_sum: u64,
    pub latency_ms_max: u64,
}

/// Point-in-time snapshot of [`HttpMetricsCollector`] counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HttpMetricsSnapshot {
    pub requests_total: u64,
    /// Total requests excluding exempt `/health/live` and `/health/ready` probe traffic.
    pub business_requests_total: u64,
    pub status_1xx: u64,
    pub status_2xx: u64,
    pub status_3xx: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    pub status_other: u64,
    pub dropped_total: u64,
    pub latency_ms_sum: u64,
    pub latency_ms_max: u64,
    pub latency_buckets: LatencyBuckets,
}

impl HttpMetricsSnapshot {
    /// Returns the average completed/dropped request latency in milliseconds (`0.0` when empty).
    #[must_use]
    pub fn avg_latency_ms(&self) -> f64 {
        if self.requests_total == 0 {
            0.0
        } else {
            (self.latency_ms_sum as f64) / (self.requests_total as f64)
        }
    }
}

/// Lock-free atomic HTTP telemetry collector recording status classes, end-of-body latency
/// distribution, client disconnect / dropped request counts, and bounded per-route business
/// metrics via [`crate::layer::RequestContextHook`].
///
/// - Unmatched (`404`) routes without a matched template collapse to [`UNMATCHED_ROUTE_LABEL`]
///   (`"__unmatched__"`).
/// - Standard `/health/live` and `/health/ready` probes are exempt from business route metrics
///   counters (`business_requests_total` and [`Self::route_snapshot`]).
#[derive(Debug, Default)]
pub struct HttpMetricsCollector {
    requests_total: AtomicU64,
    business_requests_total: AtomicU64,
    status_1xx: AtomicU64,
    status_2xx: AtomicU64,
    status_3xx: AtomicU64,
    status_4xx: AtomicU64,
    status_5xx: AtomicU64,
    status_other: AtomicU64,
    dropped_total: AtomicU64,
    latency_ms_sum: AtomicU64,
    latency_ms_max: AtomicU64,
    bucket_le_5: AtomicU64,
    bucket_le_25: AtomicU64,
    bucket_le_100: AtomicU64,
    bucket_le_500: AtomicU64,
    bucket_le_2000: AtomicU64,
    bucket_gt_2000: AtomicU64,
    route_metrics: Mutex<BTreeMap<String, RouteMetricsSnapshot>>,
}

impl HttpMetricsCollector {
    /// Creates a new zero-initialized [`HttpMetricsCollector`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            business_requests_total: AtomicU64::new(0),
            status_1xx: AtomicU64::new(0),
            status_2xx: AtomicU64::new(0),
            status_3xx: AtomicU64::new(0),
            status_4xx: AtomicU64::new(0),
            status_5xx: AtomicU64::new(0),
            status_other: AtomicU64::new(0),
            dropped_total: AtomicU64::new(0),
            latency_ms_sum: AtomicU64::new(0),
            latency_ms_max: AtomicU64::new(0),
            bucket_le_5: AtomicU64::new(0),
            bucket_le_25: AtomicU64::new(0),
            bucket_le_100: AtomicU64::new(0),
            bucket_le_500: AtomicU64::new(0),
            bucket_le_2000: AtomicU64::new(0),
            bucket_gt_2000: AtomicU64::new(0),
            route_metrics: Mutex::new(BTreeMap::new()),
        }
    }

    /// Reads an atomic snapshot of all collected HTTP metrics.
    #[must_use]
    pub fn snapshot(&self) -> HttpMetricsSnapshot {
        HttpMetricsSnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            business_requests_total: self.business_requests_total.load(Ordering::Relaxed),
            status_1xx: self.status_1xx.load(Ordering::Relaxed),
            status_2xx: self.status_2xx.load(Ordering::Relaxed),
            status_3xx: self.status_3xx.load(Ordering::Relaxed),
            status_4xx: self.status_4xx.load(Ordering::Relaxed),
            status_5xx: self.status_5xx.load(Ordering::Relaxed),
            status_other: self.status_other.load(Ordering::Relaxed),
            dropped_total: self.dropped_total.load(Ordering::Relaxed),
            latency_ms_sum: self.latency_ms_sum.load(Ordering::Relaxed),
            latency_ms_max: self.latency_ms_max.load(Ordering::Relaxed),
            latency_buckets: LatencyBuckets {
                le_5ms: self.bucket_le_5.load(Ordering::Relaxed),
                le_25ms: self.bucket_le_25.load(Ordering::Relaxed),
                le_100ms: self.bucket_le_100.load(Ordering::Relaxed),
                le_500ms: self.bucket_le_500.load(Ordering::Relaxed),
                le_2000ms: self.bucket_le_2000.load(Ordering::Relaxed),
                gt_2000ms: self.bucket_gt_2000.load(Ordering::Relaxed),
            },
        }
    }

    /// Returns a snapshot of bounded per-route business metrics (excluding `/health/live` and
    /// `/health/ready` probes, with unmatched routes collapsed to [`UNMATCHED_ROUTE_LABEL`]).
    #[must_use]
    pub fn route_snapshot(&self) -> BTreeMap<String, RouteMetricsSnapshot> {
        self.route_metrics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Resets all atomic and per-route counters back to zero.
    pub fn reset(&self) {
        self.requests_total.store(0, Ordering::Relaxed);
        self.business_requests_total.store(0, Ordering::Relaxed);
        self.status_1xx.store(0, Ordering::Relaxed);
        self.status_2xx.store(0, Ordering::Relaxed);
        self.status_3xx.store(0, Ordering::Relaxed);
        self.status_4xx.store(0, Ordering::Relaxed);
        self.status_5xx.store(0, Ordering::Relaxed);
        self.status_other.store(0, Ordering::Relaxed);
        self.dropped_total.store(0, Ordering::Relaxed);
        self.latency_ms_sum.store(0, Ordering::Relaxed);
        self.latency_ms_max.store(0, Ordering::Relaxed);
        self.bucket_le_5.store(0, Ordering::Relaxed);
        self.bucket_le_25.store(0, Ordering::Relaxed);
        self.bucket_le_100.store(0, Ordering::Relaxed);
        self.bucket_le_500.store(0, Ordering::Relaxed);
        self.bucket_le_2000.store(0, Ordering::Relaxed);
        self.bucket_gt_2000.store(0, Ordering::Relaxed);
        self.route_metrics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    fn record_latency(&self, duration_ms: u64) {
        self.latency_ms_sum
            .fetch_add(duration_ms, Ordering::Relaxed);
        self.latency_ms_max
            .fetch_max(duration_ms, Ordering::Relaxed);
        let bucket = match duration_ms {
            0..=5 => &self.bucket_le_5,
            6..=25 => &self.bucket_le_25,
            26..=100 => &self.bucket_le_100,
            101..=500 => &self.bucket_le_500,
            501..=2000 => &self.bucket_le_2000,
            _ => &self.bucket_gt_2000,
        };
        bucket.fetch_add(1, Ordering::Relaxed);
    }

    fn record_business_route(&self, completion: &RequestCompletion<'_>) {
        if is_health_probe_path(completion.route) {
            return;
        }
        self.business_requests_total.fetch_add(1, Ordering::Relaxed);

        let mut routes = self
            .route_metrics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let label =
            if routes.contains_key(completion.route) || routes.len() < MAX_TRACKED_ROUTE_LABELS {
                completion.route
            } else {
                UNMATCHED_ROUTE_LABEL
            };
        let entry = routes.entry(label.to_owned()).or_default();
        entry.requests = entry.requests.saturating_add(1);
        entry.latency_ms_sum = entry.latency_ms_sum.saturating_add(completion.duration_ms);
        entry.latency_ms_max = entry.latency_ms_max.max(completion.duration_ms);
        match completion.outcome {
            RequestOutcome::Dropped => {
                entry.dropped = entry.dropped.saturating_add(1);
            }
            RequestOutcome::Headers => match completion.status {
                Some(200..=299) => entry.status_2xx = entry.status_2xx.saturating_add(1),
                Some(400..=499) => entry.status_4xx = entry.status_4xx.saturating_add(1),
                Some(500..=599) => entry.status_5xx = entry.status_5xx.saturating_add(1),
                _ => {}
            },
        }
    }
}

impl RequestContextHook for HttpMetricsCollector {
    fn on_finish(&self, completion: &RequestCompletion<'_>) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        self.record_latency(completion.duration_ms);

        match completion.outcome {
            RequestOutcome::Dropped => {
                self.dropped_total.fetch_add(1, Ordering::Relaxed);
            }
            RequestOutcome::Headers => match completion.status {
                Some(100..=199) => {
                    self.status_1xx.fetch_add(1, Ordering::Relaxed);
                }
                Some(200..=299) => {
                    self.status_2xx.fetch_add(1, Ordering::Relaxed);
                }
                Some(300..=399) => {
                    self.status_3xx.fetch_add(1, Ordering::Relaxed);
                }
                Some(400..=499) => {
                    self.status_4xx.fetch_add(1, Ordering::Relaxed);
                }
                Some(500..=599) => {
                    self.status_5xx.fetch_add(1, Ordering::Relaxed);
                }
                _ => {
                    self.status_other.fetch_add(1, Ordering::Relaxed);
                }
            },
        }

        self.record_business_route(completion);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_collector_records_status_classes_latencies_drops_and_exempts_health_routes() {
        let metrics = HttpMetricsCollector::new();

        for (route, status, outcome, duration_ms) in [
            ("/test", Some(200), RequestOutcome::Headers, 3),
            ("/test", Some(201), RequestOutcome::Headers, 20),
            ("/health/live", Some(200), RequestOutcome::Headers, 1),
            ("/health/ready", Some(200), RequestOutcome::Headers, 2),
            (
                UNMATCHED_ROUTE_LABEL,
                Some(404),
                RequestOutcome::Headers,
                250,
            ),
            ("/fail", Some(500), RequestOutcome::Headers, 1500),
            ("/cancel", None, RequestOutcome::Dropped, 3000),
        ] {
            metrics.on_finish(&RequestCompletion {
                route,
                method: "GET",
                status,
                outcome,
                duration_ms,
                correlation_id: "c",
                request_id: "r",
                response_meta: None,
            });
        }

        let snap = metrics.snapshot();
        assert_eq!(snap.requests_total, 7);
        assert_eq!(snap.business_requests_total, 5);
        assert_eq!(snap.status_2xx, 4);
        assert_eq!(snap.status_4xx, 1);
        assert_eq!(snap.status_5xx, 1);
        assert_eq!(snap.dropped_total, 1);
        assert_eq!(snap.latency_ms_sum, 4776);
        assert_eq!(snap.latency_ms_max, 3000);

        let routes = metrics.route_snapshot();
        assert!(!routes.contains_key("/health/live"));
        assert!(!routes.contains_key("/health/ready"));
        assert_eq!(routes.get("/test").map(|r| r.requests), Some(2));
        assert_eq!(
            routes.get(UNMATCHED_ROUTE_LABEL).map(|r| r.status_4xx),
            Some(1)
        );

        metrics.reset();
        assert_eq!(metrics.snapshot(), HttpMetricsSnapshot::default());
        assert!(metrics.route_snapshot().is_empty());
    }
}
