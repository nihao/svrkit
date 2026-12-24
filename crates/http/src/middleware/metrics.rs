//! Lock-free atomic [`HttpMetricsCollector`] implementing [`crate::observation::ObservationHook`].

use std::sync::atomic::{AtomicU64, Ordering};

use crate::observation::{ObservationHook, RequestCompletion, RequestOutcome};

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

/// Point-in-time snapshot of [`HttpMetricsCollector`] counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HttpMetricsSnapshot {
    pub requests_total: u64,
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

/// Lock-free, atomic HTTP telemetry collector recording status classes, latency distribution, and
/// client disconnect / dropped request counts via [`ObservationHook`].
#[derive(Debug, Default)]
pub struct HttpMetricsCollector {
    requests_total: AtomicU64,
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
}

impl HttpMetricsCollector {
    /// Creates a new zero-initialized [`HttpMetricsCollector`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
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
        }
    }

    /// Reads an atomic snapshot of all collected HTTP metrics.
    #[must_use]
    pub fn snapshot(&self) -> HttpMetricsSnapshot {
        HttpMetricsSnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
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

    /// Resets all atomic counters back to zero.
    pub fn reset(&self) {
        self.requests_total.store(0, Ordering::Relaxed);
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
}

impl ObservationHook for HttpMetricsCollector {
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_collector_records_status_classes_latencies_and_drops() {
        let metrics = HttpMetricsCollector::new();

        for (status, outcome, duration_ms) in [
            (Some(200), RequestOutcome::Headers, 3),
            (Some(201), RequestOutcome::Headers, 20),
            (Some(304), RequestOutcome::Headers, 80),
            (Some(404), RequestOutcome::Headers, 250),
            (Some(500), RequestOutcome::Headers, 1500),
            (None, RequestOutcome::Dropped, 3000),
        ] {
            metrics.on_finish(&RequestCompletion {
                route: "/test",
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
        assert_eq!(snap.requests_total, 6);
        assert_eq!(snap.status_2xx, 2);
        assert_eq!(snap.status_3xx, 1);
        assert_eq!(snap.status_4xx, 1);
        assert_eq!(snap.status_5xx, 1);
        assert_eq!(snap.dropped_total, 1);
        assert_eq!(snap.latency_ms_sum, 4853);
        assert_eq!(snap.latency_ms_max, 3000);
        assert_eq!(snap.latency_buckets.le_5ms, 1);
        assert_eq!(snap.latency_buckets.le_25ms, 1);
        assert_eq!(snap.latency_buckets.le_100ms, 1);
        assert_eq!(snap.latency_buckets.le_500ms, 1);
        assert_eq!(snap.latency_buckets.le_2000ms, 1);
        assert_eq!(snap.latency_buckets.gt_2000ms, 1);

        metrics.reset();
        assert_eq!(metrics.snapshot(), HttpMetricsSnapshot::default());
    }
}
