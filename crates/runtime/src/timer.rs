//! Safe bounded timer duration and deadline helpers preventing `Instant + Duration` overflow.

/// Safe upper bound applied to Tokio timer durations (30 years) so `Instant + Duration`
/// never overflows or panics on extreme caller-supplied budgets such as [`std::time::Duration::MAX`].
pub const MAX_TIMER_DURATION: std::time::Duration =
    std::time::Duration::from_secs(60 * 60 * 24 * 365 * 30);

/// Clamps `duration` to [`MAX_TIMER_DURATION`] so timer calculations never overflow.
#[must_use]
pub const fn clamp_timer_duration(duration: std::time::Duration) -> std::time::Duration {
    if duration.as_secs() < MAX_TIMER_DURATION.as_secs()
        || (duration.as_secs() == MAX_TIMER_DURATION.as_secs()
            && duration.subsec_nanos() <= MAX_TIMER_DURATION.subsec_nanos())
    {
        duration
    } else {
        MAX_TIMER_DURATION
    }
}

/// Computes `start + duration` safely without panicking on [`std::time::Duration::MAX`] or
/// returning an already-expired `start` on platform `Instant` overflow.
///
/// Clamps `duration` to [`MAX_TIMER_DURATION`] first; if the underlying platform `Instant` is
/// still too close to its maximum representable value, saturates upward by halving the remaining
/// offset until `checked_add` succeeds.
#[cfg(feature = "tokio")]
#[must_use]
pub fn checked_deadline(
    start: tokio::time::Instant,
    duration: std::time::Duration,
) -> tokio::time::Instant {
    let clamped = clamp_timer_duration(duration);
    if let Some(deadline) = start.checked_add(clamped) {
        return deadline;
    }
    let mut step = MAX_TIMER_DURATION;
    while !step.is_zero() {
        if let Some(deadline) = start.checked_add(step) {
            return deadline;
        }
        step /= 2;
    }
    start
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn checked_deadline_clamps_max_duration_without_expiring_immediately() {
        let now = tokio::time::Instant::now();
        let deadline = checked_deadline(now, Duration::MAX);
        assert!(
            deadline > now,
            "Duration::MAX must clamp to a future deadline, not already-expired `now`"
        );
        assert_eq!(deadline.saturating_duration_since(now), MAX_TIMER_DURATION);
    }
}
