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
/// platform `Instant` overflow.
#[cfg(feature = "tokio")]
#[must_use]
pub fn checked_deadline(
    start: tokio::time::Instant,
    duration: std::time::Duration,
) -> tokio::time::Instant {
    start
        .checked_add(clamp_timer_duration(duration))
        .unwrap_or(start)
}
