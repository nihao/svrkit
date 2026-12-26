//! Monotonic-friendly and testable UNIX epoch clock with zero external dependencies.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use svrkit_core::{Clock, EpochMicros, EpochMs, EpochSecs};

/// Wall-clock time source returning signed microseconds since the UNIX epoch.
///
/// Supports live system time, custom function pointers (constructible in `const` contexts),
/// and mutable fixed clocks for deterministic tests.
#[derive(Clone)]
pub struct EpochClock {
    kind: ClockKind,
}

#[derive(Clone)]
enum ClockKind {
    System,
    Fn(fn() -> i64),
    Fixed(Arc<AtomicI64>),
}

impl Default for EpochClock {
    fn default() -> Self {
        Self::system()
    }
}

impl fmt::Debug for EpochClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ClockKind::System => f.write_str("EpochClock::System"),
            ClockKind::Fn(_) => f.write_str("EpochClock::Fn(<fn>)"),
            ClockKind::Fixed(atomic) => f
                .debug_tuple("EpochClock::Fixed")
                .field(&atomic.load(Ordering::Acquire))
                .finish(),
        }
    }
}

impl EpochClock {
    /// Returns a clock backed by [`SystemTime::now`].
    #[must_use]
    pub const fn system() -> Self {
        Self {
            kind: ClockKind::System,
        }
    }

    /// Returns a clock backed by a custom microsecond-resolution function pointer.
    #[must_use]
    pub const fn from_micros_fn(source: fn() -> i64) -> Self {
        Self {
            kind: ClockKind::Fn(source),
        }
    }

    /// Returns a deterministic mutable clock initialized to `micros` since UNIX epoch.
    #[must_use]
    pub fn fixed_micros(micros: i64) -> Self {
        Self {
            kind: ClockKind::Fixed(Arc::new(AtomicI64::new(micros))),
        }
    }

    /// Returns a deterministic mutable clock initialized to `millis` since UNIX epoch.
    #[must_use]
    pub fn fixed_millis(millis: i64) -> Self {
        Self::fixed_micros(millis.saturating_mul(1_000))
    }

    /// Returns a deterministic mutable clock initialized to `secs` since UNIX epoch.
    #[must_use]
    pub fn fixed_secs(secs: i64) -> Self {
        Self::fixed_micros(secs.saturating_mul(1_000_000))
    }

    /// Returns a deterministic mutable clock initialized to typed [`EpochMs`].
    #[must_use]
    pub fn fixed(ms: EpochMs) -> Self {
        Self::fixed_millis(ms.as_millis())
    }

    /// Returns a deterministic mutable clock initialized to typed [`EpochMicros`].
    #[must_use]
    pub fn fixed_epoch_micros(us: EpochMicros) -> Self {
        Self::fixed_micros(us.as_micros())
    }

    /// Returns a deterministic mutable clock initialized to typed [`EpochSecs`].
    #[must_use]
    pub fn fixed_epoch_secs(secs: EpochSecs) -> Self {
        Self::fixed_secs(secs.as_secs())
    }

    /// Returns the current timestamp in microseconds since UNIX epoch.
    #[must_use]
    pub fn now_micros(&self) -> i64 {
        match &self.kind {
            ClockKind::System => match SystemTime::now().duration_since(UNIX_EPOCH) {
                Ok(duration) => i64::try_from(duration.as_micros()).unwrap_or(i64::MAX),
                Err(err) => {
                    let before = i64::try_from(err.duration().as_micros()).unwrap_or(i64::MAX);
                    before.saturating_neg()
                }
            },
            ClockKind::Fn(source) => source(),
            ClockKind::Fixed(atomic) => atomic.load(Ordering::Acquire),
        }
    }

    /// Returns the current timestamp in whole milliseconds since UNIX epoch.
    #[must_use]
    pub fn now_millis(&self) -> i64 {
        self.now_micros() / 1_000
    }

    /// Returns the current timestamp in whole seconds since UNIX epoch.
    #[must_use]
    pub fn now_secs(&self) -> i64 {
        self.now_micros() / 1_000_000
    }

    /// Returns the current timestamp as a typed [`EpochMs`].
    #[must_use]
    pub fn now(&self) -> EpochMs {
        EpochMs::from_millis(self.now_millis())
    }

    /// Returns the current timestamp as a typed [`EpochMicros`].
    #[must_use]
    pub fn now_epoch_micros(&self) -> EpochMicros {
        EpochMicros::from_micros(self.now_micros())
    }

    /// Returns the current timestamp as a typed [`EpochSecs`].
    #[must_use]
    pub fn now_epoch_secs(&self) -> EpochSecs {
        EpochSecs::from_secs(self.now_secs())
    }

    /// Advances a fixed clock by `delta` microseconds and returns the new timestamp.
    ///
    /// Returns `None` for non-fixed clocks (`system` / `from_micros_fn`) or on `i64` overflow.
    pub fn advance_micros(&self, delta: i64) -> Option<i64> {
        match &self.kind {
            ClockKind::Fixed(atomic) => {
                let mut updated = 0_i64;
                atomic
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                        let next = cur.checked_add(delta)?;
                        updated = next;
                        Some(next)
                    })
                    .ok()
                    .map(|_| updated)
            }
            ClockKind::System | ClockKind::Fn(_) => None,
        }
    }

    /// Advances a fixed clock by `delta` and returns the new timestamp in microseconds.
    ///
    /// Returns `None` for non-fixed clocks or if `delta` overflows `i64` microseconds.
    pub fn advance_duration(&self, delta: Duration) -> Option<i64> {
        let micros = i64::try_from(delta.as_micros()).ok()?;
        self.advance_micros(micros)
    }

    /// Sets a fixed clock to `micros`.
    ///
    /// Returns `true` if this is a fixed clock, or `false` for `system` / `from_micros_fn`.
    pub fn set_micros(&self, micros: i64) -> bool {
        match &self.kind {
            ClockKind::Fixed(atomic) => {
                atomic.store(micros, Ordering::Release);
                true
            }
            ClockKind::System | ClockKind::Fn(_) => false,
        }
    }
}

impl Clock for EpochClock {
    fn now_ms(&self) -> EpochMs {
        self.now()
    }

    fn now_secs(&self) -> EpochSecs {
        self.now_epoch_secs()
    }

    fn now_micros(&self) -> EpochMicros {
        self.now_epoch_micros()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONST_SYSTEM_CLOCK: EpochClock = EpochClock::system();
    const CONST_FN_CLOCK: EpochClock = EpochClock::from_micros_fn(|| 1_700_000_000_123_456);

    #[test]
    fn system_and_fn_clocks_report_time_and_reject_mutation() {
        assert!(CONST_SYSTEM_CLOCK.now_secs() > 1_700_000_000);
        assert_eq!(CONST_SYSTEM_CLOCK.advance_micros(10), None);
        assert!(!CONST_SYSTEM_CLOCK.set_micros(0));

        assert_eq!(CONST_FN_CLOCK.now_micros(), 1_700_000_000_123_456);
        assert_eq!(CONST_FN_CLOCK.now_millis(), 1_700_000_000_123);
        assert_eq!(CONST_FN_CLOCK.now_secs(), 1_700_000_000);
        assert_eq!(CONST_FN_CLOCK.advance_micros(10), None);
        assert!(!CONST_FN_CLOCK.set_micros(0));
    }

    #[test]
    fn fixed_clock_shares_state_and_supports_advance_and_set() {
        let clock = EpochClock::fixed_millis(1_700_000_000_500);
        let cloned = clock.clone();

        assert_eq!(clock.now_micros(), 1_700_000_000_500_000);
        assert_eq!(clock.now_millis(), 1_700_000_000_500);
        assert_eq!(clock.now_secs(), 1_700_000_000);

        assert_eq!(clock.advance_micros(2_500_000), Some(1_700_000_003_000_000));
        assert_eq!(cloned.now_millis(), 1_700_000_003_000);

        assert_eq!(
            clock.advance_micros(-1_000_000),
            Some(1_700_000_002_000_000)
        );
        assert_eq!(cloned.now_secs(), 1_700_000_002);

        assert!(clock.set_micros(i64::MAX));
        assert_eq!(clock.advance_micros(1), None);
        assert!(format!("{clock:?}").contains("EpochClock::Fixed"));
    }

    #[test]
    fn typed_epoch_constructors_and_getters_match_raw_units() {
        let from_ms = EpochClock::fixed(EpochMs::from_millis(1_700_000_000_500));
        assert_eq!(from_ms.now(), EpochMs::from_millis(1_700_000_000_500));
        assert_eq!(
            from_ms.now_epoch_micros(),
            EpochMicros::from_micros(1_700_000_000_500_000)
        );
        assert_eq!(
            from_ms.now_epoch_secs(),
            EpochSecs::from_secs(1_700_000_000)
        );

        let from_us =
            EpochClock::fixed_epoch_micros(EpochMicros::from_micros(1_700_000_000_123_456));
        assert_eq!(
            from_us.now_epoch_micros(),
            EpochMicros::from_micros(1_700_000_000_123_456)
        );
        assert_eq!(from_us.now(), EpochMs::from_millis(1_700_000_000_123));
        assert_eq!(
            from_us.now_epoch_secs(),
            EpochSecs::from_secs(1_700_000_000)
        );
        assert_eq!(
            Clock::now_micros(&from_us),
            EpochMicros::from_micros(1_700_000_000_123_456)
        );

        let from_secs = EpochClock::fixed_epoch_secs(EpochSecs::from_secs(1_700_000_042));
        assert_eq!(
            from_secs.now_epoch_secs(),
            EpochSecs::from_secs(1_700_000_042)
        );
        assert_eq!(from_secs.now(), EpochMs::from_millis(1_700_000_042_000));
        assert_eq!(
            from_secs.now_epoch_micros(),
            EpochMicros::from_micros(1_700_000_042_000_000)
        );
    }
}
