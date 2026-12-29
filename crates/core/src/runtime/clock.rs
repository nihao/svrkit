//! Testable UNIX epoch clock ([`EpochClock`]), monotonic nanosecond clocks ([`MonotonicClock`],
//! [`SystemMonotonicClock`], [`ManualMonotonicClock`]), and OS-backed UUIDv7 generator
//! ([`OsIdGenerator`]).

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(feature = "rt")]
use tokio::sync::{Notify, futures::OwnedNotified};

use crate::{Clock, EpochMicros, EpochMs, EpochSecs};

/// Monotonic nanosecond clock source immune to wall-clock / NTP jumps.
pub trait MonotonicClock: Send + Sync + fmt::Debug + 'static {
    /// Returns monotonic elapsed nanoseconds from an arbitrary fixed epoch.
    fn now_nanos(&self) -> u128;
}

/// System monotonic clock backed by [`Instant`].
#[derive(Debug, Clone)]
pub struct SystemMonotonicClock {
    origin: Instant,
}

impl Default for SystemMonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemMonotonicClock {
    /// Creates a new [`SystemMonotonicClock`] anchored at `Instant::now()`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl MonotonicClock for SystemMonotonicClock {
    fn now_nanos(&self) -> u128 {
        self.origin.elapsed().as_nanos()
    }
}

/// Deterministic manual monotonic clock for unit, property, and timer-driven tests.
#[derive(Clone)]
pub struct ManualMonotonicClock {
    nanos: Arc<AtomicU64>,
    #[cfg(feature = "rt")]
    notify: Arc<Notify>,
}

impl fmt::Debug for ManualMonotonicClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManualMonotonicClock")
            .field("nanos", &self.nanos.load(Ordering::Acquire))
            .finish()
    }
}

impl ManualMonotonicClock {
    /// Creates a manual clock initialized to `initial_nanos`.
    #[must_use]
    pub fn new(initial_nanos: u64) -> Self {
        Self {
            nanos: Arc::new(AtomicU64::new(initial_nanos)),
            #[cfg(feature = "rt")]
            notify: Arc::new(Notify::new()),
        }
    }

    /// Advances the manual clock by `delta`, saturating at `u64::MAX`, and wakes async waiters.
    pub fn advance(&self, delta: Duration) {
        let delta_ns = u64::try_from(delta.as_nanos()).unwrap_or(u64::MAX);
        self.advance_nanos(delta_ns);
    }

    /// Advances the manual clock by `delta_nanos`, saturating at `u64::MAX`, and wakes waiters.
    pub fn advance_nanos(&self, delta_nanos: u64) {
        let _ = self
            .nanos
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_add(delta_nanos))
            });
        #[cfg(feature = "rt")]
        self.notify.notify_waiters();
    }

    /// Explicitly sets the manual clock timestamp in nanoseconds and wakes async waiters.
    pub fn set_nanos(&self, nanos: u64) {
        self.nanos.store(nanos, Ordering::Release);
        #[cfg(feature = "rt")]
        self.notify.notify_waiters();
    }

    /// Subscribes to async wakeups triggered whenever [`Self::advance`], [`Self::advance_nanos`],
    /// or [`Self::set_nanos`] mutates this clock.
    #[cfg(feature = "rt")]
    pub fn notified_owned(&self) -> OwnedNotified {
        Arc::clone(&self.notify).notified_owned()
    }
}

impl MonotonicClock for ManualMonotonicClock {
    fn now_nanos(&self) -> u128 {
        u128::from(self.nanos.load(Ordering::Acquire))
    }
}

/// Wall-clock time source implementing [`crate::Clock`].
///
/// Supports live system time, custom function pointers (constructible in `const` contexts),
/// and mutable fixed clocks for deterministic tests. All timestamp getters are provided via
/// [`crate::Clock`] (`now_ms`, `now_secs`, `now_micros`) returning typed epoch units.
#[derive(Clone)]
pub struct EpochClock {
    kind: ClockKind,
}

#[derive(Clone)]
enum ClockKind {
    System,
    Fn(fn() -> EpochMicros),
    Fixed {
        micros: Arc<AtomicI64>,
        #[cfg(feature = "rt")]
        notify: Arc<Notify>,
    },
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
            ClockKind::Fixed { micros, .. } => f
                .debug_tuple("EpochClock::Fixed")
                .field(&micros.load(Ordering::Acquire))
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
    pub const fn from_fn(source: fn() -> EpochMicros) -> Self {
        Self {
            kind: ClockKind::Fn(source),
        }
    }

    /// Returns a deterministic mutable clock initialized to typed [`EpochMs`].
    #[must_use]
    pub fn fixed(ms: EpochMs) -> Self {
        Self {
            kind: ClockKind::Fixed {
                micros: Arc::new(AtomicI64::new(ms.to_micros().as_micros())),
                #[cfg(feature = "rt")]
                notify: Arc::new(Notify::new()),
            },
        }
    }

    /// Advances a fixed clock by `delta`, notifies async waiters, and returns the new [`EpochMs`].
    ///
    /// Returns `None` for non-fixed clocks (`system` / `from_fn`) or on `i64` overflow.
    pub fn advance(&self, delta: Duration) -> Option<EpochMs> {
        let delta_us = i64::try_from(delta.as_micros()).ok()?;
        match &self.kind {
            ClockKind::Fixed {
                micros,
                #[cfg(feature = "rt")]
                notify,
            } => {
                let mut updated = 0_i64;
                let res = micros
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                        let next = cur.checked_add(delta_us)?;
                        updated = next;
                        Some(next)
                    })
                    .ok()
                    .map(|_| EpochMicros::from_micros(updated).to_ms());
                #[cfg(feature = "rt")]
                if res.is_some() {
                    notify.notify_waiters();
                }
                res
            }
            ClockKind::System | ClockKind::Fn(_) => None,
        }
    }

    /// Sets a fixed clock to `ms` and notifies async waiters.
    ///
    /// Returns `true` if this is a fixed clock, or `false` for `system` / `from_fn`.
    pub fn set(&self, ms: EpochMs) -> bool {
        match &self.kind {
            ClockKind::Fixed {
                micros,
                #[cfg(feature = "rt")]
                notify,
            } => {
                micros.store(ms.to_micros().as_micros(), Ordering::Release);
                #[cfg(feature = "rt")]
                notify.notify_waiters();
                true
            }
            ClockKind::System | ClockKind::Fn(_) => false,
        }
    }

    /// Subscribes to async wakeups triggered when a fixed [`EpochClock`] is advanced or set.
    ///
    /// Returns `None` for non-fixed clocks (`system` / `from_fn`).
    #[cfg(feature = "rt")]
    #[must_use]
    pub fn notified_owned(&self) -> Option<OwnedNotified> {
        match &self.kind {
            ClockKind::Fixed { notify, .. } => Some(Arc::clone(notify).notified_owned()),
            ClockKind::System | ClockKind::Fn(_) => None,
        }
    }

    fn current_micros(&self) -> EpochMicros {
        match &self.kind {
            ClockKind::System => match SystemTime::now().duration_since(UNIX_EPOCH) {
                Ok(duration) => EpochMicros::from_micros(
                    i64::try_from(duration.as_micros()).unwrap_or(i64::MAX),
                ),
                Err(err) => {
                    let before = i64::try_from(err.duration().as_micros()).unwrap_or(i64::MAX);
                    EpochMicros::from_micros(before.saturating_neg())
                }
            },
            ClockKind::Fn(source) => source(),
            ClockKind::Fixed { micros, .. } => {
                EpochMicros::from_micros(micros.load(Ordering::Acquire))
            }
        }
    }
}

impl Clock for EpochClock {
    fn now_ms(&self) -> EpochMs {
        self.current_micros().to_ms()
    }

    fn now_secs(&self) -> EpochSecs {
        self.current_micros().to_secs()
    }

    fn now_micros(&self) -> EpochMicros {
        self.current_micros()
    }
}

/// Cryptographically secure OS-RNG [`crate::IdGenerator`] backed by `ring::rand::SystemRandom`.
#[cfg(feature = "rt")]
#[derive(Debug, Clone)]
pub struct OsIdGenerator {
    rng: ring::rand::SystemRandom,
}

#[cfg(feature = "rt")]
impl Default for OsIdGenerator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "rt")]
impl OsIdGenerator {
    /// Creates a new OS-entropy UUIDv7 identifier generator.
    #[must_use]
    pub fn new() -> Self {
        Self {
            rng: ring::rand::SystemRandom::new(),
        }
    }
}

#[cfg(feature = "rt")]
impl crate::IdGenerator for OsIdGenerator {
    fn next_random_bytes(&self, out: &mut [u8; 10]) {
        use ring::rand::SecureRandom as _;

        if self.rng.fill(out).is_err() {
            // Fallback only if OS entropy unexpectedly fails: mix monotonic counter + pointer entropy.
            static FALLBACK_SEQ: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(1);
            let seq = FALLBACK_SEQ.fetch_add(1, Ordering::Relaxed);
            let digest = crate::crypto::sha256_slices(&[
                &seq.to_be_bytes(),
                &(std::ptr::from_ref(self) as usize).to_be_bytes(),
            ]);
            out.copy_from_slice(digest.get(..10).unwrap_or(&[0_u8; 10]));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONST_SYSTEM_CLOCK: EpochClock = EpochClock::system();
    const CONST_FN_CLOCK: EpochClock =
        EpochClock::from_fn(|| EpochMicros::from_micros(1_700_000_000_123_456));

    #[test]
    fn system_and_fn_clocks_report_typed_time_and_reject_mutation() {
        assert!(CONST_SYSTEM_CLOCK.now_secs() > EpochSecs::from_secs(1_700_000_000));
        assert_eq!(CONST_SYSTEM_CLOCK.advance(Duration::from_secs(1)), None);
        assert!(!CONST_SYSTEM_CLOCK.set(EpochMs::ZERO));

        assert_eq!(
            CONST_FN_CLOCK.now_micros(),
            EpochMicros::from_micros(1_700_000_000_123_456)
        );
        assert_eq!(
            CONST_FN_CLOCK.now_ms(),
            EpochMs::from_millis(1_700_000_000_123)
        );
        assert_eq!(
            CONST_FN_CLOCK.now_secs(),
            EpochSecs::from_secs(1_700_000_000)
        );
        assert_eq!(CONST_FN_CLOCK.advance(Duration::from_millis(10)), None);
        assert!(!CONST_FN_CLOCK.set(EpochMs::ZERO));
    }

    #[test]
    fn fixed_clock_shares_state_and_supports_advance_and_set() {
        let clock = EpochClock::fixed(EpochMs::from_millis(1_700_000_000_500));
        let cloned = clock.clone();

        assert_eq!(
            clock.now_micros(),
            EpochMicros::from_micros(1_700_000_000_500_000)
        );
        assert_eq!(clock.now_ms(), EpochMs::from_millis(1_700_000_000_500));
        assert_eq!(clock.now_secs(), EpochSecs::from_secs(1_700_000_000));

        assert_eq!(
            clock.advance(Duration::from_millis(2_500)),
            Some(EpochMs::from_millis(1_700_000_003_000))
        );
        assert_eq!(cloned.now_ms(), EpochMs::from_millis(1_700_000_003_000));

        assert!(clock.set(EpochMs::from_millis(1_700_000_002_000)));
        assert_eq!(cloned.now_secs(), EpochSecs::from_secs(1_700_000_002));
        assert!(format!("{clock:?}").contains("EpochClock::Fixed"));
    }

    #[cfg(feature = "rt")]
    #[test]
    fn os_id_generator_produces_unique_uuid_v7_values() {
        use crate::IdGenerator as _;

        let generator = OsIdGenerator::new();
        let now = EpochMs::from_millis(1_700_000_000_000);
        let a = generator.next_uuid_v7(now);
        let b = generator.next_uuid_v7(now);
        assert_eq!(a.get_version_num(), 7);
        assert_eq!(b.get_version_num(), 7);
        assert_ne!(a, b);
    }
}
