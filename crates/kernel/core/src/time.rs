//! Strongly-typed UTC epoch timestamp values with saturating arithmetic and lossless/explicit
//! unit conversions. Contains no system clock access or runtime side effects.

use core::fmt;
use core::time::Duration;

use serde::{Deserialize, Serialize};

const MILLIS_PER_SEC: i64 = 1_000;
const MICROS_PER_MILLI: i64 = 1_000;
const MICROS_PER_SEC: i64 = 1_000_000;

/// Wall-clock UTC timestamp in whole seconds since UNIX epoch.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct EpochSecs(i64);

/// Wall-clock UTC timestamp in milliseconds since UNIX epoch.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct EpochMs(i64);

/// Wall-clock UTC timestamp in microseconds since UNIX epoch.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct EpochMicros(i64);

/// Pure, zero-I/O wall-clock time source abstraction injected into engines and pure orchestration.
///
/// Implementations supply millisecond (and optional finer/coarser) UTC epoch timestamps without
/// forcing a concrete runtime clock into `svrkit-core` (`SK-AR-02`).
pub trait Clock: Send + Sync {
    /// Returns the current UTC timestamp in milliseconds since UNIX epoch.
    fn now_ms(&self) -> EpochMs;

    /// Returns the current UTC timestamp in whole seconds since UNIX epoch.
    fn now_secs(&self) -> EpochSecs {
        self.now_ms().to_secs()
    }

    /// Returns the current UTC timestamp in microseconds since UNIX epoch.
    fn now_micros(&self) -> EpochMicros {
        self.now_ms().to_micros()
    }
}

impl<F> Clock for F
where
    F: Fn() -> EpochMs + Send + Sync,
{
    fn now_ms(&self) -> EpochMs {
        self()
    }
}

fn duration_secs_i64(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

fn duration_millis_i64(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

fn duration_micros_i64(duration: Duration) -> i64 {
    i64::try_from(duration.as_micros()).unwrap_or(i64::MAX)
}

impl EpochSecs {
    pub const ZERO: Self = Self(0);
    pub const MIN: Self = Self(i64::MIN);
    pub const MAX: Self = Self(i64::MAX);

    #[must_use]
    pub const fn from_secs(secs: i64) -> Self {
        Self(secs)
    }

    #[must_use]
    pub const fn as_secs(self) -> i64 {
        self.0
    }

    #[must_use]
    pub const fn checked_add(self, delta_secs: i64) -> Option<Self> {
        match self.0.checked_add(delta_secs) {
            Some(s) => Some(Self(s)),
            None => None,
        }
    }

    #[must_use]
    pub const fn checked_sub(self, delta_secs: i64) -> Option<Self> {
        match self.0.checked_sub(delta_secs) {
            Some(s) => Some(Self(s)),
            None => None,
        }
    }

    #[must_use]
    pub const fn saturating_add_secs(self, delta: i64) -> Self {
        Self(self.0.saturating_add(delta))
    }

    #[must_use]
    pub const fn saturating_sub_secs(self, delta: i64) -> Self {
        Self(self.0.saturating_sub(delta))
    }

    #[must_use]
    pub const fn saturating_diff_secs(self, other: Self) -> i64 {
        self.0.saturating_sub(other.0)
    }

    #[must_use]
    pub fn saturating_add_duration(self, duration: Duration) -> Self {
        self.saturating_add_secs(duration_secs_i64(duration))
    }

    #[must_use]
    pub fn saturating_sub_duration(self, duration: Duration) -> Self {
        self.saturating_sub_secs(duration_secs_i64(duration))
    }

    #[must_use]
    pub const fn to_ms(self) -> EpochMs {
        EpochMs(self.0.saturating_mul(MILLIS_PER_SEC))
    }

    #[must_use]
    pub const fn checked_to_ms(self) -> Option<EpochMs> {
        match self.0.checked_mul(MILLIS_PER_SEC) {
            Some(ms) => Some(EpochMs(ms)),
            None => None,
        }
    }

    #[must_use]
    pub const fn to_micros(self) -> EpochMicros {
        EpochMicros(self.0.saturating_mul(MICROS_PER_SEC))
    }

    #[must_use]
    pub const fn checked_to_micros(self) -> Option<EpochMicros> {
        match self.0.checked_mul(MICROS_PER_SEC) {
            Some(us) => Some(EpochMicros(us)),
            None => None,
        }
    }

    /// Truncates toward zero when converting milliseconds to whole seconds.
    #[must_use]
    pub const fn from_ms_trunc(ms: EpochMs) -> Self {
        Self(ms.0 / MILLIS_PER_SEC)
    }

    /// Floors toward negative infinity when converting milliseconds to whole seconds.
    #[must_use]
    pub const fn from_ms_floor(ms: EpochMs) -> Self {
        Self(ms.0.div_euclid(MILLIS_PER_SEC))
    }

    /// Truncates toward zero when converting microseconds to whole seconds.
    #[must_use]
    pub const fn from_micros_trunc(us: EpochMicros) -> Self {
        Self(us.0 / MICROS_PER_SEC)
    }

    /// Floors toward negative infinity when converting microseconds to whole seconds.
    #[must_use]
    pub const fn from_micros_floor(us: EpochMicros) -> Self {
        Self(us.0.div_euclid(MICROS_PER_SEC))
    }
}

impl EpochMs {
    pub const ZERO: Self = Self(0);
    pub const MIN: Self = Self(i64::MIN);
    pub const MAX: Self = Self(i64::MAX);

    #[must_use]
    pub const fn from_millis(ms: i64) -> Self {
        Self(ms)
    }

    #[must_use]
    pub const fn as_millis(self) -> i64 {
        self.0
    }

    #[must_use]
    pub const fn checked_add(self, delta_ms: i64) -> Option<Self> {
        match self.0.checked_add(delta_ms) {
            Some(ms) => Some(Self(ms)),
            None => None,
        }
    }

    #[must_use]
    pub const fn checked_sub(self, delta_ms: i64) -> Option<Self> {
        match self.0.checked_sub(delta_ms) {
            Some(ms) => Some(Self(ms)),
            None => None,
        }
    }

    #[must_use]
    pub const fn saturating_add(self, delta_ms: i64) -> Self {
        Self(self.0.saturating_add(delta_ms))
    }

    #[must_use]
    pub const fn saturating_sub(self, delta_ms: i64) -> Self {
        Self(self.0.saturating_sub(delta_ms))
    }

    #[must_use]
    pub const fn from_secs(secs: i64) -> Self {
        Self(secs.saturating_mul(MILLIS_PER_SEC))
    }

    #[must_use]
    pub const fn from_epoch_secs(secs: EpochSecs) -> Self {
        secs.to_ms()
    }

    #[must_use]
    pub const fn to_secs(self) -> EpochSecs {
        EpochSecs::from_ms_trunc(self)
    }

    #[must_use]
    pub const fn to_secs_floor(self) -> EpochSecs {
        EpochSecs::from_ms_floor(self)
    }

    #[must_use]
    pub const fn as_secs_trunc(self) -> i64 {
        self.0 / MILLIS_PER_SEC
    }

    #[must_use]
    pub const fn as_secs_floor(self) -> i64 {
        self.0.div_euclid(MILLIS_PER_SEC)
    }

    #[must_use]
    pub const fn to_micros(self) -> EpochMicros {
        EpochMicros(self.0.saturating_mul(MICROS_PER_MILLI))
    }

    #[must_use]
    pub const fn checked_to_micros(self) -> Option<EpochMicros> {
        match self.0.checked_mul(MICROS_PER_MILLI) {
            Some(us) => Some(EpochMicros(us)),
            None => None,
        }
    }

    /// Truncates toward zero when converting microseconds to milliseconds.
    #[must_use]
    pub const fn from_micros_trunc(us: EpochMicros) -> Self {
        Self(us.0 / MICROS_PER_MILLI)
    }

    /// Floors toward negative infinity when converting microseconds to milliseconds.
    #[must_use]
    pub const fn from_micros_floor(us: EpochMicros) -> Self {
        Self(us.0.div_euclid(MICROS_PER_MILLI))
    }

    #[must_use]
    pub const fn saturating_add_ms(self, delta: i64) -> Self {
        Self(self.0.saturating_add(delta))
    }

    #[must_use]
    pub const fn saturating_sub_ms(self, delta: i64) -> Self {
        Self(self.0.saturating_sub(delta))
    }

    #[must_use]
    pub const fn saturating_diff_ms(self, other: Self) -> i64 {
        self.0.saturating_sub(other.0)
    }

    #[must_use]
    pub fn saturating_add_duration(self, duration: Duration) -> Self {
        self.saturating_add_ms(duration_millis_i64(duration))
    }

    #[must_use]
    pub fn saturating_sub_duration(self, duration: Duration) -> Self {
        self.saturating_sub_ms(duration_millis_i64(duration))
    }
}

impl EpochMicros {
    pub const ZERO: Self = Self(0);
    pub const MIN: Self = Self(i64::MIN);
    pub const MAX: Self = Self(i64::MAX);

    #[must_use]
    pub const fn from_micros(micros: i64) -> Self {
        Self(micros)
    }

    #[must_use]
    pub const fn as_micros(self) -> i64 {
        self.0
    }

    #[must_use]
    pub const fn checked_add(self, delta_micros: i64) -> Option<Self> {
        match self.0.checked_add(delta_micros) {
            Some(us) => Some(Self(us)),
            None => None,
        }
    }

    #[must_use]
    pub const fn checked_sub(self, delta_micros: i64) -> Option<Self> {
        match self.0.checked_sub(delta_micros) {
            Some(us) => Some(Self(us)),
            None => None,
        }
    }

    #[must_use]
    pub const fn from_secs(secs: i64) -> Self {
        Self(secs.saturating_mul(MICROS_PER_SEC))
    }

    #[must_use]
    pub const fn from_ms(ms: i64) -> Self {
        Self(ms.saturating_mul(MICROS_PER_MILLI))
    }

    #[must_use]
    pub const fn from_epoch_secs(secs: EpochSecs) -> Self {
        secs.to_micros()
    }

    #[must_use]
    pub const fn from_epoch_ms(ms: EpochMs) -> Self {
        ms.to_micros()
    }

    #[must_use]
    pub const fn to_ms(self) -> EpochMs {
        EpochMs::from_micros_trunc(self)
    }

    #[must_use]
    pub const fn to_ms_floor(self) -> EpochMs {
        EpochMs::from_micros_floor(self)
    }

    #[must_use]
    pub const fn to_secs(self) -> EpochSecs {
        EpochSecs::from_micros_trunc(self)
    }

    #[must_use]
    pub const fn to_secs_floor(self) -> EpochSecs {
        EpochSecs::from_micros_floor(self)
    }

    #[must_use]
    pub const fn saturating_add_micros(self, delta: i64) -> Self {
        Self(self.0.saturating_add(delta))
    }

    #[must_use]
    pub const fn saturating_sub_micros(self, delta: i64) -> Self {
        Self(self.0.saturating_sub(delta))
    }

    #[must_use]
    pub const fn saturating_diff_micros(self, other: Self) -> i64 {
        self.0.saturating_sub(other.0)
    }

    #[must_use]
    pub fn saturating_add_duration(self, duration: Duration) -> Self {
        self.saturating_add_micros(duration_micros_i64(duration))
    }

    #[must_use]
    pub fn saturating_sub_duration(self, duration: Duration) -> Self {
        self.saturating_sub_micros(duration_micros_i64(duration))
    }
}

impl From<i64> for EpochSecs {
    fn from(secs: i64) -> Self {
        Self(secs)
    }
}

impl From<EpochSecs> for i64 {
    fn from(secs: EpochSecs) -> Self {
        secs.0
    }
}

impl From<i64> for EpochMs {
    fn from(ms: i64) -> Self {
        Self(ms)
    }
}

impl From<EpochMs> for i64 {
    fn from(ms: EpochMs) -> Self {
        ms.0
    }
}

impl From<i64> for EpochMicros {
    fn from(micros: i64) -> Self {
        Self(micros)
    }
}

impl From<EpochMicros> for i64 {
    fn from(micros: EpochMicros) -> Self {
        micros.0
    }
}

impl From<EpochSecs> for EpochMs {
    fn from(secs: EpochSecs) -> Self {
        secs.to_ms()
    }
}

impl From<EpochSecs> for EpochMicros {
    fn from(secs: EpochSecs) -> Self {
        secs.to_micros()
    }
}

impl From<EpochMs> for EpochMicros {
    fn from(ms: EpochMs) -> Self {
        ms.to_micros()
    }
}

impl fmt::Display for EpochSecs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl fmt::Display for EpochMs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl fmt::Display for EpochMicros {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_conversions_and_negative_trunc_vs_floor_are_exact() {
        let secs = EpochSecs(1_700_000_000);
        let ms: EpochMs = secs.into();
        let us: EpochMicros = ms.into();
        assert_eq!(ms, EpochMs(1_700_000_000_000));
        assert_eq!(us, EpochMicros(1_700_000_000_000_000));
        assert_eq!(EpochMicros::from(secs), us);
        assert_eq!(us.to_ms(), ms);
        assert_eq!(us.to_secs(), secs);
        assert_eq!(ms.to_secs(), secs);

        // Pre-epoch negative timestamps distinguish truncation toward zero vs floor.
        let neg_ms = EpochMs(-1_250);
        assert_eq!(neg_ms.to_secs(), EpochSecs(-1));
        assert_eq!(neg_ms.to_secs_floor(), EpochSecs(-2));
        assert_eq!(neg_ms.as_secs_trunc(), -1);
        assert_eq!(neg_ms.as_secs_floor(), -2);

        let neg_us = EpochMicros(-1_500);
        assert_eq!(neg_us.to_ms(), EpochMs(-1));
        assert_eq!(neg_us.to_ms_floor(), EpochMs(-2));
        assert_eq!(neg_us.to_secs(), EpochSecs(0));
        assert_eq!(neg_us.to_secs_floor(), EpochSecs(-1));
    }

    #[test]
    fn saturating_and_checked_arithmetic_prevent_overflow() {
        assert_eq!(EpochSecs::MAX.checked_to_ms(), None);
        assert_eq!(EpochSecs::MAX.checked_to_micros(), None);
        assert_eq!(EpochMs::MAX.checked_to_micros(), None);
        assert_eq!(EpochSecs::MAX.to_ms(), EpochMs::MAX);
        assert_eq!(EpochSecs::MIN.to_micros(), EpochMicros::MIN);

        assert_eq!(EpochMs::MAX.saturating_add_ms(1), EpochMs::MAX);
        assert_eq!(EpochMs::MIN.saturating_sub_ms(1), EpochMs::MIN);
        assert_eq!(EpochMs::MAX.checked_add(1), None);
        assert_eq!(EpochMs::MIN.checked_sub(1), None);
        assert_eq!(
            EpochMs::from_millis(100).checked_add(50),
            Some(EpochMs::from_millis(150))
        );
        assert_eq!(
            EpochMs::from_millis(100).saturating_sub(40),
            EpochMs::from_millis(60)
        );
        assert_eq!(EpochMs::from_millis(123).as_millis(), 123);
        assert_eq!(
            EpochMicros::MAX.saturating_add_duration(Duration::MAX),
            EpochMicros::MAX
        );
        assert_eq!(
            EpochMicros::MIN.saturating_sub_duration(Duration::MAX),
            EpochMicros::MIN
        );
        assert_eq!(
            EpochSecs(10).saturating_add_duration(Duration::from_secs(5)),
            EpochSecs(15)
        );
        assert_eq!(
            EpochMs(1_000).saturating_sub_duration(Duration::from_millis(250)),
            EpochMs(750)
        );
        assert_eq!(EpochSecs(100).saturating_diff_secs(EpochSecs(40)), 60);
        assert_eq!(
            EpochSecs::MAX.saturating_diff_secs(EpochSecs::MIN),
            i64::MAX
        );
        assert_eq!(
            EpochMicros::from_epoch_secs(EpochSecs(2)),
            EpochMicros(2_000_000)
        );
        assert_eq!(EpochMicros::from_epoch_ms(EpochMs(2)), EpochMicros(2_000));
    }

    #[test]
    fn epoch_types_serialize_transparently_as_integers() {
        assert_eq!(
            serde_json::to_string(&EpochSecs::from_secs(42)).unwrap(),
            "42"
        );
        assert_eq!(
            serde_json::to_string(&EpochMs::from_millis(42_000)).unwrap(),
            "42000"
        );
        assert_eq!(
            serde_json::to_string(&EpochMicros::from_micros(42_000_000)).unwrap(),
            "42000000"
        );
        assert_eq!(
            serde_json::from_str::<EpochMs>("1700000000000").unwrap(),
            EpochMs::from_millis(1_700_000_000_000)
        );
    }

    #[test]
    fn clock_trait_blanket_closure_impl_and_checked_ops() {
        let fixed = || EpochMs::from_millis(1_700_000_001_500);
        assert_eq!(fixed.now_ms(), EpochMs::from_millis(1_700_000_001_500));
        assert_eq!(fixed.now_secs(), EpochSecs::from_secs(1_700_000_001));
        assert_eq!(
            fixed.now_micros(),
            EpochMicros::from_micros(1_700_000_001_500_000)
        );
        assert_eq!(
            EpochSecs::from_secs(10).checked_add(5),
            Some(EpochSecs::from_secs(15))
        );
        assert_eq!(EpochSecs::MAX.checked_add(1), None);
        assert_eq!(
            EpochMicros::from_micros(10).checked_sub(4),
            Some(EpochMicros::from_micros(6))
        );
        assert_eq!(EpochMicros::MIN.checked_sub(1), None);
    }
}
