//! Strongly-typed UTC epoch timestamp values with saturating/checked arithmetic and lossless or
//! explicit unit conversions. Contains no system clock access or runtime side effects.

use core::fmt;
use core::time::Duration;

use serde::{Deserialize, Serialize};

const MILLIS_PER_SEC: i64 = 1_000;
const MICROS_PER_MILLI: i64 = 1_000;
const MICROS_PER_SEC: i64 = 1_000_000;

macro_rules! define_epoch_type {
    (
        $(#[$meta:meta])*
        pub struct $name:ident,
        from = $from_fn:ident,
        as_raw = $as_fn:ident,
        duration_to_i64 = $dur_fn:ident,
        add_unit = $add_unit:ident,
        sub_unit = $sub_unit:ident,
        diff_unit = $diff_unit:ident
    ) => {
        $(#[$meta])*
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
        )]
        #[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
        #[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
        #[serde(transparent)]
        pub struct $name(i64);

        impl $name {
            pub const ZERO: Self = Self(0);
            pub const MIN: Self = Self(i64::MIN);
            pub const MAX: Self = Self(i64::MAX);

            #[must_use]
            pub const fn $from_fn(raw: i64) -> Self {
                Self(raw)
            }

            #[must_use]
            pub const fn $as_fn(self) -> i64 {
                self.0
            }

            #[must_use]
            pub const fn checked_add(self, delta: i64) -> Option<Self> {
                match self.0.checked_add(delta) {
                    Some(v) => Some(Self(v)),
                    None => None,
                }
            }

            #[must_use]
            pub const fn checked_sub(self, delta: i64) -> Option<Self> {
                match self.0.checked_sub(delta) {
                    Some(v) => Some(Self(v)),
                    None => None,
                }
            }

            #[must_use]
            pub const fn saturating_add(self, delta: i64) -> Self {
                Self(self.0.saturating_add(delta))
            }

            #[must_use]
            pub const fn saturating_sub(self, delta: i64) -> Self {
                Self(self.0.saturating_sub(delta))
            }

            #[must_use]
            pub const fn $add_unit(self, delta: i64) -> Self {
                self.saturating_add(delta)
            }

            #[must_use]
            pub const fn $sub_unit(self, delta: i64) -> Self {
                self.saturating_sub(delta)
            }

            #[must_use]
            pub const fn $diff_unit(self, other: Self) -> i64 {
                self.0.saturating_sub(other.0)
            }

            #[must_use]
            pub fn saturating_add_duration(self, duration: Duration) -> Self {
                self.saturating_add($dur_fn(duration))
            }

            #[must_use]
            pub fn saturating_sub_duration(self, duration: Duration) -> Self {
                self.saturating_sub($dur_fn(duration))
            }
        }

        impl From<i64> for $name {
            fn from(raw: i64) -> Self {
                Self(raw)
            }
        }

        impl From<$name> for i64 {
            fn from(ts: $name) -> Self {
                ts.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }
    };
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

define_epoch_type!(
    /// Wall-clock UTC timestamp in whole seconds since UNIX epoch.
    pub struct EpochSecs,
    from = from_secs,
    as_raw = as_secs,
    duration_to_i64 = duration_secs_i64,
    add_unit = saturating_add_secs,
    sub_unit = saturating_sub_secs,
    diff_unit = saturating_diff_secs
);

define_epoch_type!(
    /// Wall-clock UTC timestamp in milliseconds since UNIX epoch.
    pub struct EpochMs,
    from = from_millis,
    as_raw = as_millis,
    duration_to_i64 = duration_millis_i64,
    add_unit = saturating_add_ms,
    sub_unit = saturating_sub_ms,
    diff_unit = saturating_diff_ms
);

define_epoch_type!(
    /// Wall-clock UTC timestamp in microseconds since UNIX epoch.
    pub struct EpochMicros,
    from = from_micros,
    as_raw = as_micros,
    duration_to_i64 = duration_micros_i64,
    add_unit = saturating_add_micros,
    sub_unit = saturating_sub_micros,
    diff_unit = saturating_diff_micros
);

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

impl EpochSecs {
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
}

impl EpochMicros {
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
    fn symmetric_checked_and_saturating_ops_prevent_overflow() {
        assert_eq!(EpochSecs::ZERO.as_secs(), 0);
        assert_eq!(EpochMs::ZERO.as_millis(), 0);
        assert_eq!(EpochMicros::ZERO.as_micros(), 0);

        assert_eq!(EpochSecs::MAX.saturating_add(1), EpochSecs::MAX);
        assert_eq!(EpochSecs::MIN.saturating_sub(1), EpochSecs::MIN);
        assert_eq!(EpochMs::MAX.checked_add(1), None);
        assert_eq!(EpochMs::MIN.checked_sub(1), None);
        assert_eq!(EpochMicros::MAX.saturating_add(1), EpochMicros::MAX);
        assert_eq!(EpochMicros::MIN.checked_sub(1), None);
        assert_eq!(
            EpochSecs::from_secs(10).saturating_add_duration(Duration::from_secs(5)),
            EpochSecs::from_secs(15)
        );
        assert_eq!(
            EpochMs::from_millis(1_000).saturating_sub_duration(Duration::from_millis(250)),
            EpochMs::from_millis(750)
        );
    }

    #[test]
    fn clock_trait_blanket_closure_impl_works() {
        let fixed = || EpochMs::from_millis(1_700_000_001_500);
        assert_eq!(fixed.now_ms(), EpochMs::from_millis(1_700_000_001_500));
        assert_eq!(fixed.now_secs(), EpochSecs::from_secs(1_700_000_001));
        assert_eq!(
            fixed.now_micros(),
            EpochMicros::from_micros(1_700_000_001_500_000)
        );
    }
}
