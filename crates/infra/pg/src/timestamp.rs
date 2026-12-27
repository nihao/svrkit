//! Zero-`chrono` native PostgreSQL `TIMESTAMPTZ` wire codec ([`PgTimestamptz`]) wrapping
//! [`svrkit_core::EpochMicros`] / [`svrkit_core::EpochMs`].
//!
//! PostgreSQL encodes `TIMESTAMPTZ` in binary format as an 8-byte big-endian signed `i64` count of
//! microseconds since `2000-01-01T00:00:00Z` (`946_684_800_000_000` Unix microseconds).

use core::fmt;

use sqlx::encode::IsNull;
use sqlx::error::BoxDynError;
use sqlx::postgres::{
    PgArgumentBuffer, PgHasArrayType, PgTypeInfo, PgValueFormat, PgValueRef, Postgres,
};
use sqlx::{Decode, Encode, Type};
use svrkit_core::{EpochMicros, EpochMs};

/// Microseconds between UNIX epoch (`1970-01-01T00:00:00Z`) and PostgreSQL epoch
/// (`2000-01-01T00:00:00Z`): `10_957 days * 86_400 s * 1_000_000 us`.
pub const PG_EPOCH_UNIX_MICROS: i64 = 946_684_800_000_000;

/// Zero-cost native PostgreSQL `TIMESTAMPTZ` parameter/column binding over [`EpochMicros`].
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PgTimestamptz(EpochMicros);

impl PgTimestamptz {
    /// Creates a [`PgTimestamptz`] from millisecond-precision [`EpochMs`].
    #[must_use]
    pub const fn from_epoch_ms(ms: EpochMs) -> Self {
        Self(ms.to_micros())
    }

    /// Creates a [`PgTimestamptz`] from microsecond-precision [`EpochMicros`].
    #[must_use]
    pub const fn from_epoch_micros(us: EpochMicros) -> Self {
        Self(us)
    }

    /// Converts this timestamp to millisecond-precision [`EpochMs`] (truncating sub-ms micros).
    #[must_use]
    pub const fn as_epoch_ms(self) -> EpochMs {
        self.0.to_ms()
    }

    /// Returns the underlying microsecond-precision [`EpochMicros`].
    #[must_use]
    pub const fn as_epoch_micros(self) -> EpochMicros {
        self.0
    }

    /// Converts UNIX epoch microseconds into PostgreSQL binary wire microseconds since 2000-01-01.
    pub const fn to_pg_micros(self) -> Option<i64> {
        self.0.as_micros().checked_sub(PG_EPOCH_UNIX_MICROS)
    }

    /// Constructs a [`PgTimestamptz`] from PostgreSQL binary wire microseconds since 2000-01-01.
    pub const fn from_pg_micros(pg_micros: i64) -> Option<Self> {
        match pg_micros.checked_add(PG_EPOCH_UNIX_MICROS) {
            Some(unix_micros) => Some(Self(EpochMicros::from_micros(unix_micros))),
            None => None,
        }
    }
}

impl From<EpochMs> for PgTimestamptz {
    fn from(ms: EpochMs) -> Self {
        Self::from_epoch_ms(ms)
    }
}

impl From<EpochMicros> for PgTimestamptz {
    fn from(us: EpochMicros) -> Self {
        Self::from_epoch_micros(us)
    }
}

impl From<PgTimestamptz> for EpochMs {
    fn from(ts: PgTimestamptz) -> Self {
        ts.as_epoch_ms()
    }
}

impl From<PgTimestamptz> for EpochMicros {
    fn from(ts: PgTimestamptz) -> Self {
        ts.as_epoch_micros()
    }
}

impl fmt::Display for PgTimestamptz {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Type<Postgres> for PgTimestamptz {
    fn type_info() -> PgTypeInfo {
        PgTypeInfo::with_name("TIMESTAMPTZ")
    }

    fn compatible(ty: &PgTypeInfo) -> bool {
        *ty == PgTypeInfo::with_name("TIMESTAMPTZ") || *ty == PgTypeInfo::with_name("TIMESTAMP")
    }
}

impl PgHasArrayType for PgTimestamptz {
    fn array_type_info() -> PgTypeInfo {
        PgTypeInfo::with_name("_TIMESTAMPTZ")
    }
}

impl Encode<'_, Postgres> for PgTimestamptz {
    fn encode_by_ref(&self, buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
        let pg_micros = self.to_pg_micros().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "timestamp out of PostgreSQL TIMESTAMPTZ i64 range",
            )
        })?;
        buf.extend_from_slice(&pg_micros.to_be_bytes());
        Ok(IsNull::No)
    }

    fn size_hint(&self) -> usize {
        8
    }
}

impl<'r> Decode<'r, Postgres> for PgTimestamptz {
    fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
        match value.format() {
            PgValueFormat::Binary => {
                let bytes = value.as_bytes()?;
                let arr: [u8; 8] = bytes.try_into().map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid PostgreSQL TIMESTAMPTZ binary length",
                    )
                })?;
                let pg_micros = i64::from_be_bytes(arr);
                Self::from_pg_micros(pg_micros).ok_or_else(|| {
                    Box::new(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "PostgreSQL TIMESTAMPTZ out of UNIX EpochMicros range",
                    )) as BoxDynError
                })
            }
            PgValueFormat::Text => {
                let text = value.as_str()?;
                parse_pg_timestamptz_text(text).ok_or_else(|| {
                    Box::new(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid PostgreSQL TIMESTAMPTZ text representation",
                    )) as BoxDynError
                })
            }
        }
    }
}

/// Parses ISO/PostgreSQL text timestamp `YYYY-MM-DD[ T]HH:MM:SS[.ffffff][Z|+HH[:MM[:SS]]|-HH[:MM[:SS]]]`.
fn parse_pg_timestamptz_text(raw: &str) -> Option<PgTimestamptz> {
    let s = raw.trim();
    if s.len() < 19 {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    if s.as_bytes().get(4).copied() != Some(b'-') {
        return None;
    }
    let month: u32 = s.get(5..7)?.parse().ok()?;
    if s.as_bytes().get(7).copied() != Some(b'-') {
        return None;
    }
    let day: u32 = s.get(8..10)?.parse().ok()?;
    let sep = s.as_bytes().get(10).copied()?;
    if sep != b' ' && sep != b'T' && sep != b't' {
        return None;
    }
    let hour: u32 = s.get(11..13)?.parse().ok()?;
    if s.as_bytes().get(13).copied() != Some(b':') {
        return None;
    }
    let minute: u32 = s.get(14..16)?.parse().ok()?;
    if s.as_bytes().get(16).copied() != Some(b':') {
        return None;
    }
    let second: u32 = s.get(17..19)?.parse().ok()?;

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    let mut rest = s.get(19..)?;
    let mut micros: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_end = after_dot
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_dot.len());
        let frac = after_dot.get(..digits_end)?;
        if frac.is_empty() {
            return None;
        }
        let mut scale: i64 = 100_000;
        for b in frac.bytes().take(6) {
            micros += i64::from(b - b'0') * scale;
            scale /= 10;
        }
        rest = after_dot.get(digits_end..)?;
    }

    let offset_secs: i64 = if rest.is_empty() || rest == "Z" || rest == "z" {
        0
    } else {
        let sign = match rest.as_bytes().first().copied()? {
            b'+' => 1_i64,
            b'-' => -1_i64,
            _ => return None,
        };
        let tz = rest.get(1..)?;
        let mut parts = tz.split(':');
        let tz_h: i64 = parts.next()?.parse().ok()?;
        let tz_m: i64 = match parts.next() {
            Some(m) => m.parse().ok()?,
            None => 0,
        };
        let tz_s: i64 = match parts.next() {
            Some(sec) => sec.parse().ok()?,
            None => 0,
        };
        if parts.next().is_some() || tz_h > 23 || tz_m > 59 || tz_s > 59 {
            return None;
        }
        sign * (tz_h * 3_600 + tz_m * 60 + tz_s)
    };

    let days = days_from_civil(year, month, day)?;
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))?
        .checked_sub(offset_secs)?;
    let total_micros = secs.checked_mul(1_000_000)?.checked_add(micros)?;
    Some(PgTimestamptz::from_epoch_micros(EpochMicros::from_micros(
        total_micros,
    )))
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let m = i64::from(month);
    let d = i64::from(day);
    let y = if m <= 2 { year.checked_sub(1)? } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_pg_epoch_conversions_are_exact()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // 2000-01-01T00:00:00Z -> pg_micros == 0
        let pg_epoch =
            PgTimestamptz::from_epoch_micros(EpochMicros::from_micros(PG_EPOCH_UNIX_MICROS));
        assert_eq!(pg_epoch.to_pg_micros(), Some(0));
        assert_eq!(PgTimestamptz::from_pg_micros(0), Some(pg_epoch));

        // 1970-01-01T00:00:00Z -> pg_micros == -946_684_800_000_000
        let unix_epoch = PgTimestamptz::from_epoch_ms(EpochMs::ZERO);
        assert_eq!(unix_epoch.to_pg_micros(), Some(-PG_EPOCH_UNIX_MICROS));
        assert_eq!(
            PgTimestamptz::from_pg_micros(-PG_EPOCH_UNIX_MICROS),
            Some(unix_epoch)
        );

        // Encode produces exact 8-byte big-endian payload.
        let sample =
            PgTimestamptz::from_epoch_micros(EpochMicros::from_micros(1_760_000_000_123_456));
        let mut buf = PgArgumentBuffer::default();
        let is_null = sample.encode_by_ref(&mut buf)?;
        assert!(matches!(is_null, IsNull::No));
        let expected_be = (1_760_000_000_123_456_i64 - PG_EPOCH_UNIX_MICROS).to_be_bytes();
        assert_eq!(buf.as_slice(), &expected_be);

        // Overflow rejected cleanly.
        assert_eq!(
            PgTimestamptz::from_epoch_micros(EpochMicros::MIN).to_pg_micros(),
            None
        );
        assert_eq!(PgTimestamptz::from_pg_micros(i64::MAX), None);
        Ok(())
    }

    #[test]
    fn text_timestamptz_parser_handles_utc_fractions_and_offsets() {
        assert_eq!(
            parse_pg_timestamptz_text("1970-01-01 00:00:00+00"),
            Some(PgTimestamptz::from_epoch_ms(EpochMs::ZERO))
        );
        assert_eq!(
            parse_pg_timestamptz_text("2000-01-01 00:00:00+00:00"),
            Some(PgTimestamptz::from_epoch_micros(EpochMicros::from_micros(
                PG_EPOCH_UNIX_MICROS
            )))
        );
        assert_eq!(
            parse_pg_timestamptz_text("2000-01-01T08:00:00.123456+08:00"),
            Some(PgTimestamptz::from_epoch_micros(EpochMicros::from_micros(
                PG_EPOCH_UNIX_MICROS + 123_456
            )))
        );
        assert_eq!(parse_pg_timestamptz_text("not-a-timestamp"), None);
    }
}
