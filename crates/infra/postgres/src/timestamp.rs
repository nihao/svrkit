//! Exact microsecond `TIMESTAMPTZ` encoding/decoding for [`svrkit_core::EpochMicros`] without
//! external calendar/timezone crates or `unsafe` code.

use sqlx::encode::IsNull;
use sqlx::error::BoxDynError;
use sqlx::postgres::types::Oid;
use sqlx::postgres::{PgArgumentBuffer, PgHasArrayType, PgTypeInfo, PgValueFormat, PgValueRef};
use sqlx::{Decode, Encode, Postgres, Type};
use svrkit_core::EpochMicros;

/// PostgreSQL epoch (`2000-01-01T00:00:00Z`) expressed in UNIX microseconds (`946_684_800 * 1e6`).
pub const PG_EPOCH_UNIX_MICROS: i64 = 946_684_800_000_000;

const OID_TIMESTAMPTZ: u32 = 1184;
const OID_TIMESTAMPTZ_ARRAY: u32 = 1185;

/// PostgreSQL `TIMESTAMPTZ` bind/decode wrapper around [`EpochMicros`].
///
/// Uses PostgreSQL's native 64-bit signed microsecond binary wire format (offset from
/// `2000-01-01T00:00:00Z`) for both scalar parameters and `TIMESTAMPTZ[]` arrays in `UNNEST`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PgTimestamp(pub EpochMicros);

impl PgTimestamp {
    #[must_use]
    pub const fn new(micros: EpochMicros) -> Self {
        Self(micros)
    }

    #[must_use]
    pub const fn into_inner(self) -> EpochMicros {
        self.0
    }

    #[must_use]
    pub const fn to_pg_micros(self) -> Option<i64> {
        self.0.as_micros().checked_sub(PG_EPOCH_UNIX_MICROS)
    }

    #[must_use]
    pub const fn from_pg_micros(pg_micros: i64) -> Option<Self> {
        match PG_EPOCH_UNIX_MICROS.checked_add(pg_micros) {
            Some(unix) => Some(Self(EpochMicros::from_micros(unix))),
            None => None,
        }
    }
}

impl From<EpochMicros> for PgTimestamp {
    fn from(value: EpochMicros) -> Self {
        Self(value)
    }
}

impl From<PgTimestamp> for EpochMicros {
    fn from(value: PgTimestamp) -> Self {
        value.0
    }
}

impl Type<Postgres> for PgTimestamp {
    fn type_info() -> PgTypeInfo {
        PgTypeInfo::with_oid(Oid(OID_TIMESTAMPTZ))
    }
}

impl PgHasArrayType for PgTimestamp {
    fn array_type_info() -> PgTypeInfo {
        PgTypeInfo::with_oid(Oid(OID_TIMESTAMPTZ_ARRAY))
    }
}

impl<'q> Encode<'q, Postgres> for PgTimestamp {
    fn encode_by_ref(&self, buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
        let pg_micros = self.to_pg_micros().ok_or_else(|| {
            format!(
                "EpochMicros({}) out of range for PostgreSQL TIMESTAMPTZ",
                self.0.as_micros()
            )
        })?;
        <i64 as Encode<'_, Postgres>>::encode_by_ref(&pg_micros, buf)
    }

    fn size_hint(&self) -> usize {
        8
    }
}

impl<'r> Decode<'r, Postgres> for PgTimestamp {
    fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
        match value.format() {
            PgValueFormat::Binary => {
                let pg_micros = <i64 as Decode<'_, Postgres>>::decode(value)?;
                Self::from_pg_micros(pg_micros).ok_or_else(|| {
                    format!("PostgreSQL TIMESTAMPTZ value ({pg_micros}) overflowed EpochMicros")
                        .into()
                })
            }
            PgValueFormat::Text => Err(
                "text-format TIMESTAMPTZ decoding is unsupported; use prepared/binary queries"
                    .into(),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pg_timestamp_oid_and_epoch_conversion_round_trip() {
        assert_eq!(
            <PgTimestamp as Type<Postgres>>::type_info(),
            PgTypeInfo::with_oid(Oid(OID_TIMESTAMPTZ))
        );
        assert_eq!(
            <PgTimestamp as PgHasArrayType>::array_type_info(),
            PgTypeInfo::with_oid(Oid(OID_TIMESTAMPTZ_ARRAY))
        );

        let pg_epoch = PgTimestamp(EpochMicros::from_micros(PG_EPOCH_UNIX_MICROS));
        assert_eq!(pg_epoch.to_pg_micros(), Some(0));
        assert_eq!(PgTimestamp::from_pg_micros(0), Some(pg_epoch));

        let unix_epoch = PgTimestamp(EpochMicros::from_micros(0));
        assert_eq!(unix_epoch.to_pg_micros(), Some(-PG_EPOCH_UNIX_MICROS));
        assert_eq!(
            PgTimestamp::from_pg_micros(-PG_EPOCH_UNIX_MICROS),
            Some(unix_epoch)
        );

        let sample = PgTimestamp(EpochMicros::from_micros(1_766_592_000_123_456));
        let mut buf = PgArgumentBuffer::default();
        let is_null = sample.encode_by_ref(&mut buf).unwrap();
        assert!(matches!(is_null, IsNull::No));
        assert_eq!(buf.len(), 8);
        let expected_pg = sample.to_pg_micros().unwrap().to_be_bytes();
        assert_eq!(&buf[..], &expected_pg);
    }
}
