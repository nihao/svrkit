//! Backend-neutral query builder ([`DbQuery`]), parameter binding ([`IntoDbValue`]), row
//! decoding ([`DbRow`], [`FromDbColumn`], [`FromDbRow`]), and `sqlx` newtype bridges
//! ([`DbText`], [`DbInt`]) preserving zero `sqlx` dependency in `svrkit-core` (`D0.6-4`).

use std::borrow::Cow;

use serde::de::DeserializeOwned;
#[cfg(feature = "money")]
use svrkit_core::money::{CurrencyCode, MinorAmount, NonNegativeMinorAmount};
use svrkit_core::{
    DataIntegrityError, EpochMicros, EpochMs, EpochSecs, Id, IdempotencyKey, SymbolId,
};

use crate::backend::DbExecResult;
use crate::db::DbTx;
use crate::error::DbError;

/// Portable SQL scalar parameter bound into a [`DbQuery`], preserving exact SQL types for
/// `NULL` bindings on PostgreSQL's extended query protocol.
#[derive(Debug, Clone, PartialEq)]
pub enum DbValue<'q> {
    Bool(Option<bool>),
    I32(Option<i32>),
    I64(Option<i64>),
    F64(Option<f64>),
    Text(Option<Cow<'q, str>>),
    Bytes(Option<Cow<'q, [u8]>>),
}

/// Converts a Rust or `svrkit-core` value into a portable [`DbValue`] for [`DbQuery::bind`].
pub trait IntoDbValue<'q> {
    fn into_db_value(self) -> DbValue<'q>;
}

/// Companion trait providing the typed SQL `NULL` representation for `Option<T>` bindings.
pub trait DbNullValue {
    fn db_null<'q>() -> DbValue<'q>;
}

impl<'q> IntoDbValue<'q> for DbValue<'q> {
    fn into_db_value(self) -> DbValue<'q> {
        self
    }
}

impl DbNullValue for bool {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::Bool(None)
    }
}

impl<'q> IntoDbValue<'q> for bool {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::Bool(Some(self))
    }
}

impl DbNullValue for i32 {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::I32(None)
    }
}

impl<'q> IntoDbValue<'q> for i32 {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::I32(Some(self))
    }
}

impl DbNullValue for i64 {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::I64(None)
    }
}

impl<'q> IntoDbValue<'q> for i64 {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::I64(Some(self))
    }
}

impl DbNullValue for f64 {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::F64(None)
    }
}

impl<'q> IntoDbValue<'q> for f64 {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::F64(Some(self))
    }
}

impl DbNullValue for &str {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::Text(None)
    }
}

impl<'q> IntoDbValue<'q> for &'q str {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::Text(Some(Cow::Borrowed(self)))
    }
}

impl DbNullValue for String {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::Text(None)
    }
}

impl<'q> IntoDbValue<'q> for String {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::Text(Some(Cow::Owned(self)))
    }
}

impl DbNullValue for &String {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::Text(None)
    }
}

impl<'q> IntoDbValue<'q> for &'q String {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::Text(Some(Cow::Borrowed(self.as_str())))
    }
}

impl DbNullValue for &[u8] {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::Bytes(None)
    }
}

impl<'q> IntoDbValue<'q> for &'q [u8] {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::Bytes(Some(Cow::Borrowed(self)))
    }
}

impl DbNullValue for Vec<u8> {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::Bytes(None)
    }
}

impl<'q> IntoDbValue<'q> for Vec<u8> {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::Bytes(Some(Cow::Owned(self)))
    }
}

impl DbNullValue for &Vec<u8> {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::Bytes(None)
    }
}

impl<'q> IntoDbValue<'q> for &'q Vec<u8> {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::Bytes(Some(Cow::Borrowed(self.as_slice())))
    }
}

impl<'q, T: IntoDbValue<'q> + DbNullValue> IntoDbValue<'q> for Option<T> {
    fn into_db_value(self) -> DbValue<'q> {
        match self {
            Some(val) => val.into_db_value(),
            None => T::db_null(),
        }
    }
}

impl<Tag: ?Sized> DbNullValue for Id<Tag> {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::Text(None)
    }
}

impl<'q, Tag: ?Sized> IntoDbValue<'q> for Id<Tag> {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::Text(Some(Cow::Owned(self.to_string())))
    }
}

impl<Tag: ?Sized> DbNullValue for &Id<Tag> {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::Text(None)
    }
}

impl<'q, Tag: ?Sized> IntoDbValue<'q> for &'q Id<Tag> {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::Text(Some(Cow::Owned(self.to_string())))
    }
}

impl DbNullValue for SymbolId {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::Text(None)
    }
}

impl<'q> IntoDbValue<'q> for SymbolId {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::Text(Some(Cow::Owned(self.into_inner())))
    }
}

impl DbNullValue for &SymbolId {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::Text(None)
    }
}

impl<'q> IntoDbValue<'q> for &'q SymbolId {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::Text(Some(Cow::Borrowed(self.as_str())))
    }
}

impl DbNullValue for EpochMs {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::I64(None)
    }
}

impl<'q> IntoDbValue<'q> for EpochMs {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::I64(Some(self.as_millis()))
    }
}

impl DbNullValue for EpochSecs {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::I64(None)
    }
}

impl<'q> IntoDbValue<'q> for EpochSecs {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::I64(Some(self.as_secs()))
    }
}

impl DbNullValue for EpochMicros {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::I64(None)
    }
}

impl<'q> IntoDbValue<'q> for EpochMicros {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::I64(Some(self.as_micros()))
    }
}

impl DbNullValue for IdempotencyKey {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::Text(None)
    }
}

impl<'q> IntoDbValue<'q> for IdempotencyKey {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::Text(Some(Cow::Owned(self.into_inner())))
    }
}

impl DbNullValue for &IdempotencyKey {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::Text(None)
    }
}

impl<'q> IntoDbValue<'q> for &'q IdempotencyKey {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::Text(Some(Cow::Borrowed(self.as_str())))
    }
}

#[cfg(feature = "money")]
impl DbNullValue for CurrencyCode {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::Text(None)
    }
}

#[cfg(feature = "money")]
impl<'q> IntoDbValue<'q> for CurrencyCode {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::Text(Some(Cow::Owned(self.as_str().to_owned())))
    }
}

#[cfg(feature = "money")]
impl DbNullValue for &CurrencyCode {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::Text(None)
    }
}

#[cfg(feature = "money")]
impl<'q> IntoDbValue<'q> for &'q CurrencyCode {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::Text(Some(Cow::Borrowed(self.as_str())))
    }
}

#[cfg(feature = "money")]
impl DbNullValue for MinorAmount {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::I64(None)
    }
}

#[cfg(feature = "money")]
impl<'q> IntoDbValue<'q> for MinorAmount {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::I64(Some(self.as_i64()))
    }
}

#[cfg(feature = "money")]
impl DbNullValue for NonNegativeMinorAmount {
    fn db_null<'q>() -> DbValue<'q> {
        DbValue::I64(None)
    }
}

#[cfg(feature = "money")]
impl<'q> IntoDbValue<'q> for NonNegativeMinorAmount {
    fn into_db_value(self) -> DbValue<'q> {
        DbValue::I64(Some(self.as_i64()))
    }
}

/// Backend-neutral database row returned by [`DbQuery`].
pub struct DbRow {
    #[cfg(feature = "sqlite")]
    sqlite: Option<sqlx::sqlite::SqliteRow>,
    #[cfg(feature = "postgres")]
    postgres: Option<sqlx::postgres::PgRow>,
}

impl DbRow {
    #[cfg(feature = "sqlite")]
    pub(crate) fn from_sqlite(row: sqlx::sqlite::SqliteRow) -> Self {
        Self {
            sqlite: Some(row),
            #[cfg(feature = "postgres")]
            postgres: None,
        }
    }

    #[cfg(feature = "postgres")]
    pub(crate) fn from_postgres(row: sqlx::postgres::PgRow) -> Self {
        Self {
            #[cfg(feature = "sqlite")]
            sqlite: None,
            postgres: Some(row),
        }
    }

    /// Decodes a named column into `T`, converting validation/domain decode errors into
    /// [`DbError::Corrupt`] (`500 corrupt_fact` + `RetryClass::Permanent`).
    pub fn try_get<T: FromDbColumn>(&self, column: &'static str) -> Result<T, DbError> {
        T::from_column_name(self, column)
    }

    /// Decodes a 0-based positional column into `T`.
    pub fn try_get_at<T: FromDbColumn>(&self, index: usize) -> Result<T, DbError> {
        T::from_column_index(self, index)
    }

    /// Borrows a named `TEXT` column as `&str` without allocating an intermediate `String`.
    pub fn try_get_str(&self, column: &'static str) -> Result<&str, DbError> {
        #[cfg(feature = "sqlite")]
        if let Some(r) = self.as_sqlite() {
            return sqlx::Row::try_get(r, column)
                .map_err(|err| map_column_decode_error(column, err));
        }
        #[cfg(feature = "postgres")]
        if let Some(r) = self.as_postgres() {
            return sqlx::Row::try_get(r, column)
                .map_err(|err| map_column_decode_error(column, err));
        }
        let _ = column;
        Err(DbError::UnsupportedBackend(
            "no database driver feature enabled in svrkit-db",
        ))
    }

    /// Decodes a JSON-encoded `TEXT` column into `T`, borrowing the column slice directly without
    /// allocating an intermediate `String` and wrapping malformed JSON in [`DbError::Corrupt`].
    pub fn try_get_json<T: DeserializeOwned>(
        &self,
        entity: &'static str,
        column: &'static str,
    ) -> Result<T, DbError> {
        let raw = self.try_get_str(column)?;
        serde_json::from_str(raw)
            .map_err(|err| DbError::Corrupt(DataIntegrityError::decode(entity, column, err)))
    }

    #[cfg(feature = "sqlite")]
    fn as_sqlite(&self) -> Option<&sqlx::sqlite::SqliteRow> {
        self.sqlite.as_ref()
    }

    #[cfg(feature = "postgres")]
    fn as_postgres(&self) -> Option<&sqlx::postgres::PgRow> {
        self.postgres.as_ref()
    }
}

/// Decodes a single column from a [`DbRow`] into a Rust or `svrkit-core` strong type.
pub trait FromDbColumn: Sized {
    fn from_column_name(row: &DbRow, column: &'static str) -> Result<Self, DbError>;
    fn from_column_index(row: &DbRow, index: usize) -> Result<Self, DbError>;
}

macro_rules! impl_primitive_from_db_column {
    ($ty:ty) => {
        impl FromDbColumn for $ty {
            fn from_column_name(row: &DbRow, column: &'static str) -> Result<Self, DbError> {
                #[cfg(feature = "sqlite")]
                if let Some(r) = row.as_sqlite() {
                    return sqlx::Row::try_get(r, column)
                        .map_err(|err| map_column_decode_error(column, err));
                }
                #[cfg(feature = "postgres")]
                if let Some(r) = row.as_postgres() {
                    return sqlx::Row::try_get(r, column)
                        .map_err(|err| map_column_decode_error(column, err));
                }
                let _ = (row, column);
                Err(DbError::UnsupportedBackend(
                    "no database driver feature enabled in svrkit-db",
                ))
            }

            fn from_column_index(row: &DbRow, index: usize) -> Result<Self, DbError> {
                #[cfg(feature = "sqlite")]
                if let Some(r) = row.as_sqlite() {
                    return sqlx::Row::try_get(r, index)
                        .map_err(|err| map_column_decode_error("column", err));
                }
                #[cfg(feature = "postgres")]
                if let Some(r) = row.as_postgres() {
                    return sqlx::Row::try_get(r, index)
                        .map_err(|err| map_column_decode_error("column", err));
                }
                let _ = (row, index);
                Err(DbError::UnsupportedBackend(
                    "no database driver feature enabled in svrkit-db",
                ))
            }
        }
    };
}

impl_primitive_from_db_column!(bool);
impl_primitive_from_db_column!(i32);
impl_primitive_from_db_column!(i64);
impl_primitive_from_db_column!(f64);
impl_primitive_from_db_column!(String);
impl_primitive_from_db_column!(Vec<u8>);

impl<T: FromDbColumn> FromDbColumn for Option<T> {
    fn from_column_name(row: &DbRow, column: &'static str) -> Result<Self, DbError> {
        if is_column_null_by_name(row, column)? {
            return Ok(None);
        }
        T::from_column_name(row, column).map(Some)
    }

    fn from_column_index(row: &DbRow, index: usize) -> Result<Self, DbError> {
        if is_column_null_by_index(row, index)? {
            return Ok(None);
        }
        T::from_column_index(row, index).map(Some)
    }
}

fn is_column_null_by_name(row: &DbRow, column: &'static str) -> Result<bool, DbError> {
    #[cfg(feature = "sqlite")]
    if let Some(r) = row.as_sqlite() {
        let raw = sqlx::Row::try_get_raw(r, column)
            .map_err(|err| map_column_decode_error(column, err))?;
        return Ok(sqlx::ValueRef::is_null(&raw));
    }
    #[cfg(feature = "postgres")]
    if let Some(r) = row.as_postgres() {
        let raw = sqlx::Row::try_get_raw(r, column)
            .map_err(|err| map_column_decode_error(column, err))?;
        return Ok(sqlx::ValueRef::is_null(&raw));
    }
    let _ = (row, column);
    Err(DbError::UnsupportedBackend(
        "no database driver feature enabled in svrkit-db",
    ))
}

fn is_column_null_by_index(row: &DbRow, index: usize) -> Result<bool, DbError> {
    #[cfg(feature = "sqlite")]
    if let Some(r) = row.as_sqlite() {
        let raw = sqlx::Row::try_get_raw(r, index)
            .map_err(|err| map_column_decode_error("column", err))?;
        return Ok(sqlx::ValueRef::is_null(&raw));
    }
    #[cfg(feature = "postgres")]
    if let Some(r) = row.as_postgres() {
        let raw = sqlx::Row::try_get_raw(r, index)
            .map_err(|err| map_column_decode_error("column", err))?;
        return Ok(sqlx::ValueRef::is_null(&raw));
    }
    let _ = (row, index);
    Err(DbError::UnsupportedBackend(
        "no database driver feature enabled in svrkit-db",
    ))
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
fn map_column_decode_error(column: &'static str, err: sqlx::Error) -> DbError {
    match err {
        sqlx::Error::ColumnDecode { source, .. } => DbError::Corrupt(DataIntegrityError::new(
            "db_row",
            column,
            source.to_string(),
        )),
        sqlx::Error::Decode(source) => DbError::Corrupt(DataIntegrityError::new(
            "db_row",
            column,
            source.to_string(),
        )),
        other => DbError::Database(other),
    }
}

impl<Tag: ?Sized> FromDbColumn for Id<Tag> {
    fn from_column_name(row: &DbRow, column: &'static str) -> Result<Self, DbError> {
        let raw = String::from_column_name(row, column)?;
        Self::parse(&raw)
            .map_err(|err| DbError::Corrupt(DataIntegrityError::decode("db_row", column, err)))
    }

    fn from_column_index(row: &DbRow, index: usize) -> Result<Self, DbError> {
        let raw = String::from_column_index(row, index)?;
        Self::parse(&raw)
            .map_err(|err| DbError::Corrupt(DataIntegrityError::decode("db_row", "id", err)))
    }
}

impl FromDbColumn for SymbolId {
    fn from_column_name(row: &DbRow, column: &'static str) -> Result<Self, DbError> {
        let raw = String::from_column_name(row, column)?;
        Self::try_from(raw)
            .map_err(|err| DbError::Corrupt(DataIntegrityError::decode("db_row", column, err)))
    }

    fn from_column_index(row: &DbRow, index: usize) -> Result<Self, DbError> {
        let raw = String::from_column_index(row, index)?;
        Self::try_from(raw)
            .map_err(|err| DbError::Corrupt(DataIntegrityError::decode("db_row", "id", err)))
    }
}

impl FromDbColumn for EpochMs {
    fn from_column_name(row: &DbRow, column: &'static str) -> Result<Self, DbError> {
        i64::from_column_name(row, column).map(Self::from_millis)
    }

    fn from_column_index(row: &DbRow, index: usize) -> Result<Self, DbError> {
        i64::from_column_index(row, index).map(Self::from_millis)
    }
}

impl FromDbColumn for EpochSecs {
    fn from_column_name(row: &DbRow, column: &'static str) -> Result<Self, DbError> {
        i64::from_column_name(row, column).map(Self::from_secs)
    }

    fn from_column_index(row: &DbRow, index: usize) -> Result<Self, DbError> {
        i64::from_column_index(row, index).map(Self::from_secs)
    }
}

impl FromDbColumn for EpochMicros {
    fn from_column_name(row: &DbRow, column: &'static str) -> Result<Self, DbError> {
        i64::from_column_name(row, column).map(Self::from_micros)
    }

    fn from_column_index(row: &DbRow, index: usize) -> Result<Self, DbError> {
        i64::from_column_index(row, index).map(Self::from_micros)
    }
}

impl FromDbColumn for IdempotencyKey {
    fn from_column_name(row: &DbRow, column: &'static str) -> Result<Self, DbError> {
        let raw = String::from_column_name(row, column)?;
        Self::try_from(raw)
            .map_err(|err| DbError::Corrupt(DataIntegrityError::decode("db_row", column, err)))
    }

    fn from_column_index(row: &DbRow, index: usize) -> Result<Self, DbError> {
        let raw = String::from_column_index(row, index)?;
        Self::try_from(raw).map_err(|err| {
            DbError::Corrupt(DataIntegrityError::decode("db_row", "idempotency_key", err))
        })
    }
}

#[cfg(feature = "money")]
impl FromDbColumn for CurrencyCode {
    fn from_column_name(row: &DbRow, column: &'static str) -> Result<Self, DbError> {
        let raw = String::from_column_name(row, column)?;
        Self::try_from(raw)
            .map_err(|err| DbError::Corrupt(DataIntegrityError::decode("db_row", column, err)))
    }

    fn from_column_index(row: &DbRow, index: usize) -> Result<Self, DbError> {
        let raw = String::from_column_index(row, index)?;
        Self::try_from(raw)
            .map_err(|err| DbError::Corrupt(DataIntegrityError::decode("db_row", "currency", err)))
    }
}

#[cfg(feature = "money")]
impl FromDbColumn for MinorAmount {
    fn from_column_name(row: &DbRow, column: &'static str) -> Result<Self, DbError> {
        i64::from_column_name(row, column).map(Self::new)
    }

    fn from_column_index(row: &DbRow, index: usize) -> Result<Self, DbError> {
        i64::from_column_index(row, index).map(Self::new)
    }
}

#[cfg(feature = "money")]
impl FromDbColumn for NonNegativeMinorAmount {
    fn from_column_name(row: &DbRow, column: &'static str) -> Result<Self, DbError> {
        let raw = i64::from_column_name(row, column)?;
        Self::try_from(raw)
            .map_err(|err| DbError::Corrupt(DataIntegrityError::decode("db_row", column, err)))
    }

    fn from_column_index(row: &DbRow, index: usize) -> Result<Self, DbError> {
        let raw = i64::from_column_index(row, index)?;
        Self::try_from(raw)
            .map_err(|err| DbError::Corrupt(DataIntegrityError::decode("db_row", "amount", err)))
    }
}

/// Decodes a full [`DbRow`] into a typed domain or read-model struct.
pub trait FromDbRow: Sized {
    fn from_db_row(row: &DbRow) -> Result<Self, DbError>;
}

/// Orphan-rule-compliant `sqlx` bridge wrapper for any `TEXT`-backed strong type
/// (`Id<Tag>`, `SymbolId`, `IdempotencyKey`, `CurrencyCode`) when using `#[derive(sqlx::FromRow)]` on
/// backend escape hatches.
///
/// Validation failures during `sqlx::Decode` return a boxed [`DataIntegrityError`] so
/// [`svrkit_core::contains_corrupt_fact`] automatically escalates them to `500 corrupt_fact` +
/// `RetryClass::Permanent`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DbText<T>(pub T);

impl<T> DbText<T> {
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    #[must_use]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> From<T> for DbText<T> {
    fn from(value: T) -> Self {
        Self(value)
    }
}

#[cfg(feature = "sqlite")]
impl<T> sqlx::Type<sqlx::Sqlite> for DbText<T> {
    fn type_info() -> sqlx::sqlite::SqliteTypeInfo {
        <String as sqlx::Type<sqlx::Sqlite>>::type_info()
    }
}

#[cfg(feature = "sqlite")]
impl<'q, T: AsRef<str>> sqlx::Encode<'q, sqlx::Sqlite> for DbText<T> {
    fn encode_by_ref(
        &self,
        buf: &mut Vec<sqlx::sqlite::SqliteArgumentValue<'q>>,
    ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
        <String as sqlx::Encode<'q, sqlx::Sqlite>>::encode(self.0.as_ref().to_owned(), buf)
    }
}

#[cfg(feature = "sqlite")]
impl<'r, T, E> sqlx::Decode<'r, sqlx::Sqlite> for DbText<T>
where
    T: TryFrom<String, Error = E>,
    E: std::error::Error + Send + Sync + 'static,
{
    fn decode(value: sqlx::sqlite::SqliteValueRef<'r>) -> Result<Self, sqlx::error::BoxDynError> {
        let raw = <String as sqlx::Decode<'r, sqlx::Sqlite>>::decode(value)?;
        T::try_from(raw).map(Self).map_err(|err| {
            Box::new(DataIntegrityError::decode("sqlx_row", "text_column", err)) as _
        })
    }
}

#[cfg(feature = "postgres")]
impl<T> sqlx::Type<sqlx::Postgres> for DbText<T> {
    fn type_info() -> sqlx::postgres::PgTypeInfo {
        <String as sqlx::Type<sqlx::Postgres>>::type_info()
    }
}

#[cfg(feature = "postgres")]
impl<'q, T: AsRef<str>> sqlx::Encode<'q, sqlx::Postgres> for DbText<T> {
    fn encode_by_ref(
        &self,
        buf: &mut sqlx::postgres::PgArgumentBuffer,
    ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
        <&str as sqlx::Encode<'q, sqlx::Postgres>>::encode(self.0.as_ref(), buf)
    }
}

#[cfg(feature = "postgres")]
impl<'r, T, E> sqlx::Decode<'r, sqlx::Postgres> for DbText<T>
where
    T: TryFrom<String, Error = E>,
    E: std::error::Error + Send + Sync + 'static,
{
    fn decode(value: sqlx::postgres::PgValueRef<'r>) -> Result<Self, sqlx::error::BoxDynError> {
        let raw = <String as sqlx::Decode<'r, sqlx::Postgres>>::decode(value)?;
        T::try_from(raw).map(Self).map_err(|err| {
            Box::new(DataIntegrityError::decode("sqlx_row", "text_column", err)) as _
        })
    }
}

/// Orphan-rule-compliant `sqlx` bridge wrapper for any `BIGINT`/`i64`-backed strong type
/// (`EpochMs`, `EpochSecs`, `MinorAmount`, `NonNegativeMinorAmount`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DbInt<T>(pub T);

impl<T> DbInt<T> {
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    #[must_use]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> From<T> for DbInt<T> {
    fn from(value: T) -> Self {
        Self(value)
    }
}

#[cfg(feature = "sqlite")]
impl<T> sqlx::Type<sqlx::Sqlite> for DbInt<T> {
    fn type_info() -> sqlx::sqlite::SqliteTypeInfo {
        <i64 as sqlx::Type<sqlx::Sqlite>>::type_info()
    }
}

#[cfg(feature = "sqlite")]
impl<'q, T: Copy + Into<i64>> sqlx::Encode<'q, sqlx::Sqlite> for DbInt<T> {
    fn encode_by_ref(
        &self,
        buf: &mut Vec<sqlx::sqlite::SqliteArgumentValue<'q>>,
    ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
        <i64 as sqlx::Encode<'q, sqlx::Sqlite>>::encode(self.0.into(), buf)
    }
}

#[cfg(feature = "sqlite")]
impl<'r, T, E> sqlx::Decode<'r, sqlx::Sqlite> for DbInt<T>
where
    T: TryFrom<i64, Error = E>,
    E: std::error::Error + Send + Sync + 'static,
{
    fn decode(value: sqlx::sqlite::SqliteValueRef<'r>) -> Result<Self, sqlx::error::BoxDynError> {
        let raw = <i64 as sqlx::Decode<'r, sqlx::Sqlite>>::decode(value)?;
        T::try_from(raw)
            .map(Self)
            .map_err(|err| Box::new(DataIntegrityError::decode("sqlx_row", "int_column", err)) as _)
    }
}

#[cfg(feature = "postgres")]
impl<T> sqlx::Type<sqlx::Postgres> for DbInt<T> {
    fn type_info() -> sqlx::postgres::PgTypeInfo {
        <i64 as sqlx::Type<sqlx::Postgres>>::type_info()
    }
}

#[cfg(feature = "postgres")]
impl<'q, T: Copy + Into<i64>> sqlx::Encode<'q, sqlx::Postgres> for DbInt<T> {
    fn encode_by_ref(
        &self,
        buf: &mut sqlx::postgres::PgArgumentBuffer,
    ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
        <i64 as sqlx::Encode<'q, sqlx::Postgres>>::encode(self.0.into(), buf)
    }
}

#[cfg(feature = "postgres")]
impl<'r, T, E> sqlx::Decode<'r, sqlx::Postgres> for DbInt<T>
where
    T: TryFrom<i64, Error = E>,
    E: std::error::Error + Send + Sync + 'static,
{
    fn decode(value: sqlx::postgres::PgValueRef<'r>) -> Result<Self, sqlx::error::BoxDynError> {
        let raw = <i64 as sqlx::Decode<'r, sqlx::Postgres>>::decode(value)?;
        T::try_from(raw)
            .map(Self)
            .map_err(|err| Box::new(DataIntegrityError::decode("sqlx_row", "int_column", err)) as _)
    }
}

/// Constructs a backend-neutral [`DbQuery`] accepting `$1..$N` placeholders and portable
/// [`IntoDbValue`] parameters across SQLite and PostgreSQL.
#[must_use]
pub fn query(sql: &str) -> DbQuery<'_> {
    DbQuery::new(sql)
}

/// Backend-neutral parameterized SQL query executed on a [`DbTx`].
#[derive(Debug, Clone)]
pub struct DbQuery<'q> {
    sql: &'q str,
    params: Vec<DbValue<'q>>,
}

impl<'q> DbQuery<'q> {
    /// Creates a new [`DbQuery`] with no bound parameters.
    #[must_use]
    pub fn new(sql: &'q str) -> Self {
        Self {
            sql,
            params: Vec::new(),
        }
    }

    /// Binds the next positional `$N` parameter.
    #[must_use]
    pub fn bind<V: IntoDbValue<'q>>(mut self, value: V) -> Self {
        self.params.push(value.into_db_value());
        self
    }

    /// Returns the raw SQL string associated with this query.
    #[must_use]
    pub fn sql(&self) -> &'q str {
        self.sql
    }

    /// Returns the bound positional parameters in `$1..$N` order.
    #[must_use]
    pub fn params(&self) -> &[DbValue<'q>] {
        &self.params
    }

    /// Executes a DML statement inside `tx` and returns the affected row count.
    pub async fn execute(self, tx: &mut DbTx<'_>) -> Result<DbExecResult, DbError> {
        tx.execute(self).await
    }

    /// Executes the query inside `tx` and returns exactly one [`DbRow`].
    pub async fn fetch_one(self, tx: &mut DbTx<'_>) -> Result<DbRow, DbError> {
        tx.fetch_one(self).await
    }

    /// Executes the query inside `tx` and returns at most one [`DbRow`].
    pub async fn fetch_optional(self, tx: &mut DbTx<'_>) -> Result<Option<DbRow>, DbError> {
        tx.fetch_optional(self).await
    }

    /// Executes the query inside `tx` and returns all matching [`DbRow`]s.
    pub async fn fetch_all(self, tx: &mut DbTx<'_>) -> Result<Vec<DbRow>, DbError> {
        tx.fetch_all(self).await
    }

    /// Executes the query inside `tx` and decodes exactly one `T: FromDbRow`.
    pub async fn fetch_one_as<T: FromDbRow>(self, tx: &mut DbTx<'_>) -> Result<T, DbError> {
        let row = tx.fetch_one(self).await?;
        T::from_db_row(&row)
    }

    /// Executes the query inside `tx` and decodes at most one `T: FromDbRow`.
    pub async fn fetch_optional_as<T: FromDbRow>(
        self,
        tx: &mut DbTx<'_>,
    ) -> Result<Option<T>, DbError> {
        tx.fetch_optional(self)
            .await?
            .map(|row| T::from_db_row(&row))
            .transpose()
    }

    /// Executes the query inside `tx` and decodes all rows as `T: FromDbRow`.
    pub async fn fetch_all_as<T: FromDbRow>(self, tx: &mut DbTx<'_>) -> Result<Vec<T>, DbError> {
        let rows = tx.fetch_all(self).await?;
        rows.iter().map(T::from_db_row).collect()
    }

    /// Executes the query inside `tx` and decodes the first column of the single returned row.
    pub async fn fetch_scalar<T: FromDbColumn>(self, tx: &mut DbTx<'_>) -> Result<T, DbError> {
        let row = tx.fetch_one(self).await?;
        row.try_get_at(0)
    }

    /// Executes the query inside `tx` and decodes the first column of an optional returned row.
    pub async fn fetch_optional_scalar<T: FromDbColumn>(
        self,
        tx: &mut DbTx<'_>,
    ) -> Result<Option<T>, DbError> {
        tx.fetch_optional(self)
            .await?
            .map(|row| row.try_get_at(0))
            .transpose()
    }
}

#[cfg(feature = "sqlite")]
pub(crate) fn bind_sqlite_query<'q>(
    sql: &'q str,
    params: &'q [DbValue<'q>],
) -> sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments<'q>> {
    let mut q = sqlx::query::<sqlx::Sqlite>(sql);
    for p in params {
        q = match p {
            DbValue::Bool(v) => q.bind(*v),
            DbValue::I32(v) => q.bind(*v),
            DbValue::I64(v) => q.bind(*v),
            DbValue::F64(v) => q.bind(*v),
            DbValue::Text(v) => q.bind(v.as_deref()),
            DbValue::Bytes(v) => q.bind(v.as_deref()),
        };
    }
    q
}

#[cfg(feature = "postgres")]
pub(crate) fn bind_postgres_query<'q>(
    sql: &'q str,
    params: &'q [DbValue<'q>],
) -> sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments> {
    let mut q = sqlx::query::<sqlx::Postgres>(sql);
    for p in params {
        q = match p {
            DbValue::Bool(v) => q.bind(*v),
            DbValue::I32(v) => q.bind(*v),
            DbValue::I64(v) => q.bind(*v),
            DbValue::F64(v) => q.bind(*v),
            DbValue::Text(v) => q.bind(v.as_deref()),
            DbValue::Bytes(v) => q.bind(v.as_deref()),
        };
    }
    q
}
