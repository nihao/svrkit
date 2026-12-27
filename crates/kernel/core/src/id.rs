//! Typed UUIDv7 identifiers (`Id<Tag>`), validated RFC 9110 token symbols (`SymbolId`),
//! strict token predicates, and pure explicit-entropy [`IdGenerator`].
//!
//! `Id<Tag>` is 16 bytes, `Copy`, and imposes **no trait bounds on `Tag`**: any bare marker type
//! (`struct OrderTag;`) immediately supports `Copy`, `Clone`, `Eq`, `Ord`, `Hash`, `Debug`,
//! `Display`, `Send`, `Sync`, `FromStr`, `Serialize`, and validated `Deserialize`.

use core::borrow::Borrow;
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::marker::PhantomData;
use core::ops::Deref;
use core::str::FromStr;
use core::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::{Builder, Uuid};

use crate::time::EpochMs;

/// Maximum UTF-8 byte length permitted for a validated [`SymbolId`].
pub const MAX_ID_LEN: usize = 128;

/// Returns `true` when `b` is a valid RFC 9110 §5.6.2 `tchar`:
/// `"!" / "#" / "$" / "%" / "&" / "'" / "*" / "+" / "-" / "." / "^" / "_" / "`" / "|" / "~" / DIGIT / ALPHA`.
#[must_use]
pub const fn is_rfc9110_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Returns `true` when `value` is a non-empty strict RFC 9110 §5.6.2 `token` (`1*tchar`).
///
/// Rejects empty strings, spaces, whitespace, control characters, delimiters, and non-ASCII bytes.
#[must_use]
pub fn is_valid_token(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(is_rfc9110_tchar)
}

/// Returns `true` when `value` is a non-empty visible non-whitespace ASCII token (`0x21..=0x7e`).
///
/// Suitable for structured identifiers that legitimately contain URI or namespace delimiters such
/// as `:`, `/`, or `@` (for example issuer URLs or scoped keys) while still forbidding spaces,
/// control characters, and non-ASCII text.
#[must_use]
pub fn is_valid_visible_token(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Validation error returned when parsing or deserializing an [`Id`] or [`SymbolId`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdFormatError {
    #[error("identifier must not be empty")]
    Empty,
    #[error("identifier length {len} exceeds maximum {max} bytes")]
    TooLong { len: usize, max: usize },
    #[error("identifier contains disallowed characters")]
    InvalidCharacter,
    #[error("identifier is not a valid UUID")]
    InvalidUuid,
}

/// Validated non-empty (`1..=128` bytes) strict RFC 9110 `tchar` token symbol.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SymbolId(String);

impl SymbolId {
    /// Strictly validates `raw` as a non-empty `1..=128` byte RFC 9110 `tchar` token without trimming.
    pub fn parse(raw: &str) -> Result<Self, IdFormatError> {
        validate_symbol_str(raw)?;
        Ok(Self(raw.to_owned()))
    }

    /// Borrows the validated symbol string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the wrapper and returns the inner `String`.
    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

fn validate_symbol_str(raw: &str) -> Result<(), IdFormatError> {
    if raw.is_empty() {
        return Err(IdFormatError::Empty);
    }
    if raw.len() > MAX_ID_LEN {
        return Err(IdFormatError::TooLong {
            len: raw.len(),
            max: MAX_ID_LEN,
        });
    }
    if !is_valid_token(raw) {
        return Err(IdFormatError::InvalidCharacter);
    }
    Ok(())
}

impl fmt::Display for SymbolId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Deref for SymbolId {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for SymbolId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for SymbolId {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl From<SymbolId> for String {
    fn from(id: SymbolId) -> Self {
        id.0
    }
}

impl FromStr for SymbolId {
    type Err = IdFormatError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for SymbolId {
    type Error = IdFormatError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for SymbolId {
    type Error = IdFormatError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        validate_symbol_str(&value)?;
        Ok(Self(value))
    }
}

impl Serialize for SymbolId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SymbolId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::try_from(raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "utoipa")]
impl utoipa::PartialSchema for SymbolId {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        utoipa::openapi::ObjectBuilder::new()
            .schema_type(utoipa::openapi::schema::SchemaType::Type(
                utoipa::openapi::Type::String,
            ))
            .min_length(Some(1))
            .max_length(Some(MAX_ID_LEN))
            .into()
    }
}

#[cfg(feature = "utoipa")]
impl utoipa::ToSchema for SymbolId {}

#[cfg(feature = "schemars")]
impl schemars::JsonSchema for SymbolId {
    fn schema_name() -> String {
        "SymbolId".to_owned()
    }

    fn json_schema(_gen: &mut schemars::r#gen::SchemaGenerator) -> schemars::schema::Schema {
        let mut obj = schemars::schema::SchemaObject {
            instance_type: Some(schemars::schema::InstanceType::String.into()),
            ..Default::default()
        };
        let string = obj.string();
        string.min_length = Some(1);
        string.max_length = Some(MAX_ID_LEN as u32);
        schemars::schema::Schema::Object(obj)
    }
}

/// 16-byte `Copy` strong typed UUID identifier parameterized by a phantom marker `Tag`.
///
/// Serializes transparently as a hyphenated lowercase UUID string and imposes zero trait bounds
/// on `Tag`.
#[repr(transparent)]
pub struct Id<Tag: ?Sized> {
    value: Uuid,
    _marker: PhantomData<fn() -> *const Tag>,
}

const _: () = {
    assert!(core::mem::size_of::<Id<()>>() == 16);
};

impl<Tag: ?Sized> Id<Tag> {
    /// Wraps a [`Uuid`] in a strongly typed [`Id<Tag>`].
    #[must_use]
    pub const fn from_uuid(value: Uuid) -> Self {
        Self {
            value,
            _marker: PhantomData,
        }
    }

    /// Parses a UUID string into [`Id<Tag>`].
    pub fn parse(raw: &str) -> Result<Self, IdFormatError> {
        if raw.is_empty() {
            return Err(IdFormatError::Empty);
        }
        Uuid::parse_str(raw)
            .map(Self::from_uuid)
            .map_err(|_| IdFormatError::InvalidUuid)
    }

    /// Returns the underlying [`Uuid`].
    #[must_use]
    pub const fn as_uuid(self) -> Uuid {
        self.value
    }

    /// Consumes the wrapper and returns the underlying [`Uuid`].
    #[must_use]
    pub const fn into_uuid(self) -> Uuid {
        self.value
    }
}

impl<Tag: ?Sized> Copy for Id<Tag> {}

impl<Tag: ?Sized> Clone for Id<Tag> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<Tag: ?Sized> PartialEq for Id<Tag> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl<Tag: ?Sized> Eq for Id<Tag> {}

impl<Tag: ?Sized> PartialOrd for Id<Tag> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<Tag: ?Sized> Ord for Id<Tag> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.value.cmp(&other.value)
    }
}

impl<Tag: ?Sized> Hash for Id<Tag> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.value.hash(state);
    }
}

impl<Tag: ?Sized> fmt::Debug for Id<Tag> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let full = core::any::type_name::<Tag>();
        let short = full.rsplit("::").next().unwrap_or("Id");
        write!(f, "{short}({})", self.value)
    }
}

impl<Tag: ?Sized> fmt::Display for Id<Tag> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.value)
    }
}

impl<Tag: ?Sized> From<Uuid> for Id<Tag> {
    fn from(value: Uuid) -> Self {
        Self::from_uuid(value)
    }
}

impl<Tag: ?Sized> From<Id<Tag>> for Uuid {
    fn from(id: Id<Tag>) -> Self {
        id.value
    }
}

impl<Tag: ?Sized> FromStr for Id<Tag> {
    type Err = IdFormatError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<Tag: ?Sized> TryFrom<&str> for Id<Tag> {
    type Error = IdFormatError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl<Tag: ?Sized> TryFrom<String> for Id<Tag> {
    type Error = IdFormatError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl<Tag: ?Sized> Serialize for Id<Tag> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.value.serialize(serializer)
    }
}

impl<'de, Tag: ?Sized> Deserialize<'de> for Id<Tag> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Uuid::deserialize(deserializer).map(Self::from_uuid)
    }
}

#[cfg(feature = "utoipa")]
impl<Tag: ?Sized> utoipa::PartialSchema for Id<Tag> {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        utoipa::openapi::ObjectBuilder::new()
            .schema_type(utoipa::openapi::schema::SchemaType::Type(
                utoipa::openapi::Type::String,
            ))
            .format(Some(utoipa::openapi::SchemaFormat::Custom(
                "uuid".to_owned(),
            )))
            .into()
    }
}

#[cfg(feature = "utoipa")]
impl<Tag: ?Sized> utoipa::ToSchema for Id<Tag> {}

#[cfg(feature = "schemars")]
impl<Tag: ?Sized> schemars::JsonSchema for Id<Tag> {
    fn is_referenceable() -> bool {
        false
    }

    fn schema_name() -> String {
        let full = core::any::type_name::<Tag>();
        let short = full.rsplit("::").next().unwrap_or("Id");
        format!("Id_{short}")
    }

    fn json_schema(_gen: &mut schemars::r#gen::SchemaGenerator) -> schemars::schema::Schema {
        let mut obj = schemars::schema::SchemaObject {
            instance_type: Some(schemars::schema::InstanceType::String.into()),
            format: Some("uuid".to_owned()),
            ..Default::default()
        };
        let _ = &mut obj;
        schemars::schema::Schema::Object(obj)
    }
}

/// Explicit entropy source for generating RFC 9562 UUIDv7 identifiers without ambient OS RNG in
/// pure `svrkit-core` (`SK-AR-02`).
pub trait IdGenerator: Send + Sync {
    /// Fills `out` with 10 random (or deterministically derived) bytes for UUIDv7 `rand_a`/`rand_b`.
    fn next_random_bytes(&self, out: &mut [u8; 10]);

    /// Builds an RFC 9562 UUIDv7 at explicit timestamp `now`.
    fn next_uuid_v7(&self, now: EpochMs) -> Uuid {
        let mut rand_bytes = [0_u8; 10];
        self.next_random_bytes(&mut rand_bytes);
        let millis = u64::try_from(now.as_millis().max(0)).unwrap_or(0);
        Builder::from_unix_timestamp_millis(millis, &rand_bytes).into_uuid()
    }

    /// Generates a strongly typed [`Id<Tag>`] backed by an RFC 9562 UUIDv7 at `now`.
    fn next_id<Tag>(&self, now: EpochMs) -> Id<Tag>
    where
        Self: Sized,
    {
        Id::from_uuid(self.next_uuid_v7(now))
    }
}

/// Zero-RNG deterministic [`IdGenerator`] for pure unit tests and reproducible state replay.
#[derive(Debug)]
pub struct DeterministicIdGenerator {
    seed: u64,
    counter: AtomicU64,
}

impl DeterministicIdGenerator {
    /// Creates a deterministic generator seeded with `seed` starting at counter `0`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self {
            seed,
            counter: AtomicU64::new(0),
        }
    }
}

impl Default for DeterministicIdGenerator {
    fn default() -> Self {
        Self::new(0x5356_524b_4954_0001)
    }
}

impl IdGenerator for DeterministicIdGenerator {
    fn next_random_bytes(&self, out: &mut [u8; 10]) {
        let seq = self.counter.fetch_add(1, AtomicOrdering::Relaxed);
        let digest = crate::crypto::sha256_slices(&[&self.seed.to_be_bytes(), &seq.to_be_bytes()]);
        out.copy_from_slice(digest.get(..10).unwrap_or(&[0_u8; 10]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BareNonSendTag(core::marker::PhantomData<*const ()>);
    type BareId = Id<BareNonSendTag>;

    fn assert_send_sync_copy<T: Copy + Send + Sync + 'static>() {}

    #[test]
    fn is_valid_token_enforces_strict_rfc9110_tchar() {
        for valid in ["a", "acct-42", "tok_1.2~3!#$%&'*+^`|"] {
            assert!(is_valid_token(valid), "expected valid token: `{valid}`");
        }
        for invalid in [
            "",
            " ",
            " leading",
            "trailing ",
            "two words",
            "😀",
            "https://id.example",
            "a:b",
            "a/b",
            "a=b",
            "a,b",
            "line\nbreak",
            "has\0nul",
            "del\u{007f}char",
        ] {
            assert!(
                !is_valid_token(invalid),
                "expected invalid RFC 9110 token: `{invalid:?}`"
            );
        }

        assert!(is_valid_visible_token("https://id.example:8443/v1"));
        assert!(!is_valid_visible_token("two words"));
        assert!(!is_valid_visible_token("😀"));
        assert!(!is_valid_visible_token(""));
    }

    #[test]
    fn symbol_id_enforces_tchar_and_bounds_without_trimming() {
        let sym = SymbolId::parse("order_v1-prod").expect("valid symbol");
        assert_eq!(sym.as_str(), "order_v1-prod");
        assert_eq!(serde_json::to_string(&sym).unwrap(), r#""order_v1-prod""#);
        assert_eq!(
            serde_json::from_str::<SymbolId>(r#""order_v1-prod""#).unwrap(),
            sym
        );

        assert_eq!(SymbolId::parse(""), Err(IdFormatError::Empty));
        assert_eq!(
            SymbolId::parse(" leading"),
            Err(IdFormatError::InvalidCharacter)
        );
        assert_eq!(
            SymbolId::parse("two words"),
            Err(IdFormatError::InvalidCharacter)
        );
        assert_eq!(
            SymbolId::parse(&"x".repeat(MAX_ID_LEN + 1)),
            Err(IdFormatError::TooLong {
                len: MAX_ID_LEN + 1,
                max: MAX_ID_LEN
            })
        );
        assert!(serde_json::from_str::<SymbolId>(r#"" padded ""#).is_err());
    }

    #[test]
    fn typed_uuid_id_is_copy_16_bytes_and_deterministic_v7_generator_works() {
        assert_send_sync_copy::<BareId>();
        assert_eq!(core::mem::size_of::<BareId>(), 16);

        let gen_a = DeterministicIdGenerator::new(42);
        let gen_b = DeterministicIdGenerator::new(42);
        let t1 = EpochMs::from_millis(1_700_000_000_000);
        let t2 = EpochMs::from_millis(1_700_000_001_000);

        let id1: BareId = gen_a.next_id(t1);
        let id1_repeat: BareId = gen_b.next_id(t1);
        let id2: BareId = gen_a.next_id(t2);

        assert_eq!(id1, id1_repeat);
        assert_ne!(id1, id2);
        assert_eq!(id1.as_uuid().get_version_num(), 7);
        assert!(id1 < id2, "UUIDv7 must sort chronologically by timestamp");

        let json = serde_json::to_string(&id1).unwrap();
        let parsed: BareId = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, id1);
        assert_eq!(BareId::parse(&id1.to_string()).unwrap(), id1);
        assert_eq!(BareId::parse(""), Err(IdFormatError::Empty));
        assert_eq!(BareId::parse("not-a-uuid"), Err(IdFormatError::InvalidUuid));
    }
}
