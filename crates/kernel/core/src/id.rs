//! Validated, string-backed strong typed identifiers (`TypedId<Tag>`) and [`crate::define_id_type!`].
//!
//! `TypedId<Tag>` imposes **no trait bounds on `Tag`**: any bare marker type (`struct OrderTag;`)
//! immediately supports `Clone`, `Eq`, `Ord`, `Hash`, `Debug`, `Display`, `Send`, `Sync`,
//! `FromStr`, `Serialize`, and validated `Deserialize`.

use core::borrow::Borrow;
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::marker::PhantomData;
use core::ops::Deref;
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Maximum UTF-8 byte length permitted for a validated [`TypedId`].
pub const MAX_ID_LEN: usize = 128;

/// Returns `true` when `value` is non-empty, has no leading/trailing whitespace, and contains no
/// Unicode control characters.
#[must_use]
pub fn is_valid_token(value: &str) -> bool {
    !value.is_empty() && value.trim() == value && !value.chars().any(char::is_control)
}

/// Validation error returned when parsing or deserializing a [`TypedId`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdFormatError {
    #[error("identifier must not be empty")]
    Empty,
    #[error("identifier length {len} exceeds maximum {max} bytes")]
    TooLong { len: usize, max: usize },
    #[error("identifier contains disallowed control characters")]
    ControlCharacter,
}

/// String-backed strong typed identifier with transparent JSON representation and
/// parse-on-deserialize validation.
///
/// # Examples
///
/// ```
/// use svrkit_core::{TypedId, define_id_type};
///
/// // Bare marker tag requires no extra trait bounds or derives:
/// struct BareTag;
/// type BareId = TypedId<BareTag>;
///
/// let id: BareId = serde_json::from_str(r#""  acct-42  ""#).expect("valid id");
/// assert_eq!(id.as_str(), "acct-42");
/// assert!(serde_json::from_str::<BareId>(r#""   ""#).is_err());
///
/// define_id_type!(pub OrderId, OrderTag);
/// let order = OrderId::parse("ord-100").expect("valid order id");
/// assert_eq!(serde_json::to_string(&order).expect("json"), r#""ord-100""#);
/// ```
pub struct TypedId<Tag: ?Sized> {
    value: String,
    _marker: PhantomData<fn() -> *const Tag>,
}

impl<Tag: ?Sized> TypedId<Tag> {
    fn validate_trimmed(trimmed: &str) -> Result<(), IdFormatError> {
        if trimmed.is_empty() {
            return Err(IdFormatError::Empty);
        }
        if trimmed.len() > MAX_ID_LEN {
            return Err(IdFormatError::TooLong {
                len: trimmed.len(),
                max: MAX_ID_LEN,
            });
        }
        if trimmed.chars().any(char::is_control) {
            return Err(IdFormatError::ControlCharacter);
        }
        Ok(())
    }

    /// Trims surrounding whitespace and validates that the identifier is non-empty,
    /// at most [`MAX_ID_LEN`] bytes, and contains no Unicode control characters.
    pub fn parse(raw: &str) -> Result<Self, IdFormatError> {
        let trimmed = raw.trim();
        Self::validate_trimmed(trimmed)?;
        Ok(Self {
            value: trimmed.to_owned(),
            _marker: PhantomData,
        })
    }

    /// Constructs a [`TypedId`] from a trusted internal string without re-validating in release
    /// builds (debug builds assert the same format invariants as [`TypedId::parse`]).
    ///
    /// Prefer [`TypedId::parse`] for any untrusted or boundary input.
    #[must_use]
    pub fn from_trusted(value: impl Into<String>) -> Self {
        let value = value.into();
        debug_assert!(
            Self::parse(&value).is_ok(),
            "TypedId::from_trusted received invalid identifier"
        );
        Self {
            value,
            _marker: PhantomData,
        }
    }

    /// Borrows the underlying identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.value
    }

    /// Consumes the wrapper and returns the inner `String`.
    #[must_use]
    pub fn into_inner(self) -> String {
        self.value
    }
}

impl<Tag: ?Sized> Clone for TypedId<Tag> {
    fn clone(&self) -> Self {
        Self {
            value: self.value.clone(),
            _marker: PhantomData,
        }
    }
}

impl<Tag: ?Sized> PartialEq for TypedId<Tag> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl<Tag: ?Sized> Eq for TypedId<Tag> {}

impl<Tag: ?Sized> PartialOrd for TypedId<Tag> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<Tag: ?Sized> Ord for TypedId<Tag> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.value.cmp(&other.value)
    }
}

impl<Tag: ?Sized> Hash for TypedId<Tag> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.value.hash(state);
    }
}

impl<Tag: ?Sized> fmt::Debug for TypedId<Tag> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let full = core::any::type_name::<Tag>();
        let short = full.rsplit("::").next().unwrap_or("TypedId");
        write!(f, "{short}({:?})", self.value)
    }
}

impl<Tag: ?Sized> fmt::Display for TypedId<Tag> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.value)
    }
}

impl<Tag: ?Sized> Deref for TypedId<Tag> {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl<Tag: ?Sized> AsRef<str> for TypedId<Tag> {
    fn as_ref(&self) -> &str {
        &self.value
    }
}

impl<Tag: ?Sized> Borrow<str> for TypedId<Tag> {
    fn borrow(&self) -> &str {
        &self.value
    }
}

impl<Tag: ?Sized> From<TypedId<Tag>> for String {
    fn from(id: TypedId<Tag>) -> Self {
        id.value
    }
}

impl<Tag: ?Sized> FromStr for TypedId<Tag> {
    type Err = IdFormatError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<Tag: ?Sized> TryFrom<&str> for TypedId<Tag> {
    type Error = IdFormatError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl<Tag: ?Sized> TryFrom<String> for TypedId<Tag> {
    type Error = IdFormatError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let trimmed = value.trim();
        Self::validate_trimmed(trimmed)?;
        let value = if trimmed.len() == value.len() {
            value
        } else {
            trimmed.to_owned()
        };
        Ok(Self {
            value,
            _marker: PhantomData,
        })
    }
}

impl<Tag: ?Sized> Serialize for TypedId<Tag> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.value)
    }
}

impl<'de, Tag: ?Sized> Deserialize<'de> for TypedId<Tag> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::try_from(raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "utoipa")]
impl<Tag: ?Sized> utoipa::PartialSchema for TypedId<Tag> {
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
impl<Tag: ?Sized> utoipa::ToSchema for TypedId<Tag> {}

#[cfg(feature = "schemars")]
impl<Tag: ?Sized> schemars::JsonSchema for TypedId<Tag> {
    fn is_referenceable() -> bool {
        false
    }

    fn schema_name() -> String {
        let full = core::any::type_name::<Tag>();
        let short = full.rsplit("::").next().unwrap_or("TypedId");
        format!("TypedId_{short}")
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

/// Defines one or more strong typed ID aliases backed by [`TypedId`] and zero-sized tag structs.
///
/// # Examples
///
/// ```
/// use svrkit_core::define_id_type;
///
/// define_id_type!(
///     /// Account identifier.
///     pub AccountId, AccountTag
/// );
/// define_id_type! {
///     pub WorkspaceId, WorkspaceTag;
///     pub SessionId, SessionTag;
/// }
///
/// let a = AccountId::parse("acc-1").expect("valid");
/// let w = WorkspaceId::parse("ws-1").expect("valid");
/// assert_eq!(a.as_str(), "acc-1");
/// assert_eq!(w.as_str(), "ws-1");
/// ```
#[macro_export]
macro_rules! define_id_type {
    ($(#[$meta:meta])* $vis:vis $name:ident, $tag:ident $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        $vis struct $tag;

        $(#[$meta])*
        $vis type $name = $crate::id::TypedId<$tag>;
    };
    ($($(#[$meta:meta])* $vis:vis $name:ident, $tag:ident);+ $(;)?) => {
        $(
            $crate::define_id_type!($(#[$meta])* $vis $name, $tag);
        )+
    };
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    // Bare marker with NO derives and NO trait impls, even !Send/!Sync phantom field.
    struct BareNonSendTag(core::marker::PhantomData<*const ()>);
    type BareId = TypedId<BareNonSendTag>;

    define_id_type!(
        /// Test user ID.
        pub UserId,
        UserTag
    );

    define_id_type! {
        pub TenantId, TenantTag;
        pub ItemId, ItemTag;
    }

    fn assert_send_sync<T: Send + Sync + 'static>() {}

    #[test]
    fn bare_tag_requires_zero_bounds_and_typed_id_remains_send_sync() {
        assert_send_sync::<BareId>();
        assert_send_sync::<UserId>();

        let a = BareId::parse("  bare-1 \t").unwrap();
        let b: BareId = "bare-1".parse().unwrap();
        assert_eq!(a, b);
        assert_eq!(a.clone(), b);
        assert_eq!(a.as_str(), "bare-1");
        assert_eq!(&*a, "bare-1");
        assert!(format!("{a:?}").contains("bare-1"));

        let mut set = HashSet::new();
        set.insert(a);
        assert!(set.contains("bare-1"));
    }

    #[test]
    fn parse_and_deserialize_enforce_all_invariants() {
        let valid_max = "x".repeat(MAX_ID_LEN);
        assert_eq!(
            UserId::parse(&valid_max).unwrap().as_str().len(),
            MAX_ID_LEN
        );
        // UTF-8 multi-byte length is bounded in bytes (32 * 4 = 128 bytes OK; 33 * 4 = 132 rejected).
        assert_eq!(UserId::parse(&"😀".repeat(32)).unwrap().as_str().len(), 128);
        assert_eq!(
            UserId::parse(&"😀".repeat(33)),
            Err(IdFormatError::TooLong {
                len: 132,
                max: MAX_ID_LEN,
            })
        );

        let too_long = "x".repeat(MAX_ID_LEN + 1);
        assert_eq!(
            UserId::parse(&too_long),
            Err(IdFormatError::TooLong {
                len: MAX_ID_LEN + 1,
                max: MAX_ID_LEN,
            })
        );
        assert_eq!(UserId::parse(""), Err(IdFormatError::Empty));
        assert_eq!(UserId::parse("   \t\n  "), Err(IdFormatError::Empty));
        assert_eq!(
            UserId::parse("usr\x001"),
            Err(IdFormatError::ControlCharacter)
        );
        assert_eq!(
            UserId::parse("usr\n1"),
            Err(IdFormatError::ControlCharacter)
        );
        assert_eq!(
            UserId::parse("usr\u{007f}1"),
            Err(IdFormatError::ControlCharacter)
        );

        // Deserialize must validate (no bypass!).
        assert_eq!(
            serde_json::from_str::<UserId>(r#""  u-42  ""#)
                .unwrap()
                .as_str(),
            "u-42"
        );
        assert!(serde_json::from_str::<UserId>(r#""""#).is_err());
        assert!(serde_json::from_str::<UserId>(r#""   ""#).is_err());
        assert!(serde_json::from_str::<UserId>(r#""bad\nid""#).is_err());
        let over_json = serde_json::to_string(&too_long).unwrap();
        assert!(serde_json::from_str::<UserId>(&over_json).is_err());

        // Multi-definition macro works cleanly.
        let t = TenantId::try_from("tenant-1").unwrap();
        let i = ItemId::try_from(String::from("item-1")).unwrap();
        assert_eq!(serde_json::to_string(&t).unwrap(), r#""tenant-1""#);
        assert_eq!(i.into_inner(), "item-1");
    }

    #[test]
    fn is_valid_token_enforces_non_empty_trimmed_and_no_control_chars() {
        for valid in ["a", "acct-42", "https://id.example", "two words", "😀"] {
            assert!(is_valid_token(valid), "expected valid token: `{valid}`");
        }
        for invalid in [
            "",
            " ",
            " leading",
            "trailing ",
            "\tindent",
            "line\nbreak",
            "has\0nul",
            "del\u{007f}char",
        ] {
            assert!(
                !is_valid_token(invalid),
                "expected invalid token: `{invalid:?}`"
            );
        }
    }
}
