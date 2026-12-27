//! Pure scalar-aware [`serde::Deserializer`] over an interpolated TOML AST (`SK-AR-02`).
//!
//! String leaves that underwent `${...}` template expansion can be deserialized directly into
//! integer, floating-point, boolean, or `Option<T>` target fields (treating empty expanded strings
//! as `None`), while `String` and `SecretString` fields receive the exact expanded text verbatim
//! and uninterpolated TOML string literals retain strict TOML typing.

use std::fmt;

use serde::de::{
    self, DeserializeSeed, EnumAccess, IntoDeserializer, MapAccess, SeqAccess, VariantAccess,
    Visitor,
};

use crate::config::template::{ConfigTemplateError, try_expand_env_template};

/// Deserialization error emitted when projecting an interpolated TOML AST into a typed struct.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ConfigDeError {
    message: String,
}

impl de::Error for ConfigDeError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self {
            message: msg.to_string(),
        }
    }
}

/// Interpolated TOML AST preserving whether each string leaf originated from `${...}` expansion.
#[derive(Debug, Clone)]
pub(crate) enum ConfigValue {
    String { value: String, interpolated: bool },
    Integer(i64),
    Float(f64),
    Boolean(bool),
    Datetime(String),
    Array(Vec<Self>),
    Table(Vec<(String, Self)>),
}

impl ConfigValue {
    pub(crate) fn from_toml_and_interpolate<F>(
        value: toml::Value,
        lookup: &F,
    ) -> Result<Self, ConfigTemplateError>
    where
        F: Fn(&str) -> Result<Option<String>, ConfigTemplateError>,
    {
        match value {
            toml::Value::String(text) => {
                if contains_placeholder(&text) {
                    let expanded = try_expand_env_template(&text, lookup)?;
                    Ok(Self::String {
                        value: expanded,
                        interpolated: true,
                    })
                } else if text.contains('$') {
                    let expanded = try_expand_env_template(&text, lookup)?;
                    Ok(Self::String {
                        value: expanded,
                        interpolated: false,
                    })
                } else {
                    Ok(Self::String {
                        value: text,
                        interpolated: false,
                    })
                }
            }
            toml::Value::Integer(v) => Ok(Self::Integer(v)),
            toml::Value::Float(v) => Ok(Self::Float(v)),
            toml::Value::Boolean(v) => Ok(Self::Boolean(v)),
            toml::Value::Datetime(dt) => Ok(Self::Datetime(dt.to_string())),
            toml::Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(Self::from_toml_and_interpolate(item, lookup)?);
                }
                Ok(Self::Array(out))
            }
            toml::Value::Table(table) => {
                let mut out = Vec::with_capacity(table.len());
                for (k, v) in table {
                    out.push((k, Self::from_toml_and_interpolate(v, lookup)?));
                }
                Ok(Self::Table(out))
            }
        }
    }

    pub(crate) fn deserialize_into<T: de::DeserializeOwned>(self) -> Result<T, ConfigDeError> {
        T::deserialize(self)
    }
}

fn contains_placeholder(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'$') {
            match bytes.get(i + 1) {
                Some(&b'$') => {
                    i += 2;
                    continue;
                }
                Some(&b'{') => return true,
                _ => {}
            }
        }
        i += 1;
    }
    false
}

fn parse_interpolated_bool(raw: &str) -> Result<bool, ConfigDeError> {
    let trimmed = raw.trim();
    if trimmed == "1"
        || trimmed.eq_ignore_ascii_case("true")
        || trimmed.eq_ignore_ascii_case("yes")
        || trimmed.eq_ignore_ascii_case("on")
    {
        Ok(true)
    } else if trimmed == "0"
        || trimmed.eq_ignore_ascii_case("false")
        || trimmed.eq_ignore_ascii_case("no")
        || trimmed.eq_ignore_ascii_case("off")
    {
        Ok(false)
    } else {
        Err(de::Error::custom(
            "expected boolean (`true`/`false`/`1`/`0`/`yes`/`no`/`on`/`off`)",
        ))
    }
}

macro_rules! impl_deserialize_int {
    ($fn_name:ident, $visit_fn:ident, $ty:ty) => {
        fn $fn_name<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            match self {
                Self::Integer(v) => {
                    let converted = <$ty>::try_from(v).map_err(|_| {
                        de::Error::custom(concat!("integer out of range for ", stringify!($ty)))
                    })?;
                    visitor.$visit_fn(converted)
                }
                Self::String {
                    value,
                    interpolated: true,
                } => {
                    let parsed = value.trim().parse::<$ty>().map_err(|_| {
                        de::Error::custom(concat!(
                            "invalid ",
                            stringify!($ty),
                            " from interpolated environment value"
                        ))
                    })?;
                    visitor.$visit_fn(parsed)
                }
                other => other.deserialize_any(visitor),
            }
        }
    };
}

impl<'de> de::Deserializer<'de> for ConfigValue {
    type Error = ConfigDeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self {
            Self::String { value, .. } => visitor.visit_string(value),
            Self::Integer(v) => visitor.visit_i64(v),
            Self::Float(v) => visitor.visit_f64(v),
            Self::Boolean(v) => visitor.visit_bool(v),
            Self::Datetime(v) => visitor.visit_string(v),
            Self::Array(items) => visitor.visit_seq(ConfigSeqAccess {
                iter: items.into_iter(),
            }),
            Self::Table(entries) => visitor.visit_map(ConfigMapAccess {
                iter: entries.into_iter(),
                pending_value: None,
            }),
        }
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self {
            Self::Boolean(v) => visitor.visit_bool(v),
            Self::String {
                value,
                interpolated: true,
            } => visitor.visit_bool(parse_interpolated_bool(&value)?),
            other => other.deserialize_any(visitor),
        }
    }

    impl_deserialize_int!(deserialize_i8, visit_i8, i8);
    impl_deserialize_int!(deserialize_i16, visit_i16, i16);
    impl_deserialize_int!(deserialize_i32, visit_i32, i32);
    impl_deserialize_int!(deserialize_i64, visit_i64, i64);
    impl_deserialize_int!(deserialize_i128, visit_i128, i128);
    impl_deserialize_int!(deserialize_u8, visit_u8, u8);
    impl_deserialize_int!(deserialize_u16, visit_u16, u16);
    impl_deserialize_int!(deserialize_u32, visit_u32, u32);
    impl_deserialize_int!(deserialize_u64, visit_u64, u64);
    impl_deserialize_int!(deserialize_u128, visit_u128, u128);

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self {
            Self::Float(v) => visitor.visit_f64(v),
            Self::Integer(v) => visitor.visit_i64(v),
            Self::String {
                value,
                interpolated: true,
            } => {
                let parsed = value
                    .trim()
                    .parse::<f32>()
                    .map_err(|_| de::Error::custom("invalid f32 from interpolated value"))?;
                visitor.visit_f32(parsed)
            }
            other => other.deserialize_any(visitor),
        }
    }

    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self {
            Self::Float(v) => visitor.visit_f64(v),
            Self::Integer(v) => visitor.visit_i64(v),
            Self::String {
                value,
                interpolated: true,
            } => {
                let parsed = value
                    .trim()
                    .parse::<f64>()
                    .map_err(|_| de::Error::custom("invalid f64 from interpolated value"))?;
                visitor.visit_f64(parsed)
            }
            other => other.deserialize_any(visitor),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match &self {
            Self::String {
                value,
                interpolated: true,
            } if value.trim().is_empty() => visitor.visit_none(),
            _ => visitor.visit_some(self),
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match self {
            Self::String { value, .. } => visitor.visit_enum(value.into_deserializer()),
            Self::Table(entries) => {
                let mut iter = entries.into_iter();
                let Some((variant, val)) = iter.next() else {
                    return Err(de::Error::custom("expected table with enum variant key"));
                };
                if iter.next().is_some() {
                    return Err(de::Error::custom(
                        "expected table with a single enum variant key",
                    ));
                }
                visitor.visit_enum(ConfigEnumAccess {
                    variant,
                    value: val,
                })
            }
            other => other.deserialize_any(visitor),
        }
    }

    serde::forward_to_deserialize_any! {
        char str string bytes byte_buf unit unit_struct seq tuple
        tuple_struct map struct identifier ignored_any
    }
}

struct ConfigSeqAccess {
    iter: std::vec::IntoIter<ConfigValue>,
}

impl<'de> SeqAccess<'de> for ConfigSeqAccess {
    type Error = ConfigDeError;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        match self.iter.next() {
            Some(val) => seed.deserialize(val).map(Some),
            None => Ok(None),
        }
    }
}

struct ConfigMapAccess {
    iter: std::vec::IntoIter<(String, ConfigValue)>,
    pending_value: Option<ConfigValue>,
}

impl<'de> MapAccess<'de> for ConfigMapAccess {
    type Error = ConfigDeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        match self.iter.next() {
            Some((k, v)) => {
                self.pending_value = Some(v);
                seed.deserialize(k.into_deserializer()).map(Some)
            }
            None => Ok(None),
        }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let val = self
            .pending_value
            .take()
            .ok_or_else(|| de::Error::custom("missing map value"))?;
        seed.deserialize(val)
    }
}

struct ConfigEnumAccess {
    variant: String,
    value: ConfigValue,
}

impl<'de> EnumAccess<'de> for ConfigEnumAccess {
    type Error = ConfigDeError;
    type Variant = ConfigVariantAccess;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let key = seed.deserialize(self.variant.into_deserializer())?;
        Ok((key, ConfigVariantAccess { value: self.value }))
    }
}

struct ConfigVariantAccess {
    value: ConfigValue,
}

impl<'de> VariantAccess<'de> for ConfigVariantAccess {
    type Error = ConfigDeError;

    fn unit_variant(self) -> Result<(), Self::Error> {
        de::Deserialize::deserialize(self.value)
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, Self::Error> {
        seed.deserialize(self.value)
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        de::Deserializer::deserialize_seq(self.value, visitor)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        de::Deserializer::deserialize_map(self.value, visitor)
    }
}
