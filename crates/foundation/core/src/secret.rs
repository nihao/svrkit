//! Redacted, zeroizing secret wrappers backed by `secrecy::SecretBox`.

use core::fmt;

use secrecy::SecretBox;
use secrecy::zeroize::Zeroize;
use serde::Deserialize;
use serde::de::DeserializeOwned;

pub use secrecy::ExposeSecret;

/// Wrapper for sensitive values backed by `secrecy::SecretBox` that redacts its contents in
/// [`fmt::Debug`] and zeroizes memory on drop.
///
/// Implements [`serde::Deserialize`] so secret fields can be hydrated directly from interpolated
/// configuration files, while intentionally omitting `serde::Serialize` so secrets cannot be
/// accidentally serialized into HTTP responses or structured telemetry.
///
/// ```compile_fail
/// use svrkit_core::SecretString;
///
/// fn assert_serialize<T: serde::Serialize>() {}
/// assert_serialize::<SecretString>();
/// ```
pub struct Secret<T: Zeroize>(SecretBox<T>);

impl<T: Zeroize> Secret<T> {
    /// Wraps a sensitive value in a zeroizing `secrecy::SecretBox`.
    #[must_use]
    pub fn new(value: T) -> Self {
        Self(SecretBox::new(Box::new(value)))
    }

    /// Exposes a reference to the wrapped value.
    #[must_use]
    pub fn expose(&self) -> &T {
        self.0.expose_secret()
    }
}

impl<T: Zeroize> ExposeSecret<T> for Secret<T> {
    fn expose_secret(&self) -> &T {
        self.expose()
    }
}

impl<T: Zeroize + Clone> Clone for Secret<T> {
    fn clone(&self) -> Self {
        Self(SecretBox::init_with(|| self.0.expose_secret().clone()))
    }
}

impl Secret<String> {
    /// Constructs a redacted [`SecretString`] from any string-like value.
    #[must_use]
    pub fn from_str_value(value: impl Into<String>) -> Self {
        Self::new(value.into())
    }

    /// Trims surrounding whitespace and returns `None` when empty or `Some(SecretString)`
    /// otherwise.
    #[must_use]
    pub fn optional(raw: impl AsRef<str>) -> Option<Self> {
        let trimmed = raw.as_ref().trim();
        (!trimmed.is_empty()).then(|| Self::new(trimmed.to_owned()))
    }

    /// Exposes the secret string slice.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.expose().as_str()
    }
}

impl From<String> for Secret<String> {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for Secret<String> {
    fn from(value: &str) -> Self {
        Self::new(value.to_owned())
    }
}

impl<T: Zeroize> From<SecretBox<T>> for Secret<T> {
    fn from(value: SecretBox<T>) -> Self {
        Self(value)
    }
}

impl<T: Zeroize> From<Secret<T>> for SecretBox<T> {
    fn from(value: Secret<T>) -> Self {
        value.0
    }
}

impl From<secrecy::SecretString> for Secret<String> {
    fn from(value: secrecy::SecretString) -> Self {
        Self::new(value.expose_secret().to_owned())
    }
}

impl From<Secret<String>> for secrecy::SecretString {
    fn from(value: Secret<String>) -> Self {
        Self::from(value.expose_secret().to_owned())
    }
}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"[REDACTED]\"")
    }
}

impl<'de, T> Deserialize<'de> for Secret<T>
where
    T: Zeroize + Clone + DeserializeOwned,
{
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        SecretBox::<T>::deserialize(deserializer).map(Self)
    }
}

/// Convenience alias for a redacted string secret.
pub type SecretString = Secret<String>;

/// Serde helper for optional secret fields (`#[serde(default, deserialize_with = "deserialize_optional_secret")]`).
///
/// Treats missing values and empty/whitespace-only strings (such as an unset `${SECRET_VAR}` in
/// `config/*.toml`) uniformly as `Ok(None)`.
pub fn deserialize_optional_secret<'de, D>(
    deserializer: D,
) -> Result<Option<SecretString>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(secret) = Option::<SecretString>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let raw = secret.expose_secret();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() == raw.len() {
        return Ok(Some(secret));
    }
    Ok(Some(SecretString::from_str_value(trimmed)))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    #[test]
    fn secret_redacts_debug_deserializes_and_supports_optional_empty_strings() {
        #[derive(Debug, Deserialize)]
        struct Cfg {
            api_key: SecretString,
            #[serde(default, deserialize_with = "deserialize_optional_secret")]
            optional_key: Option<SecretString>,
        }

        let populated: Cfg = serde_json::from_str(
            r#"{"api_key":"super-secret-token-123","optional_key":"  sk-opt-99  "}"#,
        )
        .unwrap();
        let debug = format!("{populated:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("super-secret-token-123"));
        assert!(!debug.contains("sk-opt-99"));
        assert_eq!(format!("{:?}", populated.api_key), "\"[REDACTED]\"");
        assert_eq!(populated.api_key.expose_secret(), "super-secret-token-123");
        assert_eq!(
            populated.optional_key.as_ref().unwrap().expose_secret(),
            "sk-opt-99"
        );

        let cloned = populated.api_key.clone();
        assert_eq!(cloned.expose_secret(), "super-secret-token-123");
        assert_eq!(format!("{cloned:?}"), "\"[REDACTED]\"");

        let exact_opt: Cfg =
            serde_json::from_str(r#"{"api_key":"k1","optional_key":"sk-exact"}"#).unwrap();
        assert_eq!(
            exact_opt.optional_key.as_ref().unwrap().expose_secret(),
            "sk-exact"
        );

        let blank_opt: Cfg =
            serde_json::from_str(r#"{"api_key":"k1","optional_key":"   "}"#).unwrap();
        assert!(blank_opt.optional_key.is_none());

        let null_opt: Cfg =
            serde_json::from_str(r#"{"api_key":"k1","optional_key":null}"#).unwrap();
        assert!(null_opt.optional_key.is_none());

        let missing_opt: Cfg = serde_json::from_str(r#"{"api_key":"k1"}"#).unwrap();
        assert!(missing_opt.optional_key.is_none());
    }

    #[test]
    fn generic_secret_zeroizes_on_drop_clones_and_deserializes() {
        struct TrackingSecret {
            bytes: Vec<u8>,
            zeroized: Arc<AtomicBool>,
        }

        impl Zeroize for TrackingSecret {
            fn zeroize(&mut self) {
                self.bytes.zeroize();
                self.zeroized.store(true, Ordering::SeqCst);
            }
        }

        let zeroized = Arc::new(AtomicBool::new(false));
        {
            let secret = Secret::new(TrackingSecret {
                bytes: b"top-secret-bytes".to_vec(),
                zeroized: Arc::clone(&zeroized),
            });
            assert_eq!(format!("{secret:?}"), "\"[REDACTED]\"");
            assert_eq!(secret.expose().bytes, b"top-secret-bytes");
            assert_eq!(
                ExposeSecret::expose_secret(&secret).bytes,
                b"top-secret-bytes"
            );
            assert!(!zeroized.load(Ordering::SeqCst));
        }
        assert!(zeroized.load(Ordering::SeqCst));

        let deserialized: Secret<Vec<u8>> = serde_json::from_str("[1, 2, 3]").unwrap();
        assert_eq!(format!("{deserialized:?}"), "\"[REDACTED]\"");
        assert_eq!(deserialized.expose().as_slice(), &[1, 2, 3]);
        assert_eq!(deserialized.clone().expose().as_slice(), &[1, 2, 3]);
    }

    #[test]
    fn secret_string_conversions_and_expose_secret_trait() {
        let from_str: SecretString = SecretString::from("slice-secret");
        assert_eq!(from_str.expose_secret(), "slice-secret");
        let via_trait: &String = ExposeSecret::expose_secret(&from_str);
        assert_eq!(via_trait, "slice-secret");

        let from_owned: SecretString = SecretString::from(String::from("owned-secret"));
        assert_eq!(from_owned.expose_secret(), "owned-secret");

        assert!(SecretString::optional("   ").is_none());
        assert_eq!(
            SecretString::optional("  trimmed  ")
                .unwrap()
                .expose_secret(),
            "trimmed"
        );

        let cfg_secret = SecretString::from_str_value("top-secret-token");
        let secrecy_str: secrecy::SecretString = cfg_secret.clone().into();
        assert_eq!(secrecy_str.expose_secret(), "top-secret-token");

        let roundtrip: SecretString = secrecy_str.into();
        assert_eq!(roundtrip.expose_secret(), "top-secret-token");
        assert_eq!(format!("{roundtrip:?}"), "\"[REDACTED]\"");

        let boxed: SecretBox<String> = cfg_secret.into();
        let back: Secret<String> = boxed.into();
        assert_eq!(back.expose_secret(), "top-secret-token");
    }
}
