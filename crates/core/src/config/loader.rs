//! AST-level TOML environment interpolation and layered configuration file loading.
//!
//! Parsing TOML into [`toml::Value`] *before* expanding `${...}` placeholders guarantees that
//! secret values containing quotes, newlines, or TOML control characters never alter document
//! structure or cause TOML injection.

use std::borrow::{Borrow, Cow};
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::hash::{BuildHasher, Hash};
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;

use super::de::{ConfigDeError, ConfigValue};
#[cfg(feature = "dotenv")]
use super::env::{merged_env_lookup, read_dotenv_default, read_dotenv_file};
use super::os_env_lookup;
use super::template::{ConfigTemplateError, try_expand_env_template};
use super::validation::{ConfigValidationError, ValidateConfig};

/// Origin of the raw TOML document resolved by [`TomlConfigLoader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigSource {
    /// Loaded from an explicit path (such as a `--config <path>` CLI argument).
    ExplicitPath(PathBuf),
    /// Loaded from a path specified by a configuration override environment variable.
    EnvOverridePath { var: String, path: PathBuf },
    /// Loaded from the default on-disk path (such as `config/server.toml`).
    DefaultPath(PathBuf),
    /// Loaded from the compile-time embedded baseline (`include_str!(...)`).
    Embedded { name: &'static str },
}

impl fmt::Display for ConfigSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExplicitPath(path) => write!(f, "file `{}`", path.display()),
            Self::EnvOverridePath { var, path } => {
                write!(f, "file `{}` (from ${var})", path.display())
            }
            Self::DefaultPath(path) => write!(f, "file `{}`", path.display()),
            Self::Embedded { name } => write!(f, "embedded `{name}`"),
        }
    }
}

/// Errors produced while resolving, parsing, interpolating, or deserializing TOML configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigLoadError {
    #[error("environment variable `{name}` contains non-unicode data")]
    InvalidOverrideEnvUnicode { name: String },
    #[error("failed to read configuration from {source_desc}: {source}")]
    ReadFile {
        source_desc: ConfigSource,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid TOML syntax in {source_desc}: {source}")]
    TomlSyntax {
        source_desc: ConfigSource,
        #[source]
        source: Box<toml::de::Error>,
    },
    #[error("environment interpolation failed in {source_desc}: {source}")]
    Interpolation {
        source_desc: ConfigSource,
        #[source]
        source: Box<ConfigTemplateError>,
    },
    #[error("invalid configuration schema in {source_desc}: {source}")]
    TomlSchema {
        source_desc: ConfigSource,
        #[source]
        source: ConfigDeError,
    },
    #[error(transparent)]
    Validation(#[from] ConfigValidationError),
    #[cfg(feature = "dotenv")]
    #[error("failed to load `.env` file: {0}")]
    Dotenv(#[from] crate::config::env::DotenvLoadError),
}

/// Parses a raw TOML string into `T` without environment variable interpolation.
pub fn parse_toml_str<T: DeserializeOwned>(raw: &str) -> Result<T, toml::de::Error> {
    toml::from_str(raw)
}

/// Recursively expands `${...}` placeholders across all string leaf nodes in a [`toml::Value`].
pub fn interpolate_toml_value<F>(
    value: &mut toml::Value,
    lookup: F,
) -> Result<(), ConfigTemplateError>
where
    F: Fn(&str) -> Option<String>,
{
    try_interpolate_toml_value(value, &|key| Ok(lookup(key)))
}

/// Fallible counterpart to [`interpolate_toml_value`] for lookups that may return [`ConfigTemplateError`].
pub fn try_interpolate_toml_value<F>(
    value: &mut toml::Value,
    lookup: &F,
) -> Result<(), ConfigTemplateError>
where
    F: Fn(&str) -> Result<Option<String>, ConfigTemplateError>,
{
    match value {
        toml::Value::String(text) => {
            if text.contains('$') {
                *text = try_expand_env_template(text, lookup)?;
            }
        }
        toml::Value::Array(items) => {
            for item in items {
                try_interpolate_toml_value(item, lookup)?;
            }
        }
        toml::Value::Table(table) => {
            for (_, entry) in table.iter_mut() {
                try_interpolate_toml_value(entry, lookup)?;
            }
        }
        toml::Value::Integer(_)
        | toml::Value::Float(_)
        | toml::Value::Boolean(_)
        | toml::Value::Datetime(_) => {}
    }
    Ok(())
}

/// Parses `raw_toml`, expands `${...}` string placeholders using `lookup`, and deserializes `T`.
pub fn parse_toml_with_lookup<T, F>(raw_toml: &str, lookup: F) -> Result<T, ConfigLoadError>
where
    T: DeserializeOwned,
    F: Fn(&str) -> Option<String>,
{
    parse_source_toml(
        ConfigSource::Embedded { name: "<inline>" },
        raw_toml,
        &|key| Ok(lookup(key)),
    )
}

/// Hermetic helper that parses `raw_toml` and expands `${...}` placeholders against `vars`.
pub fn parse_toml_with_map<T, K, V, S>(
    raw_toml: &str,
    vars: &HashMap<K, V, S>,
) -> Result<T, ConfigLoadError>
where
    T: DeserializeOwned,
    K: Borrow<str> + Eq + Hash,
    V: AsRef<str>,
    S: BuildHasher,
{
    parse_toml_with_lookup(raw_toml, |key| vars.get(key).map(|v| v.as_ref().to_owned()))
}

/// Parses `raw_toml`, expands `${...}` string placeholders against process environment variables,
/// and deserializes `T`.
pub fn parse_toml_with_env<T: DeserializeOwned>(raw_toml: &str) -> Result<T, ConfigLoadError> {
    parse_source_toml(
        ConfigSource::Embedded { name: "<inline>" },
        raw_toml,
        &os_env_lookup,
    )
}

fn parse_source_toml<T, F>(
    source_desc: ConfigSource,
    raw_toml: &str,
    lookup: &F,
) -> Result<T, ConfigLoadError>
where
    T: DeserializeOwned,
    F: Fn(&str) -> Result<Option<String>, ConfigTemplateError>,
{
    let ast: toml::Value =
        toml::from_str(raw_toml).map_err(|source| ConfigLoadError::TomlSyntax {
            source_desc: source_desc.clone(),
            source: Box::new(source),
        })?;
    let interpolated = ConfigValue::from_toml_and_interpolate(ast, lookup).map_err(|source| {
        ConfigLoadError::Interpolation {
            source_desc: source_desc.clone(),
            source: Box::new(source),
        }
    })?;
    interpolated
        .deserialize_into()
        .map_err(|source| ConfigLoadError::TomlSchema {
            source_desc,
            source,
        })
}

/// One-line configuration loader: resolves TOML (`APP_CONFIG` env override -> `default_path` ->
/// `embedded_toml`), merges optional `.env` in read-only memory without mutating process
/// environment variables (when the `dotenv` feature is active; precedence: OS Env > `.env` > TOML
/// default), expands `${...}` placeholders with scalar coercion, deserializes `T`, and runs
/// [`ValidateConfig::validate_all`].
pub fn load_toml<T>(
    default_path: impl AsRef<Path>,
    embedded_toml: &str,
) -> Result<T, ConfigLoadError>
where
    T: DeserializeOwned + ValidateConfig,
{
    let loader = TomlConfigLoader::new("embedded.toml", embedded_toml)
        .with_default_path(default_path.as_ref())
        .with_env_override_var("APP_CONFIG");
    #[cfg(feature = "dotenv")]
    {
        loader.load_validated_with_dotenv()
    }
    #[cfg(not(feature = "dotenv"))]
    {
        loader.load_validated()
    }
}

/// Hermetic one-line configuration loader for tests: parses `raw_toml` against `vars`,
/// deserializes `T` with scalar-aware interpolation, and runs [`ValidateConfig::validate_all`].
pub fn load_toml_with_map<T, K, V, S>(
    raw_toml: &str,
    vars: &HashMap<K, V, S>,
) -> Result<T, ConfigLoadError>
where
    T: DeserializeOwned + ValidateConfig,
    K: Borrow<str> + Eq + Hash,
    V: AsRef<str>,
    S: BuildHasher,
{
    let cfg: T = parse_toml_with_map(raw_toml, vars)?;
    cfg.validate_all()?;
    Ok(cfg)
}

/// Declarative loader implementing the config-first resolution hierarchy:
///
/// 1. Explicit path (`with_explicit_path`, e.g. CLI `--config <path>`) — fails closed if unreadable.
/// 2. Environment path override (`with_env_override_var`, e.g. `APP_CONFIG`) — fails closed if set
///    and unreadable.
/// 3. Default on-disk path (`with_default_path`, e.g. `config/server.toml`) when present on disk.
/// 4. Compile-time embedded baseline (`include_str!(...)`) for standalone binaries and tests.
///
/// Once the raw TOML document is selected, `${...}` placeholders are expanded at the AST level
/// before deserializing into the strongly-typed application config struct.
#[derive(Debug, Clone)]
pub struct TomlConfigLoader<'a> {
    embedded_name: &'static str,
    embedded_toml: &'a str,
    default_path: Option<PathBuf>,
    env_override_var: Option<String>,
    explicit_path: Option<PathBuf>,
    #[cfg(feature = "dotenv")]
    dotenv_path: Option<PathBuf>,
}

impl<'a> TomlConfigLoader<'a> {
    /// Creates a loader backed by a compile-time embedded TOML baseline.
    #[must_use]
    pub const fn new(embedded_name: &'static str, embedded_toml: &'a str) -> Self {
        Self {
            embedded_name,
            embedded_toml,
            default_path: None,
            env_override_var: None,
            explicit_path: None,
            #[cfg(feature = "dotenv")]
            dotenv_path: None,
        }
    }

    /// Sets the conventional on-disk config path checked when no explicit or env override path is
    /// given (for example, `"config/server.toml"`).
    #[must_use]
    pub fn with_default_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.default_path = Some(path.into());
        self
    }

    /// Sets an environment variable name (for example, `"APP_CONFIG"`) that can point to an
    /// external TOML file at runtime.
    #[must_use]
    pub fn with_env_override_var(mut self, var: impl Into<String>) -> Self {
        self.env_override_var = Some(var.into());
        self
    }

    /// Sets an optional highest-priority file path (such as a CLI `--config <path>` flag).
    #[must_use]
    pub fn with_explicit_path(mut self, path: Option<&Path>) -> Self {
        self.explicit_path = path.map(Path::to_path_buf);
        self
    }

    /// Sets an explicit `.env` file path for read-only in-memory credential merging (without
    /// mutating process environment variables).
    #[cfg(feature = "dotenv")]
    #[must_use]
    pub fn with_dotenv_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.dotenv_path = Some(path.into());
        self
    }

    /// Resolves the TOML source and expands `${...}` placeholders using a custom fallible lookup.
    pub fn try_load_with_lookup<T, F>(
        &self,
        lookup: &F,
    ) -> Result<(T, ConfigSource), ConfigLoadError>
    where
        T: DeserializeOwned,
        F: Fn(&str) -> Result<Option<String>, ConfigTemplateError>,
    {
        let (source_desc, raw_toml) = self.resolve_raw_toml(lookup, true)?;
        let parsed = parse_source_toml(source_desc.clone(), &raw_toml, lookup)?;
        Ok((parsed, source_desc))
    }

    /// Resolves the TOML source and expands `${...}` placeholders against an explicit map.
    ///
    /// Note: ignores `default_path` on disk unless `explicit_path` or `env_override_var` (inside
    /// `vars`) is set, keeping unit and integration tests hermetic regardless of working directory.
    pub fn load_with_map<T, K, V, S>(&self, vars: &HashMap<K, V, S>) -> Result<T, ConfigLoadError>
    where
        T: DeserializeOwned,
        K: Borrow<str> + Eq + Hash,
        V: AsRef<str>,
        S: BuildHasher,
    {
        let lookup = |key: &str| Ok(vars.get(key).map(|v| v.as_ref().to_owned()));
        let (source_desc, raw_toml) = self.resolve_raw_toml(&lookup, false)?;
        parse_source_toml(source_desc, &raw_toml, &lookup)
    }

    /// Loads configuration using process environment variables, returning both the typed config
    /// and the resolved [`ConfigSource`].
    pub fn load_with_source<T: DeserializeOwned>(
        &self,
    ) -> Result<(T, ConfigSource), ConfigLoadError> {
        self.try_load_with_lookup(&os_env_lookup)
    }

    /// Loads configuration using process environment variables.
    pub fn load_from_env<T: DeserializeOwned>(&self) -> Result<T, ConfigLoadError> {
        self.load_with_source().map(|(cfg, _)| cfg)
    }

    /// Loads and validates configuration using process environment variables.
    pub fn load_validated<T: DeserializeOwned + ValidateConfig>(
        &self,
    ) -> Result<T, ConfigLoadError> {
        let cfg: T = self.load_from_env()?;
        cfg.validate_all()?;
        Ok(cfg)
    }

    /// Reads optional `.env` credentials into an in-memory read-only lookup table (precedence:
    /// OS Env > `.env` > TOML defaults, **zero** `setenv` mutation) and resolves + interpolates
    /// the TOML config.
    ///
    /// Missing `.env` is ignored; malformed or unreadable `.env` fails closed with
    /// [`ConfigLoadError::Dotenv`].
    #[cfg(feature = "dotenv")]
    pub fn load_with_dotenv<T: DeserializeOwned>(&self) -> Result<T, ConfigLoadError> {
        let dotenv_map = match &self.dotenv_path {
            Some(path) => read_dotenv_file(path)?,
            None => read_dotenv_default()?,
        };
        let lookup = |key: &str| merged_env_lookup(dotenv_map.as_ref(), key);
        self.try_load_with_lookup(&lookup).map(|(cfg, _)| cfg)
    }

    /// Reads optional `.env` credentials in read-only memory, loads the TOML config, and runs
    /// [`ValidateConfig::validate_all`].
    #[cfg(feature = "dotenv")]
    pub fn load_validated_with_dotenv<T: DeserializeOwned + ValidateConfig>(
        &self,
    ) -> Result<T, ConfigLoadError> {
        let cfg: T = self.load_with_dotenv()?;
        cfg.validate_all()?;
        Ok(cfg)
    }

    fn resolve_raw_toml<F>(
        &self,
        lookup: &F,
        allow_default_path: bool,
    ) -> Result<(ConfigSource, Cow<'a, str>), ConfigLoadError>
    where
        F: Fn(&str) -> Result<Option<String>, ConfigTemplateError>,
    {
        if let Some(ref path) = self.explicit_path {
            let source_desc = ConfigSource::ExplicitPath(path.clone());
            let raw = fs::read_to_string(path).map_err(|source| ConfigLoadError::ReadFile {
                source_desc: source_desc.clone(),
                source,
            })?;
            return Ok((source_desc, Cow::Owned(raw)));
        }

        if let Some(ref var) = self.env_override_var {
            let maybe_val = lookup(var).map_err(|err| match err {
                ConfigTemplateError::NonUnicodeEnv { name } => {
                    ConfigLoadError::InvalidOverrideEnvUnicode { name }
                }
                other => ConfigLoadError::Interpolation {
                    source_desc: ConfigSource::Embedded {
                        name: self.embedded_name,
                    },
                    source: Box::new(other),
                },
            })?;
            if let Some(trimmed) = maybe_val
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
            {
                let path = PathBuf::from(trimmed);
                let source_desc = ConfigSource::EnvOverridePath {
                    var: var.clone(),
                    path: path.clone(),
                };
                let raw =
                    fs::read_to_string(&path).map_err(|source| ConfigLoadError::ReadFile {
                        source_desc: source_desc.clone(),
                        source,
                    })?;
                return Ok((source_desc, Cow::Owned(raw)));
            }
        }

        if allow_default_path
            && let Some(ref default_path) = self.default_path
            && default_path.is_file()
        {
            let source_desc = ConfigSource::DefaultPath(default_path.clone());
            let raw =
                fs::read_to_string(default_path).map_err(|source| ConfigLoadError::ReadFile {
                    source_desc: source_desc.clone(),
                    source,
                })?;
            return Ok((source_desc, Cow::Owned(raw)));
        }

        Ok((
            ConfigSource::Embedded {
                name: self.embedded_name,
            },
            Cow::Borrowed(self.embedded_toml),
        ))
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use crate::config::RuntimeEnv;
    use crate::{SecretString, deserialize_optional_secret};

    use super::*;

    const SAMPLE_SERVER_TOML: &str = r#"
[runtime]
env = "${APP_ENV:-development}"
log_filter = "${RUST_LOG:-info,app=debug}"

[http]
bind_addr = "${BIND_ADDR:-127.0.0.1:8080}"
max_conns = 128

[auth]
hmac_secret = "${AUTH_HMAC_SECRET}"

[llm]
base_url = "${LLM_BASE_URL:-https://api.openai.com/v1}"
api_key = "${LLM_API_KEY}"
"#;

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SampleConfig {
        runtime: SampleRuntime,
        http: SampleHttp,
        auth: SampleAuth,
        llm: SampleLlm,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SampleRuntime {
        env: RuntimeEnv,
        log_filter: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SampleHttp {
        bind_addr: String,
        max_conns: u32,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SampleAuth {
        #[serde(default, deserialize_with = "deserialize_optional_secret")]
        hmac_secret: Option<SecretString>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SampleLlm {
        base_url: String,
        #[serde(default, deserialize_with = "deserialize_optional_secret")]
        api_key: Option<SecretString>,
    }

    #[test]
    fn ast_interpolation_handles_quotes_newlines_and_optional_secrets_safely() {
        let vars = HashMap::from([
            ("APP_ENV", "production"),
            ("AUTH_HMAC_SECRET", "line1\n\"quoted\"\\slash${RAW}"),
            ("LLM_API_KEY", "   "),
        ]);

        let loader = TomlConfigLoader::new("config/server.toml", SAMPLE_SERVER_TOML)
            .with_default_path("nonexistent/server.toml")
            .with_env_override_var("APP_CONFIG");

        let cfg: SampleConfig = loader.load_with_map(&vars).unwrap();
        assert_eq!(cfg.runtime.env, RuntimeEnv::Production);
        assert!(cfg.runtime.env.is_production());
        assert_eq!(cfg.runtime.log_filter, "info,app=debug");
        assert_eq!(cfg.http.bind_addr, "127.0.0.1:8080");
        assert_eq!(cfg.http.max_conns, 128);
        assert_eq!(
            cfg.auth.hmac_secret.as_ref().unwrap().expose_secret(),
            "line1\n\"quoted\"\\slash${RAW}"
        );
        assert_eq!(cfg.llm.base_url, "https://api.openai.com/v1");
        assert!(cfg.llm.api_key.is_none());

        let dbg_text = format!("{cfg:?}");
        assert!(dbg_text.contains("[REDACTED]"));
        assert!(!dbg_text.contains("quoted"));
    }

    #[test]
    fn loader_precedence_explicit_beats_env_override_beats_default_beats_embedded() {
        let unique = format!(
            "svrkit_cfg_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        fs::create_dir_all(&dir).unwrap();

        let default_file = dir.join("default.toml");
        let env_file = dir.join("env_override.toml");
        let explicit_file = dir.join("explicit.toml");

        fs::write(
            &default_file,
            SAMPLE_SERVER_TOML.replace("127.0.0.1:8080", "127.0.0.1:8001"),
        )
        .unwrap();
        fs::write(
            &env_file,
            SAMPLE_SERVER_TOML.replace("127.0.0.1:8080", "127.0.0.1:8002"),
        )
        .unwrap();
        fs::write(
            &explicit_file,
            SAMPLE_SERVER_TOML.replace("127.0.0.1:8080", "127.0.0.1:8003"),
        )
        .unwrap();

        // 1. Embedded fallback when default file does not exist
        let missing_default = dir.join("absent.toml");
        let (c_emb, s_emb): (SampleConfig, _) =
            TomlConfigLoader::new("config/server.toml", SAMPLE_SERVER_TOML)
                .with_default_path(&missing_default)
                .try_load_with_lookup(&|_| Ok(None))
                .unwrap();
        assert_eq!(c_emb.http.bind_addr, "127.0.0.1:8080");
        assert_eq!(
            s_emb,
            ConfigSource::Embedded {
                name: "config/server.toml"
            }
        );

        // 2. Default file on disk beats embedded
        let (c_def, s_def): (SampleConfig, _) =
            TomlConfigLoader::new("config/server.toml", SAMPLE_SERVER_TOML)
                .with_default_path(&default_file)
                .try_load_with_lookup(&|_| Ok(None))
                .unwrap();
        assert_eq!(c_def.http.bind_addr, "127.0.0.1:8001");
        assert_eq!(s_def, ConfigSource::DefaultPath(default_file.clone()));

        // 3. Env override var beats default file
        let env_path_str = env_file.to_str().unwrap().to_owned();
        let (c_env, s_env): (SampleConfig, _) =
            TomlConfigLoader::new("config/server.toml", SAMPLE_SERVER_TOML)
                .with_default_path(&default_file)
                .with_env_override_var("APP_CONFIG")
                .try_load_with_lookup(&|k| Ok((k == "APP_CONFIG").then(|| env_path_str.clone())))
                .unwrap();
        assert_eq!(c_env.http.bind_addr, "127.0.0.1:8002");
        assert_eq!(
            s_env,
            ConfigSource::EnvOverridePath {
                var: "APP_CONFIG".into(),
                path: env_file.clone(),
            }
        );

        // 4. Explicit CLI path beats env override var
        let (c_exp, s_exp): (SampleConfig, _) =
            TomlConfigLoader::new("config/server.toml", SAMPLE_SERVER_TOML)
                .with_default_path(&default_file)
                .with_env_override_var("APP_CONFIG")
                .with_explicit_path(Some(&explicit_file))
                .try_load_with_lookup(&|k| Ok((k == "APP_CONFIG").then(|| env_path_str.clone())))
                .unwrap();
        assert_eq!(c_exp.http.bind_addr, "127.0.0.1:8003");
        assert_eq!(s_exp, ConfigSource::ExplicitPath(explicit_file));

        // 5. Missing explicit or env override path fails closed
        let missing_explicit = dir.join("missing_explicit.toml");
        let read_err = TomlConfigLoader::new("config/server.toml", SAMPLE_SERVER_TOML)
            .with_explicit_path(Some(&missing_explicit))
            .load_from_env::<SampleConfig>()
            .unwrap_err();
        assert!(matches!(read_err, ConfigLoadError::ReadFile { .. }));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reports_syntax_interpolation_and_schema_errors_with_source_context() {
        let syntax_err =
            parse_toml_with_map::<SampleConfig, &str, &str, _>("[broken", &HashMap::new())
                .unwrap_err();
        assert!(matches!(syntax_err, ConfigLoadError::TomlSyntax { .. }));

        let interp_err = parse_toml_with_map::<SampleConfig, &str, &str, _>(
            &SAMPLE_SERVER_TOML.replace("${AUTH_HMAC_SECRET}", "${AUTH_HMAC_SECRET:?required}"),
            &HashMap::new(),
        )
        .unwrap_err();
        assert!(matches!(interp_err, ConfigLoadError::Interpolation { .. }));

        let schema_err = parse_toml_with_map::<SampleConfig, &str, &str, _>(
            SAMPLE_SERVER_TOML,
            &HashMap::from([("APP_ENV", "staging-typo")]),
        )
        .unwrap_err();
        assert!(matches!(schema_err, ConfigLoadError::TomlSchema { .. }));
    }
}
