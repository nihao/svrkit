#![forbid(unsafe_code)]
//! Config-first settings management, AST-level `${ENV}` interpolation with scalar deserialization,
//! secret redaction, zero-mutation read-only `.env` merging, and aggregated startup validation.

#[cfg(feature = "toml")]
mod de;
mod env;
mod env_policy;
#[cfg(feature = "toml")]
mod loader;
mod template;
mod validation;

#[cfg(test)]
mod tests;

#[cfg(feature = "toml")]
pub use de::ConfigDeError;
#[cfg(feature = "toml")]
pub(crate) use env::os_env_lookup;
#[cfg(feature = "dotenv")]
pub use env::{DotenvLoadError, read_dotenv_default, read_dotenv_file};
pub use env::{
    parse_bool_env, parse_optional_env, parse_optional_u64, parse_positive_u32, parse_required_env,
};
pub use env_policy::{
    EnvError, RuntimeEnv, RuntimeEnvParseError, SecretTemplateError, parse_dotenv_entries,
    validate_dotenv_allowlist, validate_secret_env_template,
};
#[cfg(feature = "toml")]
pub use loader::{
    ConfigLoadError, ConfigSource, TomlConfigLoader, interpolate_toml_value, load_toml,
    load_toml_with_map, parse_toml_str, parse_toml_with_env, parse_toml_with_lookup,
    parse_toml_with_map, try_interpolate_toml_value,
};
pub use svrkit_core::secret::{Secret, SecretString, deserialize_optional_secret};
pub use template::{ConfigTemplateError, expand_env_template, try_expand_env_template};
pub use validation::{
    ConfigIssues, ConfigValidationError, ValidateConfig, require_host_port, require_http_url,
    require_http_url_normalized, require_non_empty, require_non_empty_trimmed,
    require_non_zero_duration_ms, require_optional_non_zero_duration_ms, require_positive_u32,
    require_positive_u64,
};
