#![forbid(unsafe_code)]
//! Config-first settings management, AST-level `${ENV}` interpolation, secret redaction,
//! secret-only `.env` policy guardrails, and aggregated startup validation.

mod env;
#[cfg(feature = "toml")]
mod loader;
mod pure;
mod template;

#[cfg(test)]
mod tests;

#[cfg(feature = "dotenv")]
pub use env::load_dotenv;
#[cfg(feature = "toml")]
pub(crate) use env::os_env_lookup;
pub use env::{
    expand_env_template_os, parse_bool_env, parse_optional_env, parse_optional_u64,
    parse_positive_u32, parse_required_env,
};
#[cfg(feature = "toml")]
pub use loader::{
    ConfigLoadError, ConfigSource, TomlConfigLoader, interpolate_toml_value, parse_toml_str,
    parse_toml_with_env, parse_toml_with_lookup, parse_toml_with_map, try_interpolate_toml_value,
};
pub use pure::{
    ConfigIssues, EnvError, RuntimeEnv, RuntimeEnvParseError, SecretTemplateError,
    parse_dotenv_entries, require_host_port, require_http_url, require_http_url_normalized,
    require_non_empty, require_non_empty_trimmed, validate_dotenv_allowlist,
    validate_secret_env_template,
};
pub use svrkit_core::secret::{Secret, SecretString, deserialize_optional_secret};
#[expect(
    deprecated,
    reason = "re-export deprecated TemplateError alias until 0.5"
)]
pub use template::{
    ConfigTemplateError, TemplateError, expand_env_template, try_expand_env_template,
};
