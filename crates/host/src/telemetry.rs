//! Explicit, idempotent process-global telemetry and TLS provider initialization helpers.
//!
//! Per `svrkit` architecture rules, library code **never** installs a global `tracing`
//! subscriber or global `rustls::crypto::CryptoProvider` implicitly. Application composition
//! roots (`fn main`) invoke [`try_init_tracing`] and [`ensure_rustls_ring_provider`] explicitly
//! when desired.

use svrkit_config::{RuntimeEnv, RuntimeEnvParseError};

/// Default tracing filter directive used when neither an explicit filter nor `RUST_LOG` is set.
pub const DEFAULT_LOG_FILTER: &str = "info";

/// Log formatting mode derived from [`RuntimeEnv`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogFormat {
    /// Human-readable compact output used in [`RuntimeEnv::Development`] and [`RuntimeEnv::Test`].
    Compact,
    /// Structured JSON output used in [`RuntimeEnv::Production`].
    Json,
}

/// Pure decision mapping [`RuntimeEnv`] to its default [`LogFormat`].
///
/// - [`RuntimeEnv::Production`] -> [`LogFormat::Json`]
/// - [`RuntimeEnv::Development`] | [`RuntimeEnv::Test`] -> [`LogFormat::Compact`]
#[must_use]
pub const fn log_format_for_env(env: RuntimeEnv) -> LogFormat {
    match env {
        RuntimeEnv::Production => LogFormat::Json,
        RuntimeEnv::Development | RuntimeEnv::Test => LogFormat::Compact,
    }
}

/// Parses an optional raw environment value into [`RuntimeEnv`], defaulting to
/// [`RuntimeEnv::Development`] when absent or blank.
pub fn parse_runtime_env_or_default(raw: Option<&str>) -> Result<RuntimeEnv, RuntimeEnvParseError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(RuntimeEnv::Development),
        Some(value) => value.parse::<RuntimeEnv>(),
    }
}

/// Configuration for [`try_init_tracing`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TracingConfig {
    pub env: RuntimeEnv,
    /// Optional explicit filter directive (e.g. `"info,my_service=debug"`).
    /// When `None`, [`try_init_tracing`] reads `RUST_LOG` and falls back to `default_filter`.
    pub filter: Option<String>,
    /// Fallback filter directive when neither `filter` nor `RUST_LOG` is present.
    pub default_filter: String,
    /// Optional explicit format override; defaults to [`log_format_for_env`].
    pub format: Option<LogFormat>,
}

impl Default for TracingConfig {
    fn default() -> Self {
        Self::new(RuntimeEnv::Development)
    }
}

impl TracingConfig {
    /// Creates a [`TracingConfig`] driven by `env` (`Development`/`Test` -> compact,
    /// `Production` -> JSON).
    #[must_use]
    pub fn new(env: RuntimeEnv) -> Self {
        Self {
            env,
            filter: None,
            default_filter: DEFAULT_LOG_FILTER.to_owned(),
            format: None,
        }
    }

    /// Reads `env_var` (for example `"APP_ENV"` or `"RUNTIME_ENV"`) to resolve [`RuntimeEnv`],
    /// defaulting to [`RuntimeEnv::Development`] when unset or blank.
    pub fn from_runtime_env_var(env_var: &str) -> Result<Self, RuntimeEnvParseError> {
        let raw = std::env::var(env_var).ok();
        let env = parse_runtime_env_or_default(raw.as_deref())?;
        Ok(Self::new(env))
    }

    /// Sets an explicit `EnvFilter` directive, taking precedence over `RUST_LOG`.
    #[must_use]
    pub fn with_filter(mut self, directive: impl Into<String>) -> Self {
        self.filter = Some(directive.into());
        self
    }

    /// Overrides the fallback filter directive used when neither `filter` nor `RUST_LOG` is set.
    #[must_use]
    pub fn with_default_filter(mut self, directive: impl Into<String>) -> Self {
        self.default_filter = directive.into();
        self
    }

    /// Explicitly overrides the [`LogFormat`] instead of deriving it from `self.env`.
    #[must_use]
    pub const fn with_format(mut self, format: LogFormat) -> Self {
        self.format = Some(format);
        self
    }

    /// Resolves the effective [`LogFormat`] for this configuration.
    #[must_use]
    pub const fn resolved_format(&self) -> LogFormat {
        match self.format {
            Some(fmt) => fmt,
            None => log_format_for_env(self.env),
        }
    }
}

/// Idempotent outcome returned by [`try_init_tracing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TracingInitOutcome {
    /// This call installed the global default `tracing` subscriber using `format`.
    Installed { format: LogFormat },
    /// A global default `tracing` subscriber was already installed and was left untouched.
    AlreadyInstalled,
}

/// Errors returned by [`try_init_tracing`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TracingInitError {
    #[error("invalid tracing filter directive `{directive}`: {reason}")]
    InvalidFilter { directive: String, reason: String },
}

/// Outcome returned by [`ensure_rustls_ring_provider`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustlsProviderStatus {
    /// This call installed the `rustls` Ring default `CryptoProvider`.
    InstalledRing,
    /// The `rustls` Ring default `CryptoProvider` was already installed.
    AlreadyInstalledRing,
    /// A different `rustls::crypto::CryptoProvider` was already installed and was left untouched;
    /// Ring was **not** installed.
    AlreadyInstalledOther,
}

impl RustlsProviderStatus {
    /// Returns `true` iff the active process-default provider is the `rustls` Ring default
    /// provider.
    #[must_use]
    pub const fn is_ring_active(self) -> bool {
        matches!(self, Self::InstalledRing | Self::AlreadyInstalledRing)
    }
}

#[cfg(feature = "telemetry-tracing")]
fn build_env_filter(
    config: &TracingConfig,
) -> Result<tracing_subscriber::EnvFilter, TracingInitError> {
    let explicit = config
        .filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let raw_env = if explicit.is_none() {
        std::env::var("RUST_LOG")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    } else {
        None
    };

    let directive = explicit
        .or(raw_env.as_deref())
        .unwrap_or(config.default_filter.as_str());

    tracing_subscriber::EnvFilter::try_new(directive).map_err(|err| {
        TracingInitError::InvalidFilter {
            directive: directive.to_owned(),
            reason: err.to_string(),
        }
    })
}

/// Explicitly and idempotently initializes the process-global `tracing` subscriber according to
/// `config` (`RuntimeEnv::Development`/`Test` -> compact format, `RuntimeEnv::Production` -> JSON).
///
/// - Intended to be called **only** by application binary composition roots (`fn main`).
/// - Returns [`TracingInitOutcome::AlreadyInstalled`] without panicking when another subscriber
///   has already been registered.
#[cfg(feature = "telemetry-tracing")]
pub fn try_init_tracing(config: &TracingConfig) -> Result<TracingInitOutcome, TracingInitError> {
    let filter = build_env_filter(config)?;
    let format = config.resolved_format();

    let install_result = match format {
        LogFormat::Compact => {
            let subscriber = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .compact()
                .finish();
            tracing::subscriber::set_global_default(subscriber)
        }
        LogFormat::Json => {
            let subscriber = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .json()
                .with_current_span(true)
                .with_span_list(false)
                .finish();
            tracing::subscriber::set_global_default(subscriber)
        }
    };

    match install_result {
        Ok(()) => Ok(TracingInitOutcome::Installed { format }),
        Err(_) => Ok(TracingInitOutcome::AlreadyInstalled),
    }
}

/// Convenience wrapper for [`try_init_tracing`] accepting a [`RuntimeEnv`] and optional filter
/// directive.
#[cfg(feature = "telemetry-tracing")]
pub fn try_init_tracing_for_env(
    env: RuntimeEnv,
    filter: Option<&str>,
) -> Result<TracingInitOutcome, TracingInitError> {
    let mut cfg = TracingConfig::new(env);
    if let Some(directive) = filter {
        cfg = cfg.with_filter(directive);
    }
    try_init_tracing(&cfg)
}

#[cfg(feature = "rustls-ring")]
fn ring_default_provider() -> rustls::crypto::CryptoProvider {
    #[expect(
        deprecated,
        reason = "ring provider is explicitly selected for portable cmake-free TLS when requested by the application root"
    )]
    rustls::crypto::ring::default_provider()
}

#[cfg(feature = "rustls-ring")]
fn is_ring_default_provider(installed: &rustls::crypto::CryptoProvider) -> bool {
    let expected = ring_default_provider();
    installed.cipher_suites == expected.cipher_suites
        && installed.kx_groups.len() == expected.kx_groups.len()
        && installed
            .kx_groups
            .iter()
            .map(|group| group.name())
            .eq(expected.kx_groups.iter().map(|group| group.name()))
        && format!("{:?}", installed.secure_random) == format!("{:?}", expected.secure_random)
        && format!("{:?}", installed.key_provider) == format!("{:?}", expected.key_provider)
        && format!("{installed:?}") == format!("{expected:?}")
}

/// Returns `true` iff the currently installed process-default [`rustls::crypto::CryptoProvider`] matches
/// `rustls::crypto::ring::default_provider()`.
#[cfg(feature = "rustls-ring")]
#[must_use]
pub fn is_rustls_ring_provider_installed() -> bool {
    rustls::crypto::CryptoProvider::get_default()
        .is_some_and(|provider| is_ring_default_provider(provider))
}

/// Explicitly and idempotently installs the `rustls` Ring default `CryptoProvider` as the
/// process-global default.
///
/// - Intended to be called **only** by application binary composition roots (`fn main`).
/// - If no default provider is installed, installs Ring and returns
///   [`RustlsProviderStatus::InstalledRing`].
/// - If Ring is already installed, returns [`RustlsProviderStatus::AlreadyInstalledRing`].
/// - If a **different** provider is already installed, leaves it untouched and returns
///   [`RustlsProviderStatus::AlreadyInstalledOther`] rather than falsely claiming Ring was
///   installed.
#[cfg(feature = "rustls-ring")]
#[must_use]
pub fn ensure_rustls_ring_provider() -> RustlsProviderStatus {
    if let Some(existing) = rustls::crypto::CryptoProvider::get_default() {
        return if is_ring_default_provider(existing) {
            RustlsProviderStatus::AlreadyInstalledRing
        } else {
            RustlsProviderStatus::AlreadyInstalledOther
        };
    }

    match ring_default_provider().install_default() {
        Ok(()) => RustlsProviderStatus::InstalledRing,
        Err(_) => match rustls::crypto::CryptoProvider::get_default() {
            Some(existing) if is_ring_default_provider(existing) => {
                RustlsProviderStatus::AlreadyInstalledRing
            }
            _ => RustlsProviderStatus::AlreadyInstalledOther,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_format_and_runtime_env_parsing_decisions_are_pure_and_deterministic() {
        assert_eq!(
            log_format_for_env(RuntimeEnv::Development),
            LogFormat::Compact
        );
        assert_eq!(log_format_for_env(RuntimeEnv::Test), LogFormat::Compact);
        assert_eq!(log_format_for_env(RuntimeEnv::Production), LogFormat::Json);

        assert_eq!(
            parse_runtime_env_or_default(None).expect("default dev"),
            RuntimeEnv::Development
        );
        assert_eq!(
            parse_runtime_env_or_default(Some("   ")).expect("blank dev"),
            RuntimeEnv::Development
        );
        assert_eq!(
            parse_runtime_env_or_default(Some("prod")).expect("prod"),
            RuntimeEnv::Production
        );
        assert!(parse_runtime_env_or_default(Some("staging")).is_err());

        let dev_cfg = TracingConfig::new(RuntimeEnv::Development);
        assert_eq!(dev_cfg.resolved_format(), LogFormat::Compact);
        assert_eq!(dev_cfg.default_filter, DEFAULT_LOG_FILTER);

        let prod_cfg = TracingConfig::new(RuntimeEnv::Production);
        assert_eq!(prod_cfg.resolved_format(), LogFormat::Json);

        let overridden = prod_cfg.with_format(LogFormat::Compact);
        assert_eq!(overridden.resolved_format(), LogFormat::Compact);

        assert!(RustlsProviderStatus::InstalledRing.is_ring_active());
        assert!(RustlsProviderStatus::AlreadyInstalledRing.is_ring_active());
        assert!(!RustlsProviderStatus::AlreadyInstalledOther.is_ring_active());
    }

    #[cfg(feature = "telemetry-tracing")]
    mod tracing_tests {
        use std::io;
        use std::sync::{Arc, Mutex};

        use super::*;

        #[derive(Clone, Default)]
        struct BufferWriter(Arc<Mutex<Vec<u8>>>);

        impl BufferWriter {
            fn contents(&self) -> String {
                let bytes = self.0.lock().expect("lock").clone();
                String::from_utf8(bytes).expect("utf8")
            }
        }

        impl io::Write for BufferWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().expect("lock").extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufferWriter {
            type Writer = Self;

            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        #[test]
        fn dev_renders_compact_and_prod_renders_json() {
            let dev_buf = BufferWriter::default();
            let dev_cfg = TracingConfig::new(RuntimeEnv::Development).with_filter("info");
            assert_eq!(dev_cfg.resolved_format(), LogFormat::Compact);
            let dev_filter = build_env_filter(&dev_cfg).expect("filter");
            let dev_sub = tracing_subscriber::fmt()
                .with_env_filter(dev_filter)
                .with_writer(dev_buf.clone())
                .with_ansi(false)
                .compact()
                .finish();
            tracing::subscriber::with_default(dev_sub, || {
                tracing::info!(event = "boot", "hello dev");
            });
            let dev_out = dev_buf.contents();
            assert!(dev_out.contains("hello dev"));
            assert!(serde_json::from_str::<serde_json::Value>(dev_out.trim()).is_err());

            let prod_buf = BufferWriter::default();
            let prod_cfg = TracingConfig::new(RuntimeEnv::Production).with_filter("info");
            assert_eq!(prod_cfg.resolved_format(), LogFormat::Json);
            let prod_filter = build_env_filter(&prod_cfg).expect("filter");
            let prod_sub = tracing_subscriber::fmt()
                .with_env_filter(prod_filter)
                .with_writer(prod_buf.clone())
                .json()
                .with_current_span(true)
                .with_span_list(false)
                .finish();
            tracing::subscriber::with_default(prod_sub, || {
                tracing::info!(event = "boot", "hello prod");
            });
            let prod_out = prod_buf.contents();
            let parsed: serde_json::Value =
                serde_json::from_str(prod_out.trim()).expect("valid json log line");
            assert_eq!(parsed["level"], "INFO");
            assert_eq!(parsed["fields"]["message"], "hello prod");
            assert_eq!(parsed["fields"]["event"], "boot");
        }

        #[test]
        fn try_init_tracing_rejects_invalid_filter_and_is_idempotent() {
            let bad = TracingConfig::new(RuntimeEnv::Development).with_filter("=[invalid");
            let err = try_init_tracing(&bad).expect_err("invalid filter must fail");
            assert!(matches!(err, TracingInitError::InvalidFilter { .. }));

            let first = try_init_tracing_for_env(RuntimeEnv::Development, Some("warn"))
                .expect("first init ok");
            assert!(matches!(
                first,
                TracingInitOutcome::Installed {
                    format: LogFormat::Compact
                } | TracingInitOutcome::AlreadyInstalled
            ));

            let second = try_init_tracing_for_env(RuntimeEnv::Production, Some("info"))
                .expect("second init ok");
            assert_eq!(second, TracingInitOutcome::AlreadyInstalled);
        }
    }

    #[cfg(feature = "rustls-ring")]
    #[test]
    fn is_ring_default_provider_distinguishes_ring_from_custom_provider() {
        #[derive(Debug)]
        struct DummyRandom;
        impl rustls::crypto::SecureRandom for DummyRandom {
            fn fill(&self, _buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
                Err(rustls::crypto::GetRandomFailed)
            }
        }

        let ring = ring_default_provider();
        assert!(is_ring_default_provider(&ring));

        let mut custom = ring;
        custom.secure_random = &DummyRandom;
        assert!(!is_ring_default_provider(&custom));
    }
}
