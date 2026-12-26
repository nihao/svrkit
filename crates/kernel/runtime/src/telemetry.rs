//! Explicit, idempotent process-global `tracing` subscriber initialization helpers.
//!
//! Per `svrkit` architecture rules, library code **never** installs a global `tracing`
//! subscriber implicitly. Application composition roots (`fn main`) invoke [`try_init_tracing`]
//! explicitly when desired, passing an explicit [`LogFormat`] (for example
//! `LogFormat::for_production(cfg.env.is_production())`).

/// Default tracing filter directive used when neither an explicit filter nor `RUST_LOG` is set.
pub const DEFAULT_LOG_FILTER: &str = "info";

/// Log formatting mode selected explicitly by the application composition root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    /// Human-readable compact output (recommended for development and tests).
    #[default]
    Compact,
    /// Structured JSON output (recommended for production).
    Json,
}

impl LogFormat {
    /// Maps a production-environment flag to its recommended [`LogFormat`]:
    /// `true` -> [`LogFormat::Json`], `false` -> [`LogFormat::Compact`].
    #[must_use]
    pub const fn for_production(is_production: bool) -> Self {
        if is_production {
            Self::Json
        } else {
            Self::Compact
        }
    }
}

/// Configuration for [`try_init_tracing`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TracingConfig {
    /// Output format selected by the caller.
    pub format: LogFormat,
    /// Optional explicit filter directive (e.g. `"info,my_service=debug"`).
    /// When `None`, [`try_init_tracing`] reads `RUST_LOG` and falls back to `default_filter`.
    pub filter: Option<String>,
    /// Fallback filter directive when neither `filter` nor `RUST_LOG` is present.
    pub default_filter: String,
}

impl Default for TracingConfig {
    fn default() -> Self {
        Self::new(LogFormat::Compact)
    }
}

impl TracingConfig {
    /// Creates a [`TracingConfig`] with an explicit [`LogFormat`].
    #[must_use]
    pub fn new(format: LogFormat) -> Self {
        Self {
            format,
            filter: None,
            default_filter: DEFAULT_LOG_FILTER.to_owned(),
        }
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

    /// Overrides the [`LogFormat`].
    #[must_use]
    pub const fn with_format(mut self, format: LogFormat) -> Self {
        self.format = format;
        self
    }

    /// Returns the effective [`LogFormat`] for this configuration.
    #[must_use]
    pub const fn resolved_format(&self) -> LogFormat {
        self.format
    }
}

/// Declarative, `#[derive(Deserialize)]` telemetry configuration slice embedding into downstream
/// application settings structs.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(default)]
pub struct TelemetryConfig {
    /// Optional explicit log format (`"compact"` or `"json"`). When `None`,
    /// [`Self::into_tracing_config`] selects `Json` in production and `Compact` otherwise.
    pub format: Option<LogFormat>,
    /// Optional explicit `EnvFilter` directive taking precedence over `RUST_LOG`.
    pub filter: Option<String>,
    /// Fallback filter directive when neither `filter` nor `RUST_LOG` is set (defaults to `"info"`).
    pub default_filter: String,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            format: None,
            filter: None,
            default_filter: DEFAULT_LOG_FILTER.to_owned(),
        }
    }
}

impl TelemetryConfig {
    /// Converts this declarative slice into a concrete [`TracingConfig`] for [`try_init_tracing`].
    #[must_use]
    pub fn into_tracing_config(self, is_production: bool) -> TracingConfig {
        let format = self
            .format
            .unwrap_or_else(|| LogFormat::for_production(is_production));
        let mut cfg = TracingConfig::new(format).with_default_filter(self.default_filter);
        if let Some(filter) = self.filter {
            cfg = cfg.with_filter(filter);
        }
        cfg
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
/// `config`.
///
/// - Intended to be called **only** by application binary composition roots (`fn main`).
/// - Returns [`TracingInitOutcome::AlreadyInstalled`] without panicking when another subscriber
///   has already been registered.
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

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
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
    fn log_format_selection_is_explicit_and_deterministic() {
        assert_eq!(LogFormat::for_production(false), LogFormat::Compact);
        assert_eq!(LogFormat::for_production(true), LogFormat::Json);

        let dev_cfg = TracingConfig::new(LogFormat::Compact);
        assert_eq!(dev_cfg.resolved_format(), LogFormat::Compact);
        assert_eq!(dev_cfg.default_filter, DEFAULT_LOG_FILTER);

        let prod_cfg = TracingConfig::new(LogFormat::Json);
        assert_eq!(prod_cfg.resolved_format(), LogFormat::Json);

        let overridden = prod_cfg.with_format(LogFormat::Compact);
        assert_eq!(overridden.resolved_format(), LogFormat::Compact);
    }

    #[test]
    fn compact_and_json_formats_render_expected_wire_output() {
        let dev_buf = BufferWriter::default();
        let dev_cfg = TracingConfig::new(LogFormat::Compact).with_filter("info");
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
        let prod_cfg = TracingConfig::new(LogFormat::Json).with_filter("info");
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
        let bad = TracingConfig::new(LogFormat::Compact).with_filter("=[invalid");
        let err = try_init_tracing(&bad).expect_err("invalid filter must fail");
        assert!(matches!(err, TracingInitError::InvalidFilter { .. }));

        let first = try_init_tracing(&TracingConfig::new(LogFormat::Compact).with_filter("warn"))
            .expect("first init ok");
        assert!(matches!(
            first,
            TracingInitOutcome::Installed {
                format: LogFormat::Compact
            } | TracingInitOutcome::AlreadyInstalled
        ));

        let second = try_init_tracing(&TracingConfig::new(LogFormat::Json).with_filter("info"))
            .expect("second init ok");
        assert_eq!(second, TracingInitOutcome::AlreadyInstalled);
    }
}
